#!/usr/bin/env python3
"""
SOC AI Analyzer
Analyse les logs des vulnérabilités et les priorise comme un SOC le ferait
"""
import json
import time
from datetime import datetime
from elasticsearch import Elasticsearch
from collections import defaultdict
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SOCAnalyzer:
    """Analyseur SOC pour prioriser les incidents"""
    
    # Severity scores
    SEVERITY_SCORES = {
        'CRITICAL': 5,
        'HIGH': 4,
        'MEDIUM': 3,
        'LOW': 2
    }
    
    # Risk profiles
    RISK_PROFILES = {
        'SQL_INJECTION_ATTEMPT': {
            'severity': 'CRITICAL',
            'risk': 5,
            'description': 'Tentative d\'injection SQL - Risque de compromission de la base de données'
        },
        'COMMAND_INJECTION_ATTEMPT': {
            'severity': 'CRITICAL',
            'risk': 5,
            'description': 'Tentative d\'injection de commande - Exécution de code possible'
        },
        'PATH_TRAVERSAL_ATTEMPT': {
            'severity': 'HIGH',
            'risk': 4,
            'description': 'Tentative de traversée de répertoire - Accès à des fichiers sensibles'
        },
        'UNAUTHORIZED_ACCESS': {
            'severity': 'HIGH',
            'risk': 4,
            'description': 'Tentative d\'accès non autorisé'
        },
        'AUTHENTICATION_FAILURE': {
            'severity': 'MEDIUM',
            'risk': 2,
            'description': 'Échec d\'authentification'
        },
        'AUTHENTICATION_SUCCESS': {
            'severity': 'LOW',
            'risk': 1,
            'description': 'Authentification réussie'
        }
    }
    
    def __init__(self, es_host='localhost', es_port=9200):
        """Initialise l'analyseur SOC"""
        # Nouvelle API Elasticsearch 9.x
        self.es = Elasticsearch([f"http://{es_host}:{es_port}"])
        self.incident_queue = []
        self.ip_reputation = defaultdict(lambda: {'attempts': 0, 'severity': 0})
        
    def connect_to_elasticsearch(self):
        """Attends la connexion à Elasticsearch"""
        retry_count = 0
        while retry_count < 30:
            try:
                info = self.es.info()
                logger.info(f"✅ Connecté à Elasticsearch: {info['version']['number']}")
                return True
            except Exception as e:
                retry_count += 1
                logger.warning(f"⏳ Attente de Elasticsearch... ({retry_count}/30)")
                time.sleep(2)
        logger.error("❌ Impossible de se connecter à Elasticsearch")
        return False
    
    def fetch_recent_events(self, minutes=5):
        """Récupère les événements récents"""
        try:
            query = {
                "query": {
                    "range": {
                        "timestamp": {
                            "gte": f"now-{minutes}m"
                        }
                    }
                },
                "sort": [{"timestamp": {"order": "desc"}}],
                "size": 100
            }
            
            results = self.es.search(index="filebeat-*", body=query)
            return [hit['_source'] for hit in results['hits']['hits']]
        except Exception as e:
            logger.warning(f"Erreur lors de la récupération des logs: {e}")
            return []
    
    def analyze_event(self, event):
        """Analyse un événement et calcule son risque"""
        event_type = event.get('message', {}).get('event_type', 'UNKNOWN')
        
        if event_type not in self.RISK_PROFILES:
            return None
        
        profile = self.RISK_PROFILES[event_type]
        ip = event.get('message', {}).get('ip', 'UNKNOWN')
        
        # Augmente la réputation d'une IP après des tentatives
        self.ip_reputation[ip]['attempts'] += 1
        self.ip_reputation[ip]['severity'] = max(
            self.ip_reputation[ip]['severity'],
            profile['risk']
        )
        
        incident = {
            'timestamp': event.get('timestamp'),
            'event_type': event_type,
            'severity': profile['severity'],
            'risk': profile['risk'],
            'description': profile['description'],
            'ip': ip,
            'username': event.get('message', {}).get('username'),
            'details': event.get('message', {}).get('details', {}),
            'ip_attempts': self.ip_reputation[ip]['attempts']
        }
        
        return incident
    
    def prioritize_incidents(self, incidents):
        """Priorise les incidents par sévérité et profil de risque"""
        # Trier par sévérité puis par risque
        priority_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        
        sorted_incidents = sorted(
            incidents,
            key=lambda x: (
                priority_order[x['severity']],
                -x['risk'],
                -x['ip_attempts']
            )
        )
        
        return sorted_incidents
    
    def format_report(self, incidents):
        """Formate un rapport SOC"""
        if not incidents:
            return "✅ Aucun incident détecté"
        
        report = []
        report.append("\n" + "="*80)
        report.append("📊 RAPPORT D'ANALYSE SOC")
        report.append(f"⏰ Généré le: {datetime.now().isoformat()}")
        report.append("="*80 + "\n")
        
        # Statistiques
        incident_counts = defaultdict(int)
        high_risk_ips = {}
        
        for incident in incidents:
            incident_counts[incident['event_type']] += 1
            ip = incident['ip']
            if ip not in high_risk_ips or incident['risk'] > high_risk_ips[ip]['risk']:
                high_risk_ips[ip] = incident
        
        report.append(f"📈 Total incidents: {len(incidents)}")
        report.append(f"🔴 Critiques: {len([i for i in incidents if i['severity'] == 'CRITICAL'])}")
        report.append(f"🟠 Hauts: {len([i for i in incidents if i['severity'] == 'HIGH'])}")
        report.append(f"🟡 Moyens: {len([i for i in incidents if i['severity'] == 'MEDIUM'])}\n")
        
        # IPs suspectes
        if high_risk_ips:
            report.append("⚠️  IPs SUSPECTES:")
            for ip, incident in sorted(high_risk_ips.items(), key=lambda x: -x[1]['risk']):
                attempts = self.ip_reputation[ip]['attempts']
                report.append(f"  • {ip} - {attempts} tentatives (Risque: {incident['risk']}/5)")
            report.append("")
        
        # Top incidents
        report.append("🎯 INCIDENTS À PRIORISER:\n")
        for i, incident in enumerate(incidents[:10], 1):
            severity_icon = {
                'CRITICAL': '🔴',
                'HIGH': '🟠',
                'MEDIUM': '🟡',
                'LOW': '🟢'
            }[incident['severity']]
            
            report.append(f"{i}. {severity_icon} [{incident['severity']}] {incident['event_type']}")
            report.append(f"   Description: {incident['description']}")
            report.append(f"   IP: {incident['ip']}")
            if incident['username']:
                report.append(f"   User: {incident['username']}")
            report.append(f"   Timestamp: {incident['timestamp']}")
            report.append("")
        
        report.append("="*80)
        return "\n".join(report)
    
    def run_continuous_monitoring(self, interval=30):
        """Effectue un monitoring continu"""
        logger.info("🚀 Démarrage du monitoring SOC continu...")
        
        if not self.connect_to_elasticsearch():
            logger.error("❌ Impossible de démarrer le monitoring")
            return
        
        try:
            while True:
                # Récupère les événements des 5 dernières minutes
                events = self.fetch_recent_events(minutes=5)
                
                if events:
                    # Analyse les événements
                    incidents = []
                    for event in events:
                        incident = self.analyze_event(event)
                        if incident:
                            incidents.append(incident)
                    
                    if incidents:
                        # Priorise les incidents
                        prioritized = self.prioritize_incidents(incidents)
                        
                        # Affiche le rapport
                        report = self.format_report(prioritized)
                        print(report)
                        
                        # Enregistre le rapport
                        with open('/var/log/app/soc_report.txt', 'w') as f:
                            f.write(report)
                
                time.sleep(interval)
        
        except KeyboardInterrupt:
            logger.info("🛑 Arrêt du monitoring SOC")
        except Exception as e:
            logger.error(f"Erreur dans le monitoring: {e}")

if __name__ == '__main__':
    analyzer = SOCAnalyzer()
    analyzer.run_continuous_monitoring(interval=30)
