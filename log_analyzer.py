"""
Analyseur de logs de sécurité pour détection d'exploitation.
Récupère les logs réels depuis l'application web (format JSON).
"""
import re
import json
import os
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from collections import Counter


class SecurityLogAnalyzer:
    """Analyse les logs de sécurité pour détecter tentatives d'exploitation."""
    
    # Patterns d'attaque connus
    ATTACK_PATTERNS = {
        'sql_injection': [
            r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
            r"(union.*select|select.*from|insert.*into)",
            r"(or\s+1\s*=\s*1|and\s+1\s*=\s*1)",
            r"(exec\s*\(|execute\s*\()",
        ],
        'xss': [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*=",
        ],
        'path_traversal': [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e",
        ],
        'command_injection': [
            r"(;|\||&)\s*(cat|ls|wget|curl|nc|bash|sh)",
            r"(exec|system|passthru|shell_exec)",
        ],
        'rce': [
            r"eval\s*\(",
            r"base64_decode",
            r"system\s*\(",
        ]
    }
    
    def __init__(self, log_file: Optional[str] = None):
        """
        Initialize avec fichier de logs optionnel.
        
        Args:
            log_file: Chemin vers le fichier de logs
        """
        self.log_file = log_file
        self.findings = []
    
    def analyze_logs(self, 
                     server_name: str, 
                     cve_description: str,
                     since_date: str,
                     log_file: Optional[str] = None) -> Dict:
        """
        Analyse les logs réels depuis l'application web pour détecter exploitation.
        
        Args:
            server_name: Nom du serveur (utilisé pour filtrage)
            cve_description: Description de la CVE pour identifier patterns
            since_date: Date depuis laquelle chercher (YYYY-MM-DD)
            log_file: Chemin vers le fichier de logs JSON (par défaut: /var/log/app/security.json)
        
        Returns:
            Dict avec résultats de l'analyse
        """
        # Déterminer type d'attaque depuis la description
        attack_types = self._identify_attack_types(cve_description)
        
        # Récupérer les logs réels depuis l'app web de Conteneur_Architecture
        if log_file is None:
            # Chemins possibles par ordre de priorité
            possible_paths = [
                '/var/log/app/security.json',  # À l'intérieur du conteneur
                os.path.join(os.path.dirname(__file__), 'Conteneur_Architecture', 'logs', 'security.json'),  # Relatif au workspace
                '/home/damien/Documents/M2/VET-Projet/soc-ia-orange-vet-2025-26/Conteneur_Architecture/logs/security.json'  # Chemin absolu
            ]
            log_file = None
            for path in possible_paths:
                if os.path.exists(path):
                    log_file = path
                    break
            # Utiliser le premier chemin par défaut si aucun existe
            log_file = log_file or possible_paths[0]
        
        logs_json = self._read_real_logs(log_file, since_date)
        
        # Analyser les logs JSON
        suspicious_entries = []
        source_ips = Counter()
        
        for log_entry in logs_json:
            # Vérifier le type d'événement
            event_type = log_entry.get('event_type', '').lower()
            ip = log_entry.get('ip')
            details = log_entry.get('details', {})
            payload = str(details.get('payload', ''))
            
            # Si c'est déjà un événement de sécurité connu (ex: SQL_INJECTION_ATTEMPT)
            # on l'ajoute directement
            if 'sql_injection' in event_type or 'command_injection' in event_type or \
               'xss' in event_type or 'path' in event_type or 'rce' in event_type:
                
                if ip:
                    source_ips[ip] += 1
                
                suspicious_entries.append({
                    'timestamp': log_entry.get('timestamp'),
                    'event_type': log_entry.get('event_type'),  # Garder le format original
                    'payload': payload[:100],
                    'ip': ip,
                    'username': log_entry.get('username'),
                    'severity': log_entry.get('severity'),
                    'attack_type': event_type,
                    'full_details': details
                })
                continue
            
            # Sinon, chercher les patterns d'attaque dans le payload
            if payload:
                for attack_type in attack_types:
                    patterns = self.ATTACK_PATTERNS.get(attack_type, [])
                    for pattern in patterns:
                        if re.search(pattern, payload, re.IGNORECASE):
                            if ip:
                                source_ips[ip] += 1
                            
                            suspicious_entries.append({
                                'timestamp': log_entry.get('timestamp'),
                                'event_type': event_type,
                                'payload': payload[:100],
                                'ip': ip,
                                'username': log_entry.get('username'),
                                'severity': log_entry.get('severity'),
                                'attack_type': attack_type,
                                'full_details': details
                            })
                            break  # Un pattern par entrée suffit
        
        return {
            'exploitation_detected': len(suspicious_entries) > 0,
            'suspicious_count': len(suspicious_entries),
            'attack_types': attack_types,
            'source_ips': dict(source_ips.most_common(5)),
            'sample_entries': suspicious_entries[:5],  # Top 5 exemples
            'analysis_period': since_date
        }
    
    def _identify_attack_types(self, description: str) -> List[str]:
        """Identifie les types d'attaque depuis la description CVE."""
        description_lower = description.lower()
        types = []
        
        if any(word in description_lower for word in ['sql', 'injection', 'sqli']):
            types.append('sql_injection')
        if any(word in description_lower for word in ['xss', 'cross-site', 'script']):
            types.append('xss')
        if any(word in description_lower for word in ['traversal', 'path', 'directory']):
            types.append('path_traversal')
        if any(word in description_lower for word in ['rce', 'remote code', 'execution']):
            types.append('rce')
        if any(word in description_lower for word in ['command injection']):
            types.append('command_injection')
        
        return types if types else ['unknown']
    
    def _read_real_logs(self, log_file_path: str, since_date: str) -> List[Dict]:
        """
        Lit les logs réels depuis le fichier JSON de l'application web dans Conteneur_Architecture.
        
        Args:
            log_file_path: Chemin vers le fichier security.json (par défaut Conteneur_Architecture/logs)
            since_date: Date minimale (YYYY-MM-DD)
        
        Returns:
            Liste des entrées de logs JSON filtrées par date
        """
        logs = []
        
        if not os.path.exists(log_file_path):
            # Fichier n'existe pas encore, retourner liste vide
            return logs
        
        try:
            # Chaque ligne du fichier JSON est une entrée log
            with open(log_file_path, 'r') as f:
                for line in f:
                    if line.strip():
                        try:
                            # Parser la ligne JSON
                            log_entry = json.loads(line)
                            
                            # Si le log est imbriqué dans un champ "message", l'extraire
                            if 'message' in log_entry and isinstance(log_entry['message'], str):
                                # Le message contient le vrai JSON
                                entry = json.loads(log_entry['message'])
                            else:
                                entry = log_entry
                            
                            # Filtrer par date
                            entry_timestamp = entry.get('timestamp', '')
                            if entry_timestamp >= since_date:
                                logs.append(entry)
                        except json.JSONDecodeError:
                            # Ignorer les lignes qui ne sont pas du JSON valide
                            continue
        except IOError as e:
            # Fichier ne peut pas être lu
            pass
        
        return logs
    
    def _matches_attack_type(self, event_type: str, attack_types: List[str]) -> bool:
        """
        Vérifie si un type d'événement correspond aux types d'attaque recherchés.
        
        Args:
            event_type: Type d'événement du log (ex: SQL_INJECTION_ATTEMPT)
            attack_types: Liste des types d'attaque à chercher
        
        Returns:
            True si l'événement correspond
        """
        event_type_lower = event_type.lower()
        
        for attack_type in attack_types:
            if attack_type == 'sql_injection' and 'sql_injection' in event_type_lower:
                return True
            elif attack_type == 'xss' and 'xss' in event_type_lower:
                return True
            elif attack_type == 'path_traversal' and 'path' in event_type_lower:
                return True
            elif attack_type == 'command_injection' and 'command' in event_type_lower:
                return True
            elif attack_type == 'rce' and 'rce' in event_type_lower:
                return True
        
        return False
    
    
    def get_reputation(self, ip: str) -> str:
        """Vérifie la réputation d'une IP (simplifié)."""
        # IPs connues malveillantes (liste simplifiée)
        known_malicious = {
            '45.142.212.61': 'Botnet C&C',
            '185.220.101.32': 'Tor exit node',
            '192.99.38.17': 'Known scanner'
        }
        
        return known_malicious.get(ip, 'Unknown')


if __name__ == "__main__":
    # Test
    analyzer = SecurityLogAnalyzer()
    
    result = analyzer.analyze_logs(
        server_name="web-server-01",
        cve_description="SQL Injection in authentication module",
        since_date="2024-01-10"
    )
    
    print("Résultats d'analyse :")
    print(f"Exploitation détectée : {result['exploitation_detected']}")
    print(f"Tentatives suspectes : {result['suspicious_count']}")
    print(f"Types d'attaque : {result['attack_types']}")
    print(f"IPs sources : {result['source_ips']}")
    print(f"Exemples d'entrées suspectes :")
    for entry in result['sample_entries']:
        print(f"  - {entry.get('timestamp')} | {entry.get('event_type')} | {entry.get('ip')}")
