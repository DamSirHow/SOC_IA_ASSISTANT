#!/usr/bin/env python3
"""Script pour afficher les logs de sécurité de manière formatée"""
import json
import sys

log_file = 'Conteneur_Architecture/logs/security.json'

try:
    with open(log_file, 'r') as f:
        lines = f.readlines()
    
    print(f"\n📋 LOGS DE SÉCURITÉ - {len(lines)} événements capturés")
    print("=" * 100)
    
    for i, line in enumerate(lines, 1):
        try:
            # Parse le JSON imbriqué
            outer = json.loads(line.strip())
            inner = json.loads(outer['message'])
            
            timestamp = inner['timestamp'].split('T')[1][:8]  # HH:MM:SS
            event = inner['event_type']
            severity = inner['severity']
            ip = inner.get('ip', 'unknown')
            username = inner.get('username', 'N/A')
            
            # Couleur selon la sévérité
            severity_icon = {
                'CRITICAL': '🔴',
                'HIGH': '🟠',
                'MEDIUM': '🟡',
                'LOW': '🟢'
            }.get(severity, '⚪')
            
            print(f"\n{i:2d}. {severity_icon} [{timestamp}] {severity:8s} | {event}")
            print(f"    IP: {ip:15s} | User: {username}")
            
            # Afficher les détails importants
            details = inner.get('details', {})
            if 'payload' in details:
                payload = details['payload']
                if len(payload) > 80:
                    payload = payload[:77] + "..."
                print(f"    📝 Payload: {payload}")
            
            if 'command' in details:
                print(f"    💻 Command: {details['command']}")
            
            if 'endpoint' in details and 'payload' not in details:
                print(f"    🎯 Endpoint: {details['endpoint']}")
            
            if 'attempted_url' in details:
                print(f"    🌐 URL: {details['attempted_url']}")
            
            if 'info_type' in details:
                print(f"    ℹ️  Type: {details['info_type']}")
                
        except Exception as e:
            print(f"{i}. ❌ [ERREUR] Impossible de parser: {str(e)}")
    
    print("\n" + "=" * 100)
    
    # Statistiques
    print("\n📊 STATISTIQUES:")
    event_counts = {}
    severity_counts = {}
    
    for line in lines:
        try:
            outer = json.loads(line.strip())
            inner = json.loads(outer['message'])
            event_type = inner['event_type']
            severity = inner['severity']
            event_counts[event_type] = event_counts.get(event_type, 0) + 1
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        except:
            pass
    
    print("\nPar type d'événement:")
    for event, count in sorted(event_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"  • {event}: {count}")
    
    print("\nPar sévérité:")
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        if sev in severity_counts:
            icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}[sev]
            print(f"  {icon} {sev}: {severity_counts[sev]}")
    
    print()
    
except FileNotFoundError:
    print(f"❌ Fichier {log_file} introuvable!")
    sys.exit(1)
except Exception as e:
    print(f"❌ Erreur: {e}")
    sys.exit(1)
