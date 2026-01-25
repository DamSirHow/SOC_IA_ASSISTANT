#!/usr/bin/env python3
"""
Script de test pour le log_analyzer.py
Teste la lecture et l'analyse des logs réels de l'app web
"""
import json
import os
from datetime import datetime
from log_analyzer import SecurityLogAnalyzer

def create_test_log_file():
    """Crée un fichier de logs de test au format JSON pour simuler les logs de l'app web"""
    test_logs_dir = 'Conteneur_Architecture/logs'
    os.makedirs(test_logs_dir, exist_ok=True)
    
    test_log_file = os.path.join(test_logs_dir, 'security.json')
    
    # Créer des logs de test simulant des attaques SQL injection
    test_entries = [
        {
            'timestamp': '2024-01-15T10:30:45',
            'event_type': 'SQL_INJECTION_ATTEMPT',
            'severity': 'CRITICAL',
            'username': None,
            'ip': '192.168.1.105',
            'details': {
                'endpoint': '/login',
                'payload': "' OR 1=1--",
                'user_agent': 'Mozilla/5.0'
            }
        },
        {
            'timestamp': '2024-01-15T10:31:12',
            'event_type': 'SQL_INJECTION_ATTEMPT',
            'severity': 'CRITICAL',
            'username': None,
            'ip': '192.168.1.105',
            'details': {
                'endpoint': '/login',
                'payload': "admin' --",
                'user_agent': 'Mozilla/5.0'
            }
        },
        {
            'timestamp': '2024-01-15T10:32:00',
            'event_type': 'COMMAND_INJECTION_ATTEMPT',
            'severity': 'CRITICAL',
            'username': None,
            'ip': '192.168.1.110',
            'details': {
                'command': "; cat /etc/passwd"
            }
        },
        {
            'timestamp': '2024-01-15T10:33:15',
            'event_type': 'UNKNOWN_EVENT',
            'severity': 'LOW',
            'username': 'user1',
            'ip': '192.168.1.100',
            'details': {
                'message': 'Normal user activity'
            }
        }
    ]
    
    # Écrire les logs au format JSON (une entrée par ligne)
    with open(test_log_file, 'w') as f:
        for entry in test_entries:
            f.write(json.dumps(entry) + '\n')
    
    print(f"✓ Fichier de test créé: {test_log_file}")
    return test_log_file

def test_sql_injection_detection():
    """Test la détection d'injection SQL"""
    print("\n=== TEST 1: Détection SQL Injection ===")
    
    analyzer = SecurityLogAnalyzer()
    result = analyzer.analyze_logs(
        server_name="web-server",
        cve_description="SQL Injection in login form",
        since_date="2024-01-15"
    )
    
    print(f"Exploitation détectée: {result['exploitation_detected']}")
    print(f"Tentatives suspectes: {result['suspicious_count']}")
    print(f"Types d'attaque: {result['attack_types']}")
    print(f"IPs sources: {result['source_ips']}")
    
    if result['sample_entries']:
        print("\nExemples d'entrées détectées:")
        for entry in result['sample_entries']:
            print(f"  - {entry.get('timestamp')} | {entry.get('event_type')} | IP: {entry.get('ip')} | Payload: {entry.get('payload')}")
    
    return result['exploitation_detected'] and result['suspicious_count'] > 0

def test_command_injection_detection():
    """Test la détection d'injection de commande"""
    print("\n=== TEST 2: Détection Command Injection ===")
    
    analyzer = SecurityLogAnalyzer()
    result = analyzer.analyze_logs(
        server_name="web-server",
        cve_description="Command injection vulnerability",
        since_date="2024-01-15"
    )
    
    print(f"Exploitation détectée: {result['exploitation_detected']}")
    print(f"Tentatives suspectes: {result['suspicious_count']}")
    print(f"Types d'attaque: {result['attack_types']}")
    
    return result['exploitation_detected'] and 'command_injection' in result['attack_types']

def test_ip_reputation():
    """Test la vérification de réputation IP"""
    print("\n=== TEST 3: Réputation IP ===")
    
    analyzer = SecurityLogAnalyzer()
    
    test_ips = [
        '192.168.1.105',
        '45.142.212.61',
        '185.220.101.32',
        '192.168.1.100'
    ]
    
    for ip in test_ips:
        reputation = analyzer.get_reputation(ip)
        print(f"IP {ip}: {reputation}")
    
    return True

def test_real_logs():
    """Test avec les vrais logs du conteneur si disponibles"""
    print("\n=== TEST 4: Logs réels du conteneur ===")
    
    possible_paths = [
        '/var/log/app/security.json',
        'Conteneur_Architecture/logs/security.json',
        '/home/damien/Documents/M2/VET-Projet/soc-ia-orange-vet-2025-26/Conteneur_Architecture/logs/security.json'
    ]
    
    log_file = None
    for path in possible_paths:
        if os.path.exists(path):
            log_file = path
            break
    
    if log_file:
        print(f"Fichier de logs trouvé: {log_file}")
        with open(log_file, 'r') as f:
            line_count = sum(1 for _ in f)
        print(f"Nombre d'entrées de logs: {line_count}")
        
        analyzer = SecurityLogAnalyzer()
        result = analyzer.analyze_logs(
            server_name="getmynote-server",
            cve_description="SQL Injection in login",
            since_date="2024-01-01"
        )
        
        print(f"Exploitation détectée: {result['exploitation_detected']}")
        print(f"Tentatives suspectes: {result['suspicious_count']}")
        return True
    else:
        print("⚠ Aucun fichier de logs réel trouvé")
        print("  Assurez-vous que le conteneur Docker est en cours d'exécution")
        return False

if __name__ == "__main__":
    print("╔═══════════════════════════════════════════════════════════╗")
    print("║        Analyse des Logs Réels du Conteneur               ║")
    print("╚═══════════════════════════════════════════════════════════╝")
    
    # NE PAS créer les logs de test - utiliser uniquement les logs réels
    # create_test_log_file()
    
    # Vérifier que les logs du conteneur existent
    possible_paths = [
        '/var/log/app/security.json',
        'Conteneur_Architecture/logs/security.json',
        '/home/damien/Documents/M2/VET-Projet/soc-ia-orange-vet-2025-26/Conteneur_Architecture/logs/security.json'
    ]
    
    log_file = None
    for path in possible_paths:
        if os.path.exists(path):
            log_file = path
            break
    
    if not log_file:
        print("❌ ERREUR: Aucun fichier de logs trouvé du conteneur")
        print("\nAssurez-vous que:")
        print("  1. Le conteneur Docker est en cours d'exécution")
        print("  2. Des attaques ont été générées (ex: tentatives d'injection SQL)")
        print("\nExemple pour générer des logs:")
        print("  curl -X POST http://localhost:8000/login -d \"username=admin' --&password=test\"")
        exit(1)
    
    print(f"\n📁 Fichier de logs: {log_file}")
    
    # Lire les logs
    with open(log_file, 'r') as f:
        lines = f.readlines()
    
    print(f"📊 Nombre d'entrées de logs: {len(lines)}")
    
    if len(lines) == 0:
        print("\n⚠️  Aucun log trouvé. Générez des attaques d'abord:")
        print("  curl -X POST http://localhost:8000/login -d \"username=admin' --&password=test\"")
        exit(1)
    
    # Analyser les logs
    print("\n" + "="*60)
    analyzer = SecurityLogAnalyzer()
    result = analyzer.analyze_logs(
        server_name="getmynote-server",
        cve_description="SQL Injection in login authentication module",
        since_date="2024-01-01"
    )
    
    print("\n🔍 RÉSULTATS DE L'ANALYSE")
    print("="*60)
    print(f"Exploitation détectée: {'✓ OUI' if result['exploitation_detected'] else '✗ NON'}")
    print(f"Tentatives suspectes: {result['suspicious_count']}")
    print(f"Types d'attaque: {', '.join(result['attack_types'])}")
    print(f"\n📍 IPs sources les plus actives:")
    for ip, count in result['source_ips'].items():
        reputation = analyzer.get_reputation(ip)
        print(f"  • {ip}: {count} tentatives - {reputation}")
    
    if result['sample_entries']:
        print(f"\n⚠️  Exemples d'entrées détectées:")
        for entry in result['sample_entries']:
            print(f"  • {entry.get('timestamp')} | {entry.get('event_type')}")
            print(f"    IP: {entry.get('ip')} | User: {entry.get('username') or 'N/A'}")
            print(f"    Payload: {entry.get('payload')[:100]}")
            print()
