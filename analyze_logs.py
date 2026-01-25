#!/usr/bin/env python3
"""
Script d'analyse des logs de sécurité
"""

from log_analyzer import SecurityLogAnalyzer

def main():
    analyzer = SecurityLogAnalyzer()
    result = analyzer.analyze_logs(
        server_name='getmynote-server',
        cve_description='SQL Injection and web vulnerabilities',
        since_date='2024-01-01'
    )

    print("\n" + "="*70)
    print("  🔍 RAPPORT D'ANALYSE SOC")
    print("="*70)
    print(f"\n✅ Exploitation détectée: {result['exploitation_detected']}")
    print(f"📊 Tentatives suspectes: {result['suspicious_count']}")
    print(f"🎯 Types d'attaque: {', '.join(result['attack_types'])}")

    print(f"\n📍 IPs attaquantes:")
    for ip, count in result['source_ips'].items():
        rep = analyzer.get_reputation(ip)
        print(f"   • {ip}: {count} tentatives ({rep})")

    if result['sample_entries']:
        print(f"\n⚠️  ATTAQUES DÉTECTÉES (top {len(result['sample_entries'])}):")
        for i, entry in enumerate(result['sample_entries'], 1):
            print(f"\n   [{i}] {entry.get('timestamp')}")
            print(f"       • Event: {entry.get('event_type')}")
            print(f"       • Severity: {entry.get('severity')}")
            print(f"       • Payload: {entry.get('payload')[:70]}")
            print(f"       • IP: {entry.get('ip')}")

    print("\n" + "="*70)

if __name__ == "__main__":
    main()
