from log_analyzer import SecurityLogAnalyzer

print("\n🔍 ANALYSE DES LOGS DE SÉCURITÉ")
print("="*60)

analyzer = SecurityLogAnalyzer()
result = analyzer.analyze_logs(
    server_name="getmynote-server",
    cve_description="SQL Injection and other web vulnerabilities",
    since_date="2024-01-01"
)

print(f"\n✅ Exploitation détectée: {result['exploitation_detected']}")
print(f"📊 Tentatives suspectes détectées: {result['suspicious_count']}")
print(f"🎯 Types d'attaque: {', '.join(result['attack_types'])}")

print(f"\n📍 IPs sources les plus actives:")
for ip, count in result['source_ips'].items():
    rep = analyzer.get_reputation(ip)
    print(f"   • {ip}: {count} tentatives - {rep}")

if result['sample_entries']:
    print(f"\n⚠️  Exemples d'entrées détectées:")
    for i, entry in enumerate(result['sample_entries'], 1):
        print(f"\n   [{i}] {entry.get('timestamp')}")
        print(f"       Event: {entry.get('event_type')}")
        print(f"       Payload: {entry.get('payload')}")
        print(f"       IP: {entry.get('ip')}")

print("\n" + "="*60)
