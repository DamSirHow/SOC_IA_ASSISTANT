#!/usr/bin/env python3
"""
Parser de rapports XML OpenVAS pour intégration avec le SOC-AI
Extrait les vulnérabilités et les formate pour l'analyse IA
"""

import xml.etree.ElementTree as ET
import json
import sys
from pathlib import Path
from datetime import datetime

def parse_openvas_report(xml_file):
    """Parse un rapport XML OpenVAS et extrait les vulnérabilités"""
    
    tree = ET.parse(xml_file)
    root = tree.getroot()
    
    # Extraire les métadonnées
    metadata = root.find("metadata")
    report_data = {
        "scan_info": {
            "target": metadata.findtext("target") if metadata is not None else "Unknown",
            "scanner": metadata.findtext("scanner") if metadata is not None else "OpenVAS",
            "scan_date": metadata.findtext("scan_date") if metadata is not None else "",
            "scan_id": metadata.findtext("scan_id") if metadata is not None else "",
        },
        "vulnerabilities": [],
        "statistics": {}
    }
    
    # Extraire les statistiques
    stats = root.find("statistics")
    if stats is not None:
        report_data["statistics"] = {
            "total": int(stats.findtext("total_findings", "0")),
            "critical": int(stats.findtext("critical", "0")),
            "high": int(stats.findtext("high", "0")),
            "medium": int(stats.findtext("medium", "0")),
            "low": int(stats.findtext("low", "0"))
        }
    
    # Extraire les vulnérabilités
    results = root.find("results")
    if results is not None:
        for finding in results.findall("finding"):
            vuln = {
                "id": finding.get("id"),
                "name": finding.findtext("name"),
                "severity": int(finding.findtext("severity", "0")),
                "cvss_score": float(finding.findtext("cvss_score", "0")),
                "cve": finding.findtext("cve"),
                "description": finding.findtext("description"),
                "solution": finding.findtext("solution"),
                "affected_service": finding.findtext("affected_service")
            }
            report_data["vulnerabilities"].append(vuln)
    
    return report_data

def generate_soc_alerts(report_data):
    """Génère des alertes SOC basées sur les vulnérabilités"""
    
    alerts = []
    
    for vuln in report_data["vulnerabilities"]:
        # Générer une alerte si sévérité >= 7
        if vuln["severity"] >= 7:
            alert = {
                "timestamp": datetime.now().isoformat(),
                "type": "vulnerability",
                "severity": "CRITICAL" if vuln["severity"] >= 8 else "HIGH",
                "source": "OpenVAS",
                "title": vuln["name"],
                "description": vuln["description"],
                "cve": vuln["cve"],
                "cvss": vuln["cvss_score"],
                "target": report_data["scan_info"]["target"],
                "recommendation": vuln["solution"]
            }
            alerts.append(alert)
    
    return alerts

def main():
    """Fonction principale"""
    
    if len(sys.argv) < 2:
        print("Usage: python3 parse_xml_for_soc.py <fichier_xml>")
        print("\nExemple:")
        print("  python3 parse_xml_for_soc.py /reports/scan_20260129_013825.xml")
        sys.exit(1)
    
    xml_file = sys.argv[1]
    
    if not Path(xml_file).exists():
        print(f"[!] Erreur: Le fichier {xml_file} n'existe pas")
        sys.exit(1)
    
    print("="*70)
    print("🤖 SOC-AI - Analyse de rapport OpenVAS")
    print("="*70 + "\n")
    
    # Parser le rapport
    report_data = parse_openvas_report(xml_file)
    
    print(f"📍 Target: {report_data['scan_info']['target']}")
    print(f"🕐 Date: {report_data['scan_info']['scan_date']}")
    print(f"🆔 Scan ID: {report_data['scan_info']['scan_id']}\n")
    
    # Afficher les statistiques
    stats = report_data['statistics']
    print(f"📊 Statistiques:")
    print(f"   Total: {stats['total']} vulnérabilités")
    print(f"   🔴 Critiques: {stats['critical']}")
    print(f"   🟠 Hautes: {stats['high']}")
    print(f"   🟡 Moyennes: {stats['medium']}")
    print(f"   🟢 Basses: {stats['low']}\n")
    
    # Générer les alertes SOC
    alerts = generate_soc_alerts(report_data)
    
    print(f"🚨 Alertes SOC générées: {len(alerts)}")
    print("="*70 + "\n")
    
    for i, alert in enumerate(alerts, 1):
        print(f"{i}. [{alert['severity']}] {alert['title']}")
        print(f"   CVE: {alert['cve']} | CVSS: {alert['cvss']}")
        print(f"   📝 {alert['description']}")
        print(f"   ✅ {alert['recommendation']}\n")
    
    # Sauvegarder les alertes en JSON
    output_file = Path(xml_file).parent / f"alerts_{report_data['scan_info']['scan_id']}.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump({
            "scan_info": report_data['scan_info'],
            "statistics": report_data['statistics'],
            "alerts": alerts
        }, f, indent=2, ensure_ascii=False)
    
    print("="*70)
    print(f"[✓] Alertes sauvegardées: {output_file}")
    print("="*70)

if __name__ == "__main__":
    main()
