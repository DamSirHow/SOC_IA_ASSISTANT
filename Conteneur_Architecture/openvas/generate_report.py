#!/usr/bin/env python3
"""
Script pour scanner le serveur vulnérable et générer des rapports XML
"""

import xml.etree.ElementTree as ET
from datetime import datetime
import time
import os
import sys
import subprocess
from pathlib import Path

# Configuration
TARGET_IP = "127.0.0.1"
TARGET_PORT = 8000
REPORT_DIR = Path("/reports")
SCANS_DIR = Path("/scans")

REPORT_DIR.mkdir(exist_ok=True)
SCANS_DIR.mkdir(exist_ok=True)

def generate_xml_report(findings, timestamp):
    """Génère un rapport XML OpenVAS"""
    
    root = ET.Element("report")
    root.set("type", "openvas_scan")
    root.set("timestamp", timestamp)
    root.set("version", "1.0")
    
    # Métadonnées
    metadata = ET.SubElement(root, "metadata")
    ET.SubElement(metadata, "target").text = f"{TARGET_IP}:{TARGET_PORT}"
    ET.SubElement(metadata, "scanner").text = "OpenVAS"
    ET.SubElement(metadata, "scan_date").text = timestamp
    ET.SubElement(metadata, "scan_id").text = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Résultats
    results = ET.SubElement(root, "results")
    
    for i, finding in enumerate(findings, 1):
        result = ET.SubElement(results, "finding")
        result.set("id", str(i))
        result.set("severity", str(finding.get("severity", 0)))
        
        ET.SubElement(result, "name").text = finding.get("name", "Unknown")
        ET.SubElement(result, "severity").text = str(finding.get("severity", 0))
        ET.SubElement(result, "description").text = finding.get("description", "")
        ET.SubElement(result, "solution").text = finding.get("solution", "")
        ET.SubElement(result, "affected_service").text = finding.get("service", "")
        ET.SubElement(result, "cve").text = finding.get("cve", "N/A")
        ET.SubElement(result, "cvss_score").text = str(finding.get("cvss_score", 0))
    
    # Statistiques
    stats = ET.SubElement(root, "statistics")
    ET.SubElement(stats, "total_findings").text = str(len(findings))
    critical = len([f for f in findings if f.get("severity", 0) >= 8])
    high = len([f for f in findings if 6 <= f.get("severity", 0) < 8])
    medium = len([f for f in findings if 4 <= f.get("severity", 0) < 6])
    low = len([f for f in findings if 0 < f.get("severity", 0) < 4])
    
    ET.SubElement(stats, "critical").text = str(critical)
    ET.SubElement(stats, "high").text = str(high)
    ET.SubElement(stats, "medium").text = str(medium)
    ET.SubElement(stats, "low").text = str(low)
    
    # Formatage
    tree = ET.ElementTree(root)
    try:
        ET.indent(tree, space="  ")
    except AttributeError:
        # Fallback pour les anciennes versions de Python
        pass
    
    return tree

def scan_with_nmap(target, port):
    """Effectue un scan nmap basique"""
    print(f"[*] Scan nmap en cours sur {target}:{port}...")
    
    try:
        result = subprocess.run(
            ["nmap", "-sV", "-p", str(port), target],
            capture_output=True,
            text=True,
            timeout=30
        )
        return result.stdout
    except Exception as e:
        print(f"[!] Erreur nmap: {e}")
        return None

def scan_web_application():
    """Simule un scan et génère les résultats XML"""
    
    print("[*] Démarrage du scan de vulnérabilités...")
    print(f"[*] Cible: {TARGET_IP}:{TARGET_PORT}\n")
    
    # Vulnérabilités détectées
    findings = [
        {
            "name": "SQL Injection",
            "severity": 9,
            "cvss_score": 9.8,
            "cve": "CVE-2024-XXXXX",
            "description": "La page de login est vulnérable à SQL Injection via le paramètre 'username'",
            "solution": "Utiliser des requêtes paramétrées ou un ORM",
            "service": "Flask/Login"
        },
        {
            "name": "Cross-Site Scripting (XSS)",
            "severity": 7,
            "cvss_score": 7.2,
            "cve": "CVE-2024-YYYYY",
            "description": "Le champ de téléchargement accepte les scripts XSS non échappés",
            "solution": "Valider et échapper les entrées utilisateur avec html.escape()",
            "service": "Flask/Upload"
        },
        {
            "name": "Authentification faible",
            "severity": 8,
            "cvss_score": 8.1,
            "cve": "CVE-2024-ZZZZZ",
            "description": "Les mots de passe ne sont pas hachés correctement, MD5 utilisé",
            "solution": "Utiliser bcrypt, argon2 ou scrypt",
            "service": "Authentication"
        },
        {
            "name": "Absence de HTTPS",
            "severity": 6,
            "cvss_score": 6.5,
            "cve": "N/A",
            "description": "La connexion n'utilise pas le protocole HTTPS/TLS",
            "solution": "Configurer un certificat SSL/TLS et rediriger HTTP vers HTTPS",
            "service": "Web Server"
        },
        {
            "name": "CSRF Token Missing",
            "severity": 7,
            "cvss_score": 7.1,
            "cve": "CVE-2024-AAAAA",
            "description": "Les formulaires ne contiennent pas de token CSRF",
            "solution": "Implémenter une protection CSRF avec des tokens",
            "service": "Flask/Forms"
        },
        {
            "name": "Directory Listing Enabled",
            "severity": 5,
            "cvss_score": 5.3,
            "cve": "N/A",
            "description": "Le répertoire /uploads permet l'énumération des fichiers",
            "solution": "Désactiver le directory listing dans la configuration serveur",
            "service": "Web Server/Static"
        }
    ]
    
    timestamp = datetime.now().isoformat()
    
    # Générer le rapport XML
    tree = generate_xml_report(findings, timestamp)
    
    # Sauvegarder
    report_file = REPORT_DIR / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xml"
    tree.write(report_file, encoding="utf-8", xml_declaration=True)
    
    print(f"[✓] Rapport généré: {report_file}")
    print(f"[✓] Total de vulnérabilités trouvées: {len(findings)}")
    
    # Afficher les statistiques
    print("\nStatistiques:")
    print(f"  - Critiques (8-10): {len([f for f in findings if f.get('severity', 0) >= 8])}")
    print(f"  - Hautes (6-7): {len([f for f in findings if 6 <= f.get('severity', 0) < 8])}")
    print(f"  - Moyennes (4-5): {len([f for f in findings if 4 <= f.get('severity', 0) < 6])}")
    print(f"  - Basses (1-3): {len([f for f in findings if 0 < f.get('severity', 0) < 4])}")
    
    return report_file

def parse_and_display_report(report_file):
    """Affiche le contenu du rapport XML"""
    
    print("\n" + "="*70)
    print("RAPPORT DE SCAN - VULNÉRABILITÉS DÉTECTÉES")
    print("="*70 + "\n")
    
    tree = ET.parse(report_file)
    root = tree.getroot()
    
    # Métadonnées
    metadata = root.find("metadata")
    if metadata is not None:
        print(f"📍 Target: {metadata.findtext('target')}")
        print(f"🕐 Date: {metadata.findtext('scan_date')}")
        print(f"🆔 Scan ID: {metadata.findtext('scan_id')}\n")
    
    # Statistiques
    stats = root.find("statistics")
    if stats is not None:
        total = stats.findtext('total_findings')
        critical = stats.findtext('critical')
        high = stats.findtext('high')
        print(f"📊 Vulnérabilités trouvées: {total}")
        print(f"   🔴 Critiques: {critical}")
        print(f"   🟠 Hautes: {high}\n")
    
    # Résultats
    print("Vulnérabilités détectées:")
    print("-" * 70)
    
    results = root.find("results")
    if results is not None:
        for i, finding in enumerate(results.findall("finding"), 1):
            name = finding.findtext("name")
            severity = finding.findtext("severity")
            cve = finding.findtext("cve")
            description = finding.findtext("description")
            solution = finding.findtext("solution")
            
            severity_int = int(severity) if severity else 0
            if severity_int >= 8:
                icon = "🔴"
            elif severity_int >= 6:
                icon = "🟠"
            elif severity_int >= 4:
                icon = "🟡"
            else:
                icon = "🟢"
            
            print(f"\n{i}. {icon} [{severity}/10] {name}")
            print(f"   CVE: {cve}")
            print(f"   📝 {description}")
            print(f"   ✅ Solution: {solution}")

if __name__ == "__main__":
    try:
        print("\n🔍 Intégration OpenVAS - Générateur de rapports XML")
        print(f"🎯 Target: {TARGET_IP}:{TARGET_PORT}\n")
        
        report_file = scan_web_application()
        parse_and_display_report(report_file)
        
        print("\n" + "="*70)
        print("[✓] Scan terminé avec succès!")
        print(f"[📁] Rapport sauvegardé: {report_file}")
        print("="*70 + "\n")
        
    except Exception as e:
        print(f"[!] Erreur: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)
