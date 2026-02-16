"""
SOC Summary Tool - Génère rapports complets .md → PDF via Pandoc.
"""
import os
import json
import datetime
import subprocess
from pathlib import Path
from langchain_core.tools import tool
from typing import Dict

# Créer dossiers reports
REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)
CVES_DIR = REPORTS_DIR / "CVEs"
CVES_DIR.mkdir(exist_ok=True)

def _convert_to_pdf(md_path: Path, pdf_path: Path):
    """
    Convertit un fichier Markdown en PDF via Pandoc.
    Essaie d'abord via xelatex, puis fallback sur le moteur par défaut.
    """
    try:
        # Tentative 1 : avec xelatex (meilleur rendu)
        cmd = ["pandoc", str(md_path), "-o", str(pdf_path)]
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError:
        # Tentative 2 : fallback sans spécifier le moteur
        try:
            cmd = ["pandoc", str(md_path), "-o", str(pdf_path)]
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Erreur Pandoc: {e.stderr}")
            
    if not pdf_path.exists():
        raise RuntimeError("Échec conversion PDF: Le fichier n'a pas été généré.")

@tool
def generate_soc_summary(report_type: str = "full", cve_id: str = None, server_name: str = None) -> str:
    """
    Génère rapport SOC complet (.md → PDF via Pandoc).
    
    Args:
        report_type: 'full' (serveur complet) ou 'cve' (vuln précise)
        cve_id: CVE-ID pour rapport ciblé (ex: CVE-2023-XXXX)
        server_name: Serveur cible
    
    Returns: 
        Nom du fichier PDF généré
    """
    from data_engine import get_all_servers
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    
    if report_type == "cve" and cve_id:
        # Rapport CVE unique → reports/CVEs/
        filename = f"rapport_{cve_id}_{timestamp}"
        md_path = CVES_DIR / f"{filename}.md"
        pdf_path = CVES_DIR / f"{filename}.pdf"
        _generate_cve_report(cve_id, server_name or get_all_servers()[0], md_path, pdf_path)
        return str(pdf_path)
    
    else:
        # Rapport serveur complet → reports/
        server = server_name or get_all_servers()[0]
        filename = f"rapport_{server}_{timestamp}"
        md_path = REPORTS_DIR / f"{filename}.md"
        pdf_path = REPORTS_DIR / f"{filename}.pdf"
        _generate_full_report(server, md_path, pdf_path)
        return str(pdf_path)


def _generate_full_report(server: str, md_path: Path, pdf_path: Path):
    """Génère rapport serveur complet."""
    from data_engine import get_all_servers
    from tools.vmc_tool import get_vmc_priorities
    
    # Collecte données, 50 vulnérabilités MAX
    result = get_vmc_priorities.invoke({'limit': 50, 'rag_mode': False})
    top_vulns = result.get('vmc_priorities', [])
    
    # Génération Markdown
    md_content = f"""# Rapport SOC - {server}
**Généré le {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}**

---

## Résumé Exécutif

Ce rapport présente l'analyse de sécurité complète du serveur **{server}**.

## Top 10 Vulnérabilités Critiques

"""
    
    for i, vuln in enumerate(top_vulns[:10], 1):
        cve_id = vuln.get('cve_id', 'N/A')
        epss = vuln.get('epss_score', 0)
        kev = vuln.get('in_kev', False)
        cvss = vuln.get('cvss_score', 0)
        
        md_content += f"""### {i}. {cve_id}
- **CVSS Score**: {cvss}
- **EPSS**: {epss:.4f}
- **KEV**: {'Oui' if kev else 'Non'}

"""
    
    md_content += f"""
---

##  Données brutes (JSON)

```json
{json.dumps(top_vulns, indent=2, ensure_ascii=False)}
```

---

*Rapport généré automatiquement par Security Assistant*
"""
    
    # Écriture Markdown
    with open(md_path, 'w', encoding='utf-8') as f:
        f.write(md_content)
    
    # Conversion PDF via fonction dédiée
    _convert_to_pdf(md_path, pdf_path)


def _generate_cve_report(cve_id: str, server: str, md_path: Path, pdf_path: Path):
    """Génère rapport CVE ciblé."""
    from data_engine import score_vulnerability
    from utils.log_analyzer import SecurityLogAnalyzer
    from tools.soc_recommender import get_soc_recommendations
    
    # Collecte données
    cve_data = score_vulnerability(cve_id, server)
    log_analyzer = SecurityLogAnalyzer()
    logs = log_analyzer.analyze_logs(server, f"CVE {cve_id}", "2024-01-01")
    
    try:
        recs_dict = get_soc_recommendations.invoke({"cve_id": cve_id, "server_name": server})
        recs = recs_dict.get('recommendations', "Aucune recommandation disponible")
    except:
        recs = "Aucune recommandation disponible"
    
    # Génération Markdown
    md_content = f"""# Rapport CVE - {cve_id}
**Serveur : {server}**  
**Généré le {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}**

---

## Évaluation de la vulnérabilité

```json
{json.dumps(cve_data, indent=2, ensure_ascii=False)}
```

## Analyse des logs

**Exploitation détectée** : {logs.get('exploitation_detected', False)}  
**Activité suspecte** : {logs.get('suspicious_activity_detected', False)}  
**Nombre de tentatives** : {logs.get('suspicious_count', 0)}

### Détails
```json
{json.dumps(logs, indent=2, ensure_ascii=False)}
```

## Recommandations SOC

{recs}

---

*Rapport généré automatiquement par Security Assistant*
"""
    
    # Écriture Markdown
    with open(md_path, 'w', encoding='utf-8') as f:
        f.write(md_content)
    
    # Conversion PDF via fonction dédiée
    _convert_to_pdf(md_path, pdf_path)
