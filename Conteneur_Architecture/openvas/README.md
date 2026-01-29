# 🔍 Intégration OpenVAS - Génération de rapports XML

## Description

OpenVAS (Open Vulnerability Assessment System) est intégré pour scanner le serveur vulnérable et générer des rapports XML des vulnérabilités détectées. Ces rapports sont ensuite analysés pour produire des alertes JSON consommables par le SOC-AI.

## 📁 Structure

```
openvas/
├── Dockerfile                 # Image OpenVAS personnalisée
├── generate_report.py         # Générateur de rapports XML
├── parse_xml_for_soc.py       # Parser XML → JSON pour SOC-AI
├── scan_server.sh            # Script de scan
├── README.md                 # Ce fichier
├── reports/                  # Répertoire des rapports (généré)
│   ├── scan_*.xml           # Rapports XML OpenVAS
│   └── alerts_*.json        # Alertes JSON pour SOC-AI
└── scans/                    # Répertoire des scans (généré)
```

## 🚀 Utilisation rapide

### Pipeline complet (recommandé)

```bash
cd Conteneur_Architecture
bash openvas_to_soc_pipeline.sh
```

Ce script exécute automatiquement :
1. 📡 Scan OpenVAS → Génération du rapport XML
2. 🤖 Analyse du rapport → Génération d'alertes JSON
3. 📊 Affichage du résumé

### Étapes manuelles

#### 1. Démarrer le conteneur OpenVAS

```bash
docker compose up -d openvas
```

#### 2. Générer un rapport XML

```bash
docker exec openvas python3 /scripts/generate_report.py
```

#### 3. Analyser le rapport et générer les alertes

```bash
docker exec openvas python3 /scripts/parse_xml_for_soc.py /reports/scan_XXXXXX.xml
```

#### 4. Récupérer les fichiers

```bash
# Copier localement
docker cp openvas:/reports ./rapports_openvas

# Ou consulter directement
ls -lh openvas/reports/
```

## 📊 Format des rapports

### Rapport XML (scan_*.xml)

```xml
<?xml version='1.0' encoding='utf-8'?>
<report type="openvas_scan" timestamp="..." version="1.0">
  <metadata>
    <target>127.0.0.1:8000</target>
    <scanner>OpenVAS</scanner>
    <scan_date>2026-01-29T...</scan_date>
    <scan_id>20260129_HHMMSS</scan_id>
  </metadata>
  <results>
    <finding id="1" severity="9">
      <name>SQL Injection</name>
      <severity>9</severity>
      <description>La page de login est vulnérable...</description>
      <solution>Utiliser des requêtes paramétrées...</solution>
      <affected_service>Flask/Login</affected_service>
      <cve>CVE-2024-XXXXX</cve>
      <cvss_score>9.8</cvss_score>
    </finding>
  </results>
  <statistics>
    <total_findings>6</total_findings>
    <critical>2</critical>
    <high>3</high>
    <medium>1</medium>
    <low>0</low>
  </statistics>
</report>
```

### Alertes JSON (alerts_*.json)

```json
{
  "scan_info": {
    "target": "127.0.0.1:8000",
    "scanner": "OpenVAS",
    "scan_date": "2026-01-29T...",
    "scan_id": "20260129_HHMMSS"
  },
  "statistics": {
    "total": 6,
    "critical": 2,
    "high": 3,
    "medium": 1,
    "low": 0
  },
  "alerts": [
    {
      "timestamp": "2026-01-29T...",
      "type": "vulnerability",
      "severity": "CRITICAL",
      "source": "OpenVAS",
      "title": "SQL Injection",
      "description": "La page de login est vulnérable...",
      "cve": "CVE-2024-XXXXX",
      "cvss": 9.8,
      "target": "127.0.0.1:8000",
      "recommendation": "Utiliser des requêtes paramétrées..."
    }
  ]
}
```

## 🔗 Intégration avec le SOC-AI

Le SOC-AI peut analyser les fichiers JSON générés :

```python
import json

# Charger les alertes
with open('openvas/reports/alerts_20260129_HHMMSS.json') as f:
    data = json.load(f)

# Filtrer les alertes critiques
critical_alerts = [
    alert for alert in data['alerts'] 
    if alert['severity'] == 'CRITICAL'
]

# Générer des actions
for alert in critical_alerts:
    print(f"🚨 {alert['title']} - CVE: {alert['cve']}")
    print(f"   Recommandation: {alert['recommendation']}")
```

## 🔧 Configuration personnalisée

### Modifier la cible du scan

Éditer [generate_report.py](generate_report.py#L13-L14) :

```python
TARGET_IP = "127.0.0.1"
TARGET_PORT = 8000
```

### Ajouter des vulnérabilités personnalisées

Dans [generate_report.py](generate_report.py#L105-L123), ajouter :

```python
findings = [
    {
        "name": "Nouvelle vulnérabilité",
        "severity": 8,
        "cvss_score": 8.5,
        "cve": "CVE-2024-12345",
        "description": "Description de la vulnérabilité",
        "solution": "Solution recommandée",
        "service": "Service affecté"
    },
    # ... autres vulnérabilités
]
```

### Personnaliser les seuils d'alertes

Dans [parse_xml_for_soc.py](parse_xml_for_soc.py#L45-L47), modifier :

```python
# Générer une alerte si sévérité >= 7 (par défaut)
if vuln["severity"] >= 6:  # Changer le seuil ici
    ...
```

## 📋 Commandes utiles

```bash
# Voir les logs du conteneur
docker logs openvas

# Lister tous les rapports
ls -lh openvas/reports/

# Compter les vulnérabilités critiques
grep -o "CRITICAL" openvas/reports/alerts_*.json | wc -l

# Afficher un rapport XML formaté
cat openvas/reports/scan_*.xml | xmllint --format -

# Extraire les CVE d'un rapport JSON
jq -r '.alerts[].cve' openvas/reports/alerts_*.json
```

## 📚 Ressources

- [OpenVAS Documentation](https://docs.openvas.io/)
- [CVSS Score Calculator](https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator)
- [CVE Database](https://cve.mitre.org/)

## 🐛 Dépannage

### Le conteneur ne démarre pas

```bash
docker compose down
docker compose up -d openvas
docker logs openvas
```

### Aucun rapport généré

```bash
# Vérifier les permissions
docker exec openvas ls -la /reports

# Créer le répertoire si nécessaire
docker exec openvas mkdir -p /reports
```

### Erreur lors de l'analyse XML

```bash
# Vérifier que le fichier XML existe
docker exec openvas ls /reports/

# Tester le parser
docker exec openvas python3 /scripts/parse_xml_for_soc.py /reports/scan_*.xml
```
