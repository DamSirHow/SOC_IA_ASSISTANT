#!/bin/bash

# Script complet : Scan OpenVAS → Génération XML → Alertes JSON pour SOC-AI

set -e

CONTAINER="openvas"
REPORTS_DIR="./openvas/reports"

echo "╔════════════════════════════════════════════════════════════╗"
echo "║   🔍 Pipeline OpenVAS → SOC-AI                            ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

# Vérifier que le conteneur est en cours d'exécution
if ! docker ps | grep -q "$CONTAINER"; then
    echo "[*] Démarrage du conteneur OpenVAS..."
    docker compose up -d openvas
    sleep 3
fi

echo "[1/3] 📡 Génération du rapport de scan XML..."
SCAN_OUTPUT=$(docker exec "$CONTAINER" python3 /scripts/generate_report.py)
echo "$SCAN_OUTPUT"

# Extraire l'ID du scan depuis la sortie
SCAN_ID=$(echo "$SCAN_OUTPUT" | grep "Scan ID:" | sed 's/.*Scan ID: //')

if [ -z "$SCAN_ID" ]; then
    echo "[!] Erreur: Impossible d'extraire l'ID du scan"
    exit 1
fi

LATEST_XML="/reports/scan_${SCAN_ID}.xml"

echo "[2/3] 🤖 Analyse du rapport et génération d'alertes SOC..."
docker exec "$CONTAINER" python3 /scripts/parse_xml_for_soc.py "$LATEST_XML"

# Récupérer le fichier JSON correspondant
SCAN_ID=$(basename "$LATEST_XML" .xml | sed 's/scan_//')
JSON_FILE="$REPORTS_DIR/alerts_${SCAN_ID}.json"

echo ""
echo "[3/3] 📊 Résumé du scan:"
echo "────────────────────────────────────────────────────────────"

if [ -f "$JSON_FILE" ]; then
    echo "✓ Rapport XML: $(basename $LATEST_XML)"
    echo "✓ Alertes JSON: $(basename $JSON_FILE)"
    echo ""
    
    # Afficher les statistiques depuis le JSON
    if command -v jq &> /dev/null; then
        echo "Statistiques:"
        jq -r '.statistics | "  Total: \(.total)\n  Critiques: \(.critical)\n  Hautes: \(.high)\n  Moyennes: \(.medium)"' "$JSON_FILE"
        echo ""
        echo "Alertes générées: $(jq '.alerts | length' "$JSON_FILE")"
    else
        echo "(Installer 'jq' pour voir les statistiques détaillées)"
    fi
else
    echo "⚠ Fichier JSON non trouvé: $JSON_FILE"
fi

echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║   ✅ Pipeline terminé avec succès !                       ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "📁 Fichiers disponibles dans: $REPORTS_DIR"
ls -lh "$REPORTS_DIR" | tail -5
