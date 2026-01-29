#!/bin/bash

# Script d'orchestration pour lancer les scans OpenVAS et générer les rapports XML

set -e

OPENVAS_CONTAINER="openvas"
REPORTS_DIR="./openvas/reports"

echo "========================================"
echo "🔍 OpenVAS - Orchestration de scans"
echo "========================================"
echo ""

# Vérifier que le conteneur est en cours d'exécution
if ! docker ps | grep -q "$OPENVAS_CONTAINER"; then
    echo "[!] Le conteneur OpenVAS n'est pas en cours d'exécution"
    echo "[*] Démarrage des conteneurs..."
    docker compose up -d openvas 2>&1 | head -20
    echo ""
    sleep 5
fi

echo "[✓] Conteneur OpenVAS détecté"
echo "[*] Attente du démarrage complet..."
sleep 3

echo "[*] Génération du rapport de scan XML..."
echo ""

docker exec "$OPENVAS_CONTAINER" python3 /scripts/generate_report.py

echo ""
echo "========================================"
echo "[✓] Rapports disponibles dans: $REPORTS_DIR"
echo "========================================"

if [ -d "$REPORTS_DIR" ]; then
    ls -lh "$REPORTS_DIR"/*.xml 2>/dev/null || echo "Aucun rapport trouvé"
else
    echo "Répertoire de rapports n'existe pas encore"
fi

echo ""
echo "[✓] Scans terminés!"

