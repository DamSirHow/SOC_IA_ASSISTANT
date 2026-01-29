#!/bin/bash

# Script de scan OpenVAS du serveur vulnérable
# Génère un rapport XML dans /reports

TARGET_IP="${1:-127.0.0.1}"
TARGET_PORT="${2:-8000}"
REPORT_DIR="/reports"
SCANS_DIR="/scans"

mkdir -p "$REPORT_DIR" "$SCANS_DIR"

echo "[*] Service OpenVAS Scanner - Générateur de rapports XML"
echo "[*] Cible: $TARGET_IP:$TARGET_PORT"
echo ""

# Attendre le démarrage du service
echo "[*] Initiation du scan..."
sleep 2

# Lancer le générateur de rapports
python3 /scripts/generate_report.py

if [ $? -eq 0 ]; then
    echo ""
    echo "[✓] Scan et génération de rapport complétés"
    echo "[✓] Les rapports sont disponibles dans: $REPORT_DIR"
    ls -lh "$REPORT_DIR"/*.xml 2>/dev/null || echo "Aucun rapport trouvé"
else
    echo "[!] Erreur lors du scan"
    exit 1
fi

