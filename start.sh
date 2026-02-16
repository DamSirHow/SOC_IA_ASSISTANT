#!/bin/bash
# Script de démarrage pour VET RAG

echo "=============================================="
echo "VET - Vulnerability Exploitation Tool"
echo "Système d'Analyse de Vulnérabilités RAG"
echo "=============================================="
echo ""

# Activer l'environnement virtuel si disponible
if [ -d "env" ]; then
    echo "[INFO] Activation de l'environnement virtuel..."
    source env/bin/activate
    echo "[OK] Environnement virtuel activé"
    echo ""
fi

# Vérifier que la base de données existe
if [ ! -f "data/cve_database.db" ]; then
    echo "[WARN] Base de données non trouvée"
    echo "[INFO] Initialisation du système..."
    bash ./init_rag_system.sh
    if [ $? -ne 0 ]; then
        echo "[ERROR] Erreur lors de l'initialisation"
        exit 1
    fi
    echo ""
fi

# Mise à jour des scores EPSS via l'API FIRST.org
echo "[INFO] Mise à jour des scans et scores EPSS..."
python3 data/trivy_loader.py --update

echo "[INFO] Parsing et centralisation des logs..."
if [[ "$*" == *"--logs"* ]]; then
    python3 data/log_parser.py
fi
echo ""

# Démarrer Streamlit
echo "[INFO] Lancement de l'interface Streamlit"
echo "----------------------------------------------"
echo ""
echo "Interface accessible sur: http://localhost:8501"
echo ""
echo "Pour arrêter: Ctrl+C"
echo "=============================================="
echo ""

streamlit run streamlit_app.py
