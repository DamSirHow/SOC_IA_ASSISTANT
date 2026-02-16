#!/bin/bash

# Script d'initialisation pour le système VET RAG

echo "=============================================="
echo "  VET - Système d'Analyse de Vulnérabilités"
echo "    Initialisation de l'environnement RAG"
echo "=============================================="
echo ""

# 1. Vérifier Python
# 1. Vérifier Python
echo "[1] Vérification de Python..."
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python3 n'est pas installé"
    exit 1
fi
echo "[OK] Python3 trouvé : $(python3 --version)"
echo ""

# 2. Activer l'environnement virtuel si disponible
if [ -d "env" ]; then
    echo "[2] Activation de l'environnement virtuel..."
    source env/bin/activate
    echo "[OK] Environnement virtuel activé"
    echo ""
fi

# 3. Installer les dépendances
echo "[3] Installation des dépendances..."
pip install -q -r requirements.txt
if [ $? -ne 0 ]; then
    echo "[ERROR] Erreur lors de l'installation des dépendances"
    exit 1
fi
echo "[OK] Dépendances installées"
echo ""

# 4. Créer les répertoires nécessaires
echo "[4] Création des répertoires..."
mkdir -p data/cve_documents data/chroma_db data/logs
echo "[OK] Répertoires créés"
echo ""

# 5. Vérifier la base de données
echo "[5] Vérification de la base de données..."
if [ -f "data/cve_database.db" ]; then
    CVE_COUNT=$(python3 -c "import sqlite3; conn = sqlite3.connect('data/cve_database.db'); cursor = conn.cursor(); cursor.execute('SELECT COUNT(*) FROM cve'); print(cursor.fetchone()[0]); conn.close()" 2>/dev/null)
    if [ $? -eq 0 ]; then
        echo "[OK] Base de données trouvée ($CVE_COUNT CVE)"
    else
        echo "[INFO] Base de données trouvée mais vide, initialisation..."
        python3 data/cve_loader.py
    fi
else
    echo "[INFO] Base de données non trouvée, initialisation..."
    python3 data/cve_loader.py
    if [ $? -ne 0 ]; then
        echo "[ERROR] Erreur lors de l'initialisation de la base"
        exit 1
    fi
fi

# 5b. Vérifier le Vector Store (FAISS)
echo "[5b] Vérification du Vector Store (RAG)..."
if [ -d "data/chroma_db/index.faiss" ] || [ -f "data/chroma_db/index.faiss" ]; then
    echo "[OK] Vector Store trouvé"
else
    echo "[INFO] Vector Store non trouvé, création..."
    python3 utils/vectorstore.py
fi
echo ""


# 6. Vérifier le modèle LLM
echo "[6] Vérification du modèle LLM..."
MODEL_PATH=$(python3 -c "from config import LLM_CONFIG; print(LLM_CONFIG['model_path'])" 2>/dev/null)
if [ -f "$MODEL_PATH" ]; then
    echo "[OK] Modèle LLM trouvé : $MODEL_PATH"
else
    echo "[WARN] Modèle LLM non trouvé : $MODEL_PATH"
    echo "   Téléchargez le modèle ou modifiez le chemin dans config.py"
fi
echo ""

# 7. Vérifier les logs
echo "[7] Vérification des logs..."
if [ -f "data/logs/access.log" ] || [ -f "data/logs/security.json" ]; then
    echo "[OK] Logs trouvés"
else
    echo "[WARN] Logs non trouvés dans data/logs/"
fi
echo ""

echo "=============================================="
echo "[OK] Initialisation terminée avec succès !"
echo "=============================================="
echo ""
echo "Prochaines étapes :"
echo "   1. Lancez l'interface : ./start.sh"
echo "   2. Ouvrez votre navigateur : http://localhost:8501"
echo ""
echo "Documentation complète : README.md"
echo "=============================================="
