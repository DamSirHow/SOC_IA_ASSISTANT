# VET - Vulnerability Exploration Tool

## Description
VET est un outil complet d'exploration de vulnérabilités conçu pour aider les analystes SOC à prioriser et gérer les vulnérabilités. Il exploite le Machine Learning (XGBoost) et un système RAG (Retrieval-Augmented Generation) pour fournir des analyses de sécurité contextuelles.

## Structure du Projet

```
VET/
├── config.py               # Configuration centralisée (LLM, ML, DB, Chemins)
├── data_engine.py          # Ingestion de données et moteur de scoring VMC/ML
├── detection_engine.py     # Moteur de détection de traces d'exploitation dans les logs
├── priority_engine.py      # Logique de priorisation principale (Arbre de décision VMC)
├── security_llm.py         # Agent RAG principal (LangChain + Llama 3.1 8B)
├── streamlit_app.py        # Interface Web (Streamlit)
├── init_rag_system.sh      # Script d'initialisation de l'environnement RAG
├── start.sh                # Script de démarrage
├── requirements.txt        # Dépendances du projet
├── data/                   # Stockage des données (SQLite, ChromaDB, Logs)
├── models/                 # Stockage des modèles ML (XGBoost, GGUF LLM)
├── prompts/
│   └── security_prompts.py # Templates de prompts centralisés pour le LLM
├── reports/                # Stockage des rapports PDF générés
├── tools/                  # Outils de l'agent
│   ├── retriever_tool.py   # Recherche hybride (SQL + Vectorielle)
│   ├── risk_calculator.py  # Calculateur de score de risque (EPSS + Logs)
│   ├── soc_recommender.py  # Recommandations basées sur le LLM
│   ├── soc_summary.py      # Générateur de rapports PDF
│   └── vmc_tool.py         # Outil de scoring VMC
└── utils/                  # Modules utilitaires
    ├── log_analyzer.py     # Logique d'analyse des logs de sécurité
    └── vectorstore.py      # Gestion de la base vectorielle (FAISS/Chroma)
```

## Installation & Utilisation
1.  **Initialisation** : Exécutez `./init_rag_system.sh` pour configurer l'environnement et la base de données.
2.  **Démarrage** : Exécutez `./start.sh --logs` la première fois pour charger la normalisation des logs, puis `./start.sh` pour lancer l'interface.

## Composants Principaux
-   **Security LLM** : Orchestre l'analyse en utilisant LangChain.
-   **Priority Engine** : Implémente l'arbre de décision VMC pour la priorisation initiale.
-   **Data Engine** : Gère le chargement des données et connecte la couche ML.
-   **Vector Store** : Gère la base de données vectorielle (FAISS/Chroma) pour le RAG.
-   **Log Analyzer** : Analyse les logs de sécurité pour trouver des traces d'exploitation.

## Outils
-   **Retriever Tool** : Recherche hybride (SQL + Vectorielle).
-   **SOC Recommender** : Recommandations basées sur le LLM.
-   **Risk Calculator** : Calcule des scores de risque dynamiques basés sur l'EPSS et les preuves dans les logs.
-   **SOC Summary** : Générateur de rapports PDF.
-   **VMC Tool** : Outil de scoring VMC.
