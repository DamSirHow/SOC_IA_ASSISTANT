"""
Configuration centralisée pour le système VET RAG.
"""
import os

# === MODE D'OPÉRATION ===
MODE = "PRODUCTION"

# === CHEMINS DE BASE ===
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
MODELS_DIR = os.path.join(BASE_DIR, "models")

# === CONFIGURATION DU MODÈLE LLM ===
LLM_CONFIG = {
    # Modèle recommandé : Llama 3.1 8B (Plus puissant pour l'analyse complexe)
    "model_path": os.path.join(MODELS_DIR, "Meta-Llama-3.1-8B-Instruct-Q5_K_M.gguf"),
    "temperature": 0.1,
    "n_ctx": 8192,      
    "n_batch": 512,
    "n_gpu_layers": -1,    # -1 = tout sur GPU local
    "n_threads": 8,
    "max_tokens": 1024,
    "verbose": False,
    "repeat_penalty": 1.2,
}

# === CONFIGURATION ML (XGBoost) ===
ML_CONFIG = {
    "model_path": os.path.join(MODELS_DIR, "vmc_xgboost.pkl"),
    "encoders_path": os.path.join(MODELS_DIR, "vmc_xgboost.pkl.encoders"),
    "feature_names": ['cvss_score', 'epss_score', 'in_kev', 'vendor_encoded', 'cwe_encoded'],
    "threshold_confidence": 0.7
}

# === CONFIGURATION DES EMBEDDINGS ===
EMBEDDINGS_CONFIG = {
    "model_name": "sentence-transformers/all-MiniLM-L6-v2",
    "model_kwargs": {
        "device": "cpu",
    },
    "encode_kwargs": {
        "normalize_embeddings": True,
        "batch_size": 128,
    }
}

# === CONFIGURATION DU VECTORSTORE (CHROMA) ===
VECTORSTORE_CONFIG = {
    "persist_directory": os.path.join(DATA_DIR, "chroma_db"),
    "collection_name": "cve_descriptions",
    "embedding_function": None,  # Sera défini dynamiquement
}

# === CONFIGURATION DU RETRIEVER ===
RETRIEVER_CONFIG = {
    "search_type": "similarity_score_threshold",
    "search_kwargs": {
        "k": 10,
        "score_threshold": 0.4,
    }
}

# === CONFIGURATION DE LA BASE DE DONNÉES ===
DATABASE_CONFIG = {
    "db_path": os.path.join(DATA_DIR, "cve_database.db"),
}

# === CONFIGURATION DE L'AGENT ===
AGENT_CONFIG = {
    "verbose": False,
    "max_iterations": 10,
    "handle_parsing_errors": True,
}


