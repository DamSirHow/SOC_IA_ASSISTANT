"""
Vector Store Management (FAISS + HuggingFace Embeddings).
Scripts d'indexation et fonctions de recherche sémantique.
"""
import sys
import os
import shutil
from typing import List, Tuple, Optional

# Ajouter le dossier parent au path pour imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import VECTORSTORE_CONFIG, EMBEDDINGS_CONFIG
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_community.vectorstores import FAISS
from langchain_core.documents import Document

def get_embeddings_model():
    """Initialise le modèle d'embedding HuggingFace."""
    return HuggingFaceEmbeddings(
        model_name=EMBEDDINGS_CONFIG["model_name"],
        model_kwargs=EMBEDDINGS_CONFIG["model_kwargs"],
        encode_kwargs=EMBEDDINGS_CONFIG["encode_kwargs"]
    )

def load_vectorstore() -> Optional[FAISS]:
    """Charge le vectorstore existant (FAISS)."""
    persist_dir = VECTORSTORE_CONFIG["persist_directory"]
    if not os.path.exists(os.path.join(persist_dir, "index.faiss")):
        print(f"[WARN] Vectorstore not found at {persist_dir}. Run utils/vectorstore.py to create it.")
        return None
        
    try:
        return FAISS.load_local(
            folder_path=persist_dir, 
            embeddings=get_embeddings_model(),
            allow_dangerous_deserialization=True # Required for local pickle
        )
    except Exception as e:
        print(f"Error loading FAISS: {e}")
        return None

def search_similar(vectorstore: FAISS, query: str, k: int = 5) -> List[Tuple[Document, float]]:
    """Recherche sémantique avec score."""
    # similarity_search_with_score returns (doc, score) where score is L2 distance (lower is better)
    # FAISS output score is distance.
    return vectorstore.similarity_search_with_score(query, k=k)

def rebuild_index():
    """Réindexe TOUTES les CVEs de la DB SQLite vers FAISS."""
    from data.cve_loader import get_all_cve_descriptions
    
    print("[INFO] Démarrage de l'indexation vectorielle (FAISS)...")
    
    # 1. Charger les données
    cves = get_all_cve_descriptions()
    print(f"[INFO] {len(cves)} CVEs récupérées de SQLite.")
    
    if not cves:
        print("[ERROR] Aucune donnée à indexer.")
        return

    # 2. Préparer les documents LangChain
    documents = []
    for cve in cves:
        # On indexe la description complète
        text = f"{cve['cve_id']} - {cve['description']} - Vendor: {cve['metadata']['vendor']} Product: {cve['metadata']['product']}"
        
        doc = Document(
            page_content=text,
            metadata={
                "cve_id": cve["cve_id"],
                "cvss_score": cve["metadata"]["cvss_score"],
                "vendor": cve["metadata"]["vendor"],
                "epss_score": cve["metadata"]["epss_score"],
                "in_kev": cve["metadata"]["in_kev"]
            }
        )
        documents.append(doc)
    
    # 3. Créer et indexer
    print(f"[INFO] Indexation de {len(documents)} documents (Embedding: {EMBEDDINGS_CONFIG['model_name']})...")
    vectorstore = FAISS.from_documents(
        documents=documents,
        embedding=get_embeddings_model()
    )
    
    # 4. Sauvegarder
    persist_dir = VECTORSTORE_CONFIG["persist_directory"]
    if not os.path.exists(persist_dir):
        os.makedirs(persist_dir)
        
    vectorstore.save_local(persist_dir)
    print(f"[INFO] Indexation terminée et sauvegardée dans {persist_dir}")

if __name__ == "__main__":
    rebuild_index()
