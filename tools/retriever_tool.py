from langchain_core.tools import StructuredTool
from langchain_core.retrievers import BaseRetriever
from langchain_core.documents import Document
from langchain_core.callbacks import CallbackManagerForRetrieverRun
from typing import List, Optional
import sqlite3
import pandas as pd
from config import DATABASE_CONFIG
from utils.vectorstore import load_vectorstore, search_similar

class ServerHybridRetriever(BaseRetriever):
    """
    Retriever Hybride : 
    1. Cherche d'abord les CVEs exactes du serveur (SQL)
    2. Si trouvé -> Recherche vectorielle filtrée sur ces CVEs
    3. Sinon -> Fallback recherche vectorielle globale
    """
    server_name: str
    vectorstore: object 


    def _get_relevant_documents(
        self, query: str, *, run_manager: CallbackManagerForRetrieverRun = None
    ) -> List[Document]:
        # 1. Récupérer les CVEs du serveur depuis la DB
        try:
            conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
            server_cves = pd.read_sql(f"""
                SELECT cve_id FROM server_vulns WHERE server_name = ?
            """, conn, params=(self.server_name,))['cve_id'].tolist()
            conn.close()
        except Exception as e:
            print(f"[WARN] Error fetching server CVEs: {e}")
            server_cves = []

        final_docs = []

        # 2. Stratégie de recherche
        if server_cves:
            print(f"[INFO] Hybrid Search: Filtering on {len(server_cves)} server CVEs...")
            
            # Manual Filtering Strategy: Fetch more, then filter in Python
            # This is more robust than FAISS filter args which vary by version
            results = self.vectorstore.similarity_search_with_score(query, k=100)
            
            for doc, score in results:
                 if doc.metadata.get('cve_id') in server_cves:
                     doc.metadata['similarity_score'] = float(score)
                     final_docs.append(doc)
            
            final_docs = final_docs[:8] # Keep top 8 server relevant docs

        # 3. Fallback (Si aucun résultat serveur ou pas de CVEs serveur)
        if not final_docs:
            print("[INFO] Global Search (Fallback): Server yielded no results.")
            results = self.vectorstore.similarity_search_with_score(query, k=8)
            for doc, score in results:
                doc.metadata['similarity_score'] = float(score)
                final_docs.append(doc)
        
        return final_docs


def get_cve_retriever_tool():
    vectorstore = load_vectorstore()
    
    def search_cve(query: str, server_name: str = "vulnerable-server-01") -> dict:
        if not vectorstore:
            return {"error": "Vectorstore non initialisé"}
        
        retriever = ServerHybridRetriever(server_name=server_name, vectorstore=vectorstore)
        docs = retriever.invoke(query)
        
        formatted_results = []
        for doc in docs:
            formatted_results.append({
                'cve_id': doc.metadata.get('cve_id'),
                'cvss': doc.metadata.get('cvss_score', 0.0),
                'epss': doc.metadata.get('epss_score', 0.0),
                'description': doc.page_content,
                'similarity_score': doc.metadata.get('similarity_score', 0.0),
                'vendor': doc.metadata.get('vendor', 'Unknown')
            })
        
        return {
            'query': query,
            'server_scope': server_name,
            'results': formatted_results,
            'total_found': len(formatted_results),
            'rag_vars': {
                'top_cve': formatted_results[0]['cve_id'] if formatted_results else None,
                'hybrid_search': True
            }
        }
    
    return StructuredTool.from_function(
        func=search_cve,
        name="cve_rag_search",
        description="Recherche hybride. Utilisez 'query' pour la recherche et 'server_name' pour le contexte serveur."
    )
