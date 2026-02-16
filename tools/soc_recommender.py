"""
Outil C - SOC Recommender DYNAMIQUE avec PromptTemplate RAG.
"""
from langchain_core.tools import tool
from langchain_core.prompts import ChatPromptTemplate, PromptTemplate
from langchain_community.chat_models import ChatLlamaCpp
import sqlite3
from typing import Dict
from config import LLM_CONFIG, DATABASE_CONFIG

from prompts.security_prompts import RECOMMENDATION_TEMPLATES

_llm_recommender = None
def get_llm_recommender():
    global _llm_recommender
    if _llm_recommender is None:
        config = LLM_CONFIG.copy()
        config['temperature'] = 0.2
        _llm_recommender = ChatLlamaCpp(**config)
    return _llm_recommender

@tool
def get_soc_recommendations(cve_id: str, server_name: str, rag_context: Dict = None) -> Dict:
    """
    Recommandations SOC avec variables RAG dynamiques.
    """
    try:
        from data_engine import score_vulnerability
        
        # Récupération données via moteur central (VMC inclus)
        vulnerability_data = score_vulnerability(cve_id, server_name)
        if "error" in vulnerability_data:
             return {"error": f"Données manquantes pour {cve_id}"}
             
        # Extraction VMC
        priority = vulnerability_data.get('vmc_priority', 'UNKNOWN')
        risk_level = priority # Alias for prompt compatibility
        cvss = vulnerability_data.get('cvss_score', 0)
        epss = vulnerability_data.get('epss_score', 0)
        in_kev = vulnerability_data.get('in_kev', False)
        description = vulnerability_data.get('description', '')
        
        # Mapping VMC -> Recommendation Priority
        # P0 = KEV or Critical
        rec_priority = "P0" if in_kev or priority == "CRITICAL" else ("P1" if priority == "HIGH" else "P2")
        
        # RAG : Variables pour prompt
        rag_vars = {
            "cve_id": cve_id,
            "server_name": server_name,
            "cvss": cvss,
            "risk_level": priority, # VMC Priority (CRITICAL, HIGH...)
            "priority": rec_priority, # P0/P1
            "description": description,
            "context": rag_context or {},
            "risk_summary": f"VMC: {priority} (CVSS {cvss}, EPSS {epss:.4f})"
        }
        
        # Prompt dynamique selon priorité
        llm = get_llm_recommender()
        prompt_template = RECOMMENDATION_TEMPLATES.get(f'{rec_priority.lower()}_kev' if in_kev else f'{rec_priority.lower()}_high', 
                                                     RECOMMENDATION_TEMPLATES['p1_high'])
        
        
        prompt = prompt_template.format(**rag_vars)
        messages = [
            ("system", "Tu es un expert SOC. Actions CONCRÈTES uniquement."),
            ("human", prompt)
        ]
        
        response = llm.invoke(messages)
        
        return {
            "recommendations": response.content,
            "rag_vars": rag_vars,  # Pour chaîne RAG suivante
            "priority": priority,
            "actions_count": len(response.content.split('\n'))
        }
        
    except Exception as e:
        return {"error": str(e), "rag_vars": {}}
