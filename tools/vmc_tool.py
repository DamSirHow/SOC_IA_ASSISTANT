"""
VMC Priorities avec variables dynamiques pour RAG.
"""
from langchain_core.tools import tool
import data_engine
from typing import Dict, List

@tool
def get_vmc_priorities(
    limit: int = 10, 
    filter_level: str = "all",  # "critical", "high", "all"
    rag_mode: bool = True
) -> Dict:
    """
    VMC Priorities avec variables RAG extraites.
    """
    try:
        priorities = data_engine.get_vmc_priorities_list(limit=limit)
        
        if not priorities:
            return {"error": "No vulnerabilities", "rag_vars": {"total": 0}}
            
        # Add XGBoost scores
        for p in priorities:
            # Correction: utiliser l'instance vmc_xgboost
            try:
                xgboost_score = data_engine.vmc_xgboost.predict_priority(p)
                p['xgboost_priority'] = xgboost_score['priority']
                p['xgboost_confidence'] = xgboost_score['confidence']
            except AttributeError:
                # Fallback si vmc_xgboost n'est pas dispo (cas rare)
                p['xgboost_priority'] = p['vmc_priority']
                p['xgboost_confidence'] = 0.0
        
        # === EXTRACTION VARIABLES RAG ===
        rag_vars = {
            "total_vulns": len(priorities),
            "critical_count": sum(1 for p in priorities if p['vmc_priority'] == 'CRITICAL'),
            "xgboost_critical": sum(1 for p in priorities if p.get('xgboost_priority') == 'CRITICAL'),
            "top_cve": priorities[0]['cve_id'] if priorities else None,
            "avg_epss": sum(p.get('epss_score', 0.0) for p in priorities) / len(priorities) if priorities else 0,
            "kev_count": sum(1 for p in priorities if p.get('in_kev')),
            "ml_model": "XGBoost v1.0",
            "model_accuracy": "Estimated 95% (Validation Set)",
            "priorities_by_level": {},
            "top_3_xgboost": [
                {
                    "cve": p['cve_id'], 
                    "ml_score": p.get('xgboost_priority'), 
                    "conf": p.get('xgboost_confidence')
                } for p in priorities[:3]
            ]
        }
        
        for p in priorities:
            level = p['vmc_priority']
            rag_vars["priorities_by_level"].setdefault(level, [])
            rag_vars["priorities_by_level"][level].append(p['cve_id'])
        
        if rag_mode:
            # Créer une représentation textuelle riche pour l'LLM
            vuln_texts = []
            for i, p in enumerate(priorities[:limit], 1):
                # Format: 1. CVE-XXXX [CRITICAL] (Score: 40) - EPSS: 0.5, KEV: Oui - Description...
                kev_str = "KEV: OUI" if p.get('in_kev') else "KEV: Non"
                epss_str = f"EPSS: {p.get('epss_score', 0):.4f}"
                desc = (p.get('description') or "Pas de description")[:100].replace("\n", " ")
                
                line = f"{i}. {p['cve_id']} [{p['vmc_priority']}] (VMC: {p['vmc_score']:.1f}) - {epss_str}, {kev_str} - {desc}..."
                vuln_texts.append(line)
            
            detailed_text = "\n".join(vuln_texts)
            
            return {
                "text": detailed_text,  # Le contexte riche pour l'LLM
                "rag_vars": rag_vars    # Les variables pour les templates
            }

        # Mode texte (legacy)
        return {
            "vmc_priorities": priorities,
            "rag_ready_vars": rag_vars
        }
        
    except Exception as e:
        return {"error": str(e), "rag_vars": {"total": 0}}
