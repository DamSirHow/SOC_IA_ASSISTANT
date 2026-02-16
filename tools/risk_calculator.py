"""
Tool B - Calculateur de Risque DYNAMIQUE pour RAG.
Retourne DICT structuré avec variables pour prompts.
"""
from langchain_core.tools import tool
from typing import Optional, Dict, List
from priority_engine import PriorityEngine

# Singleton instance
_priority_engine = PriorityEngine()

@tool
def calculate_vulnerability_risk(
    server_name: str, 
    cve_id: Optional[str] = None,
    log_evidence: Optional[Dict] = None,
    filter_critical: bool = False,
    context_mode: str = "summary"
) -> Dict:
    """
    Calcule les scores de risque DYNAMIQUES pour RAG + LOGS.
    
    Args:
        server_name: Serveur cible
        cve_id: CVE spécifique (optionnel)
        log_evidence: Résultat de SecurityLogAnalyzer (optionnel)
        filter_critical: Seulement critiques
        context_mode: "summary" | "detailed" | "rag_vars"
    """
    try:
        if not cve_id:
            return {"error": "CVE ID required for risk calculation", "risk_score": 0.0}

        # 1. Get CVE details from PriorityEngine
        cve_data = _priority_engine.get_cve_details(cve_id)
        
        if cve_data.get('source') == 'missing':
             return {"error": "CVE non trouvée", "risk_score": 0.0}

        base_score = float(cve_data.get('epss_score', 0.1) or 0.1)
        
        # Facteur Log Evidence
        log_factor = 0.0
        if log_evidence and log_evidence.get('exploitation_detected'):
            log_factor = 0.9 # Quasi certain
        elif log_evidence and log_evidence.get('suspicious_activity_detected'):
            log_factor = 0.4 # Suspect
            
        # Formule : Probabilité combinée (EPSS | Logs)
        # P(A or B) = P(A) + P(B) - P(A)*P(B)
        final_risk = base_score + log_factor - (base_score * log_factor)
        
        return {
            "cve_id": cve_id,
            "risk_score": round(final_risk * 100, 1),
            "base_epss": base_score,
            "log_factor": log_factor,
            "rag_vars": {
                "risk_score": round(final_risk * 100, 1),
                "calculation_details": f"EPSS({base_score}) + LOGS({log_factor})"
            }
        }

    except Exception as e:
        return {"error": str(e), "risk_score": 0}



