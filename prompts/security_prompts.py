"""
Centralisation des prompts RAG dynamiques pour Security Assistant.
Contient tous les PromptTemplates utilisés par le système.
"""
from langchain_core.prompts import PromptTemplate, ChatPromptTemplate
try:
    from langchain_core.pydantic_v1 import BaseModel, Field
except ImportError:
    from pydantic import BaseModel, Field
    
from typing import List, Optional
from enum import Enum

# ========================================================================
# 1. ÉNUMS (Réutilisables)
# ========================================================================
class RiskLevel(str, Enum):
    FAIBLE = "FAIBLE"
    MOYEN = "MOYEN"
    HAUT = "HAUT"
    CRITIQUE = "CRITIQUE"

class KEVStatus(str, Enum):
    OUI = "Oui"
    NON = "Non"

# ========================================================================
# 2. MODÈLES PYDANTIC PAR INTENT (Un par cas d'usage)
# ========================================================================

## ANALYSE CVE + LOGS
class CVEItem(BaseModel):
    cve_id: str = Field(..., description="CVE ID EXACT du contexte (ex: CVE-2022-XXXX)")
    risk_level: str = Field(..., description="Niveau (CRITIQUE, HAUT, MOYEN, FAIBLE) - Copier exactement du contexte")
    epss: float = Field(..., description="Score EPSS (float) - Copier exactement du contexte")
    kev_status: str = Field(..., description="Statut KEV ('Oui' ou 'Non' uniquement) - NE JAMAIS METTRE 'Oui' SI LE CONTEXTE DIT 'Non'")
    short_desc: str = Field(..., description="Description synthétique du type de faille (ex: 'RCE via Log4j', 'SQL Injection login'). NE PAS LAISSER VIDE.")
    log_correlation: str = Field(default="Non", description="Indiquer 'Oui' si des logs sont explicitement mentionnés")

class CVEClassement(BaseModel):
    """Format de réponse structuré pour le classement des vulnérabilités."""
    total_vulns: int = Field(..., description="Nombre total de vulnérabilités trouvées")
    top_recommendation: str = Field(..., description="L'ID de la CVE la plus dangereuse (String unique)")
    prioritized_list: List[CVEItem] = Field(..., description="Liste des top 3 vulnérabilités")


## DÉTECTION COMPROMISSION
class CompromiseAnalysis(BaseModel):
    user: str = Field(..., description="Username analysé")
    risk_percent: float = Field(..., ge=0, le=100, description="Probabilité %")
    anomalies: List[str] = Field(..., description="Impossible travel, etc.")
    recommendation: str = Field(..., description="Action SOC immédiate")

## RÉSUMÉ SERVEUR
class ServerSummary(BaseModel):
    server_name: str
    critical_cves: List[str] = Field(..., max_items=3)
    overall_risk: RiskLevel
    actions_needed: List[str] = Field(..., max_items=5)
# ========================================================================
# 1. SYSTEM PROMPTS
# ========================================================================

# Utilisé dans : security_llm.py -> SecurityAssistant.query (Prompt système principal)
SYSTEM_PROMPT_TEMPLATE = PromptTemplate.from_template("""
Tu es un Assistant IA agissant comme un analyste SOC senior.
Ton interlocuteur est un "Analyste" humain : {user_role}.

RÈGLE D'OR : NE JAMAIS INVENTER DE DONNÉES. Utilise uniquement le contexte fourni.
Si tu ne sais pas, dis-le.
""")

# Utilisé dans : security_llm.py -> SecurityAssistant._classify_intent
INTENT_CODES = """
list_vulns, analyze_cve, recommend, logs, search, summary, 
compromise, general_security
"""

# Utilisé dans : security_llm.py -> SecurityAssistant._classify_intent
INTENT_CLASSIFICATION_TEMPLATE = PromptTemplate.from_template("""
Classifie cette question. Réponds UNIQUEMENT avec un JSON sur une seule ligne.
Format: {{"security": true/false, "intent": "CODE", "confidence": 0.0-1.0}}

Codes d'intent : {intent_codes}

CONTEXTE CONVERSATIONNEL :
{conversation_context}

QUESTION : {question}

JSON uniquement, pas d'explication.
""")
# ========================================================================
# 2. TASK PROMPTS (RAG)
# ========================================================================

# Utilisé dans : security_llm.py -> SecurityAssistant._build_dynamic_context
TASK_TEMPLATES = {
    'analyze_cve': ChatPromptTemplate.from_messages([
        ("system", """ANALYSTE SOC.

**CVE {cve_id} + LOGS fournies**

Format de réponse attendu :
---
**Analyse de la CVE-{cve_id}**

**Description** : {description}
**Risque** : {priority} (EPSS={epss}, KEV={kev_status})
**Logs** : {log_correlation} ({suspicious_count} tentatives)

**Détails techniques** :
[Ton analyse ici]
---"""),
        ("human", "{question}")
    ]),
    
    'list_vulns': PromptTemplate.from_template("""
TÂCHE : ANALYSE ET CLASSEMENT DES VULNÉRABILITÉS.

CONTEXTE (BASE DE DONNÉES) :
{context}

INSTRUCTIONS :
1. Analyse chaque CVE présente dans le contexte
2. Pour chaque CVE, note si le texte dit explicitement "KEV: Oui" ou "KEV: Non"
3. Identifie le type de vulnérabilité (RCE, SQLi, Info Disclosure) pour la description
4. Classe par risque réel (logs + EPSS + KEV)

RÈGLES CRITIQUES :
- **AUCUNE HALLUCINATION KEV** : Copie exactement "Oui" ou "Non" du contexte
- **short_desc** : Type d'attaque précis (ex: "RCE dans Bash", "SQL Injection")
- **FORMAT** : Respecte STRICTEMENT le schéma ci-dessous

{format_instructions}
"""),

    
    'recommend': PromptTemplate.from_template("""
TÂCHE : RECOMMANDATIONS DE SÉCURITÉ ET REMÉDIATION

CONTEXTE (ACTIONS PROPOSÉES PAR LE SOC) :
{context}

INSTRUCTIONS :
Synthétise les actions recommandées pour la CVE ciblée.
Sois clair, direct et actionnable (Format "Plan d'action").
Ne réinvente pas des actions si elles sont déjà dans le contexte, reformule-les pour l'analyste.
"""),
    
    'compromise': PromptTemplate.from_template("""
TÂCHE DÉTECTION COMPROMISSION Utilisateur : {username}

LOGS CONNEXIONS :
{context}

Cherche impossible travel (Paris→Moscou <1h).
Détecté → Probabilité compromission : {risk_percent}%

{format_instructions}
"""),
    
    'logs': PromptTemplate.from_template("""
TÂCHE ANALYSE LOGS pour : {search_query}

RÉSULTATS LOGS :
{context}

Synthèse des anomalies trouvées.
"""),
    
    'summary': PromptTemplate.from_template("""
TÂCHE RÉSUMÉ GLOBAL pour le serveur : {server_name}

DONNÉES SOC :
{context}

Synthèse des points critiques et état général de sécurité.

    {format_instructions}
"""),
    
    'search': PromptTemplate.from_template("""
TÂCHE RECHERCHE de vulnérabilités pour : {search_query}

RÉSULTATS DE LA RECHERCHE :
{context}

Réponds aux questions spécifiques basées sur ces résultats.
""")
}

# ========================================================================
# 3. RECOMMENDATION PROMPTS (SOC RECOMMENDER TOOL)
# ========================================================================

# Utilisé dans : tools/soc_recommender.py -> get_soc_recommendations
RECOMMENDATION_TEMPLATES = {
    'p0_kev': PromptTemplate.from_template("""
URGENCE P0 - CVE KEV : {cve_id}

CONTEXTE :
- Serveur : {server_name}
- EPSS : {epss:.4f}
- CVSS : {cvss}
- Exploitation : {kev_status}

ACTIONS IMMÉDIATES (3 max) :
{{actions}}
"""),
    
    'p1_high': PromptTemplate.from_template("""
PRIORITÉ P1 - {cve_id}

CONTEXTE :
{context}

PLAN D'ACTION :
{{actions}}
""")
}

# ========================================================================
# 5. REGISTRE DES MODÈLES
# ========================================================================
MODEL_REGISTRY = {
    'list_vulns': CVEClassement,
    'general_security': CVEClassement,
    'analyze_cve': None,
    'recommend': None,
    'compromise': CompromiseAnalysis,
    'summary': ServerSummary
}



