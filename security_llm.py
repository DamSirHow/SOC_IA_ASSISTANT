"""
Security LLM - Assistant SOC avec RAG DYNAMIQUE + 2-PASS LLM.
Pass 1: Analyse structurée (Pydantic), Pass 2: Reformulation naturelle (LLM).
"""
import re
import json
import math
from typing import Dict, List, Optional, Tuple

from langchain_community.chat_models import ChatLlamaCpp
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder, PromptTemplate
from langchain_core.messages import HumanMessage, AIMessage, SystemMessage
from langchain_core.output_parsers import PydanticOutputParser
from langchain_classic.memory import ConversationBufferMemory


# Imports internes
from config import LLM_CONFIG
from tools.retriever_tool import get_cve_retriever_tool
from tools.risk_calculator import calculate_vulnerability_risk
from tools.soc_recommender import get_soc_recommendations
from tools.soc_summary import generate_soc_summary
from tools.vmc_tool import get_vmc_priorities
from data_engine import (
    score_vulnerability, apply_vmc_scoring, load_vulnerability_data,
    get_risk_distribution, get_all_servers, get_cve_epss
)
from detection_engine import DetectionEngine
from utils.log_analyzer import SecurityLogAnalyzer
from prompts.security_prompts import (
    SYSTEM_PROMPT_TEMPLATE, INTENT_CLASSIFICATION_TEMPLATE, TASK_TEMPLATES,
    INTENT_CODES, MODEL_REGISTRY, CVEClassement, CVEItem
)


class SecurityAssistant:
    def __init__(self):
        self.llm = ChatLlamaCpp(**LLM_CONFIG)
        self.memory = ConversationBufferMemory(
            memory_key="chat_history", return_messages=True, max_token_limit=800
        )
        self.tools = {
            'cve_search': get_cve_retriever_tool(),
            'calculate_risk': calculate_vulnerability_risk,
            'soc_recommendations': get_soc_recommendations,
            'generate_summary': generate_soc_summary,
            'get_vmc_priorities': get_vmc_priorities
        }
        self.log_analyzer = SecurityLogAnalyzer()
        self.detection_engine = DetectionEngine()
        self.last_cve_id = None

    def reset_memory(self):
        """Réinitialise l'historique de la conversation."""
        self.memory.clear()
        self.last_cve_id = None

    def _extract_cve(self, question: str) -> Optional[str]:
        """Extrait CVE ID avec regex robuste."""
        cve_match = re.search(r'(?:cve|cve\s+|cve-)(\d{4}-\d{4,7})', question.lower())
        return f"CVE-{cve_match.group(1)}" if cve_match else None

    def _classify_intent(self, question: str, chat_history: List) -> Dict:
        """Classification intent avec override CVE + logs."""
        cve_id = self._extract_cve(question)
        
        # Override heuristique pour CVE
        if cve_id and any(kw in question.lower() for kw in ['log', 'trace', 'exploit']):
            return {'security': True, 'intent': 'logs', 'cve_id': cve_id, 'confidence': 1.0}
        elif cve_id:
            # Check if user wants recommendation
            if any(kw in question.lower() for kw in ['recommand', 'action', 'faire', 'fix']):
                return {'security': True, 'intent': 'recommend', 'cve_id': cve_id, 'confidence': 1.0}
            return {'security': True, 'intent': 'analyze_cve', 'cve_id': cve_id, 'confidence': 1.0}

        # Check for generic recommendation
        if any(kw in question.lower() for kw in ['recommand', 'conseil']):
             return {'security': True, 'intent': 'recommend', 'confidence': 0.9}

        # LLM classification fallback
        conversation_context = "\n".join([
            f"{'User' if isinstance(m, HumanMessage) else 'SOC'}: {m.content[:100]}" 
            for m in chat_history[-2:]
        ])
        
        intent_prompt = INTENT_CLASSIFICATION_TEMPLATE.format(
            intent_codes=INTENT_CODES, conversation_context=conversation_context, question=question
        )
        
        try:
            response = self.llm.bind(max_tokens=80).invoke([
                SystemMessage(content=intent_prompt), HumanMessage(content=question)
            ])
            json_match = re.search(r'\{[^}]+\}', response.content)
            result = json.loads(json_match.group()) if json_match else {}
            result['cve_id'] = cve_id
            return result
        except:
            return {'security': True, 'intent': 'list_vulns', 'confidence': 0.5}

    def _format_logs(self, log_result: Dict, risk_data: Dict, cve_id: Optional[str] = None) -> Dict:
        """Format logs pour RAG avec risk score calculé par l'outil."""
        if log_result.get('exploitation_detected'):
            count = log_result.get('suspicious_count', 0)
            ips = log_result.get('source_ips', {})
            types = log_result.get('attack_types', [])
            
            risk_score = risk_data.get('risk_score', 0)
            
            text = f"""exploitation_detected: True ({count} tentatives)
types_attaque: {', '.join(types)}
ips: {', '.join(ips.keys())}
score_risque: {risk_score}%"""
            
            return {
                "text": text,
                "rag_vars": {
                    "risk_score": risk_score, "source_ips": list(ips.keys()),
                    "suspicious_count": count, "exploitation_detected": True,
                    "log_correlation": "Oui (Critique)"
                }
            }
        return {
            "text": "Aucune exploitation détectée dans les logs.",
            "rag_vars": {"risk_score": 0, "exploitation_detected": False, "log_correlation": "Non"}
        }

    def _gather_data(self, intent: str, cve_id: Optional[str], question: str, 
                     server_name: Optional[str] = None) -> Tuple[List[Tuple[str, any]], List[str]]:
        """Collecte données selon intent (toujours logs)."""
        server = server_name or get_all_servers()[0]
        tool_results = []
        tools_used = []

        # 1. Logs
        log_res = self.log_analyzer.analyze_logs(server, question, "2024-01-01")
        
        # 2. Risk Calculator (avec évidence logs)
        risk_data = self.tools['calculate_risk'].invoke({
            "server_name": server,
            "cve_id": cve_id,
            "log_evidence": log_res
        })
        
        # 3. Formatage combiné
        tool_results.append(("LOGS & RISQUE", self._format_logs(log_res, risk_data, cve_id)))
        tools_used.append('logs')
        tools_used.append('risk_calculator')

        if intent == 'analyze_cve' and cve_id:
            tool_results.append(("VMC CVE", score_vulnerability(cve_id, server)))
            tools_used.append('vmc')
        elif intent in ('list_vulns', 'general_security'):
            limit = 50 if any(kw in question.lower() for kw in ['toute', 'tout', 'all']) else 3
            tool_results.append(("VMC Priorités", self.tools['get_vmc_priorities'].invoke({'limit': limit})))
            tools_used.append('vmc_priorities')
        elif intent == 'search':
            tool_results.append(("CVE Search", self.tools['cve_search'].invoke(question)))
            tools_used.append('cve_search')

        elif intent == 'recommend':
            # Fallback auto si pas de CVE spécifiée
            if not cve_id:
                top_vulns = self.tools['get_vmc_priorities'].invoke({'limit': 1})
                if top_vulns and len(top_vulns) > 0:
                    cve_id = top_vulns[0].get('cve_id')
            
            if cve_id:
                rec = self.tools['soc_recommendations'].invoke({"cve_id": cve_id, "server_name": server})
                tool_results.append(("Recommandations SOC", rec))
                tools_used.append('soc_recommendations')
                
        elif intent == 'summary':
            # Détecter type de rapport
            if cve_id:
                # Rapport CVE ciblé
                pdf_path = self.tools['generate_summary'].invoke({
                    "report_type": "cve",
                    "cve_id": cve_id,
                    "server_name": server
                })
            else:
                # Rapport serveur complet
                pdf_path = self.tools['generate_summary'].invoke({
                    "report_type": "full",
                    "server_name": server
                })
            
            # Retour direct avec juste le chemin du fichier
            tool_results.append(("Rapport PDF", f"Rapport enregistré : {pdf_path}"))
            tools_used.append('generate_summary')


        return tool_results, tools_used

    def _dedupe_context(self, tool_results: List[Tuple[str, any]]) -> str:
        """Déduplique et tronque le contexte pour éviter les répétitions."""
        seen_cves = set()
        context_parts = []
        
        for title, data in tool_results:
            text = str(data)[:1000]
            
            new_cves = re.findall(r'CVE-\d{4}-\d{4,7}', text)
            
            if not new_cves or any(cve not in seen_cves for cve in new_cves):
                context_parts.append(f"=== {title} ===\n{text[:500]}...")
                seen_cves.update(new_cves)
                
        return "\n\n".join(context_parts[:3])

    def _build_context(self, intent: str, tool_results: List[Tuple[str, any]], 
                      cve_id: Optional[str], server_name: Optional[str], 
                      format_instructions: str = "") -> str:
        """Construit contexte RAG dynamique avec variables."""
        variables = {
            'server_name': server_name or 'vulnerable-server-01',
            'cve_id': cve_id, 'risk_score': 'N/A', 'epss': 'N/A',
            'kev_status': 'N/A', 'log_correlation': 'Non',
            'search_query': 'Unknown', 'username': 'Unknown'
        }

        for title, data in tool_results:
            if isinstance(data, dict) and 'rag_vars' in data:
                variables.update(data['rag_vars'])
        
        context = self._dedupe_context(tool_results)
        
        template = TASK_TEMPLATES.get(intent, TASK_TEMPLATES['list_vulns'])
        
        try:
            return template.format(context=context, format_instructions=format_instructions, **variables)
        except:
            return f"CONTEXTE:\n{context}\n\n{format_instructions}"

    def _format_dialogue(self, structured: any, intent: str) -> str:
        """Transforme Pydantic model → dialogue naturel selon intent."""
        if isinstance(structured, CVEClassement):
            output = f"J'ai trouvé {structured.total_vulns} vulnérabilités."
            if structured.prioritized_list:
                output += "\n\n**Classement par risque :**\n"
                for i, vuln in enumerate(structured.prioritized_list[:3], 1):
                    kev = vuln.kev_status.value if hasattr(vuln.kev_status, 'value') else vuln.kev_status
                    output += f"{i}. {vuln.cve_id} — {vuln.short_desc}, "
                    output += f"EPSS={vuln.epss}, KEV={kev}, Logs={vuln.log_correlation}\n"
                output += f"\n**Top danger : {structured.top_recommendation}**"
            output += "\n\nVeux-tu un classement par risque d'exploitation ?"
            return output
            
        # Handling for other models
        return str(structured)

    def query(self, question: str, server_name: Optional[str] = None) -> Dict:
        """Query principale - ORCHESTRATEUR CENTRAL."""
        # Historique conversation : Limité à 2 derniers messages
        chat_history = self.memory.load_memory_variables({}).get("chat_history", [])[-2:]

        # 1. Classification
        classification = self._classify_intent(question, chat_history)
        if not classification.get('security'):
            return {
                "answer": "[REJECT] HORS SOC. Parlez de CVE/vulnérabilités.", 
                "sources": [],
                "metadata": {"intent": "none", "tools_used": [], "cve": None},
                "tools_used": []
            }

        intent = classification.get('intent', 'list_vulns')
        cve_id = classification.get('cve_id') or self.last_cve_id

        # 2. Données RAG
        tool_results, tools_used = self._gather_data(intent, cve_id, question, server_name)

        # SPECIAL: Bypass LLM pour rapport PDF (éviter hallucination JSON)
        if intent == 'summary':
             for title, data in tool_results:
                 if title == "Rapport PDF":
                     return {
                         "answer": data,
                         "sources": [],
                         "metadata": {"intent": "summary", "tools_used": tools_used, "cve": cve_id},
                         "tools_used": tool_results
                     }

        # 3. Structured Output (Pydantic dynamique)
        model = MODEL_REGISTRY.get(intent)
        parser = format_instructions = None
        
        if model:
            parser = PydanticOutputParser(pydantic_object=model)
            format_instructions = parser.get_format_instructions()

        # 4. Prompt dynamique
        context = self._build_context(intent, tool_results, cve_id, server_name, format_instructions or "")
        system_prompt = SYSTEM_PROMPT_TEMPLATE.format(user_role="Analyste SOC")

        messages = [SystemMessage(content=system_prompt)]
        if chat_history: messages.extend(chat_history)
        messages.append(HumanMessage(content=f"Q: {question}\n\n{context}"))

        # 5. LLM avec MAX TOKENS STRICT pour éviter répétitions
        # Appliquer STOP tokens si pas de parser JSON attendu
        if parser is None:
            response = self.llm.bind(
                max_tokens=400,
                stop=["```json", "{", "[", "```"],  # Arrête JSON si non désiré
                temperature=0.1
            ).invoke(messages)
        else:
            response = self.llm.bind(max_tokens=400, temperature=0.1).invoke(messages)
            
        final_answer = response.content

        # 6. Parse structured si applicable
        if parser:
            try:
                json_match = re.search(r'```json\s*(.*?)\s*```|(\{.*\})', response.content, re.DOTALL)
                if json_match:
                    structured = parser.parse(json_match.group(1) or json_match.group(2))
                    final_answer = self._format_dialogue(structured, intent)
            except Exception as e:
                pass  # Fallback raw response

        # 7. Sauvegarde Tronquée (Résumé)
        self.memory.save_context(
            {"input": question}, 
            {"output": final_answer[:200] + "..."}
        )
        if cve_id: self.last_cve_id = cve_id

        return {
            "answer": final_answer,
            "sources": re.findall(r'CVE-\d{4}-\d{4,7}', final_answer),
            "metadata": {"intent": intent, "tools_used": tools_used, "cve": cve_id},
            "tools_used": tool_results
        }


# Instance singleton
_assistant = None
def get_security_assistant() -> SecurityAssistant:
    global _assistant
    if _assistant is None:
        _assistant = SecurityAssistant()
    return _assistant