"""
Streamlit App - Interface Utilisateur Principale (Dashboard SOC).
Gère l'affichage des vulnérabilités, le chat avec l'assistant SOC et les rapports.
"""
import streamlit as st
import os
import sys
import json
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
from datetime import datetime
from typing import Dict

# Ajouter le répertoire racine au path pour les imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Imports
try:
    from security_llm import SecurityAssistant, get_security_assistant
    from priority_engine import PriorityEngine
    MODULES_AVAILABLE = True
except ImportError as e:
    MODULES_AVAILABLE = False
    IMPORT_ERROR = str(e)

# --- CONFIGURATION ---
st.set_page_config(
    page_title="VET - SOC Dashboard",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- STYLES CSS ---
st.markdown("""
<style>
    .stMetric { background: #1a1a2e; border-radius: 10px; padding: 10px; }
    .critique { color: #ff4444; font-weight: bold; }
    .haute { color: #ff8800; font-weight: bold; }
    .moyenne { color: #ffcc00; font-weight: bold; }
    .faible { color: #44ff44; font-weight: bold; }
    .action-log { background: #0d1117; padding: 15px; border-radius: 8px; 
                  border-left: 4px solid #58a6ff; margin: 10px 0; }
</style>
""", unsafe_allow_html=True)


# --- FONCTIONS UTILITAIRES ---
@st.cache_resource
def get_assistant_instance():
    """Charge l'assistant SOC avec mise en cache (renamed to bust cache)."""
    if not MODULES_AVAILABLE:
        return None
    try:
        assistant = get_security_assistant()
        # assistant.initialize() # Removed in refactor
        return assistant
    except Exception as e:
        st.error(f"Erreur : {e}")
        return None


@st.cache_data(ttl=300)
def get_dashboard_metrics_v2(server_filter=None):
    """Charge les données du dashboard via PriorityEngine."""
    try:
        engine = PriorityEngine()
        # Get all vulns (high limit)
        vulns = engine.get_prioritized_list(limit=1000)
        df = pd.DataFrame(vulns)
        return df
    except Exception as e:
        st.error(f"Erreur chargement dashboard: {str(e)}")
        return pd.DataFrame()

def get_risk_distribution_wrapper(server_name):
    """Wrapper pour la distribution des risques."""
    df = get_dashboard_metrics_v2()
    if df.empty:
        return {}
    
    dist = df['vmc_priority'].value_counts().to_dict()
    return {
        "total": len(df),
        "distribution": dist,
        "avg_cvss": df['cvss_score'].mean(),
        "avg_epss": df['epss_score'].mean(),
        "kev_count": df['in_kev'].sum()
    }


def generate_action_log(action_type: str, target: str, details: Dict = None) -> Dict:
    """Génère un log JSON d'action SOC simulée."""
    log = {
        "timestamp": datetime.now().isoformat(),
        "action": action_type,
        "target": target,
        "operator": "SOC-Analyst-01",
        "status": "EXECUTED",
        "details": details or {},
        "ticket_id": f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    }
    return log


# --- SIDEBAR ---
with st.sidebar:
    st.markdown("## VET - SOC Dashboard")
    
    if not MODULES_AVAILABLE:
        st.error("[ERROR] Modules non disponibles")
        st.code(IMPORT_ERROR if 'IMPORT_ERROR' in dir() else "Erreur inconnue")
        st.info("[INFO] `pip install -r requirements.txt`")
    else:
        st.success("[OK] Système opérationnel")
    
    st.markdown("---")
    
    # Serveur unique (données réelles OpenVAS)
    # Récupérer la liste des serveurs dynamiquement
    available_servers = ['vulnerable-server-01'] # Fixed for file-based mode
    
    if available_servers:
        selected_server = st.selectbox("Sélectionner le serveur", available_servers)
    else:
        st.warning("[WARN] Aucun serveur trouvé dans la base")
        selected_server = "vulnerable-server-01" # Fallback
        
    server_filter = selected_server
    # st.info(f"Serveur : **{selected_server}**")
    
    st.markdown("---")
    
    # Info système
    with st.expander("Architecture"):
        st.markdown("""
        - **Scoring VMC** : Decision-tree + XGBoost
        - **RAG** : Chroma + MiniLM embeddings
        - **LLM** : Llama 3.1 8B (local)
        - **Bridage** : SOC uniquement
        - **Mémoire** : ConversationBufferMemory
        """)


# --- ONGLETS PRINCIPAUX ---
if not MODULES_AVAILABLE:
    st.error("[ERROR] Les modules ne sont pas disponibles. Vérifiez l'installation.")
    st.stop()

tab_dashboard, tab_chat, tab_actions = st.tabs([
    "Dashboard Vulnérabilités",
    "Assistant SOC",
    "Actions & Rapports"
])


# =====================================================================
# ONGLET 1 : DASHBOARD VULNÉRABILITÉS
# =====================================================================
with tab_dashboard:
    st.header("Dashboard Vulnérabilités - Scoring VMC")
    
    # Charger les données
    df = get_dashboard_metrics_v2(server_filter)
    
    if df.empty:
        st.warning("[WARN] Aucune donnée trouvée pour ce serveur.")
    else:
        # --- Métriques globales ---
        col1, col2, col3, col4, col5 = st.columns(5)
        
        critique_count = len(df[df['vmc_priority'] == 'CRITIQUE'])
        haute_count = len(df[df['vmc_priority'] == 'HAUTE'])
        moyenne_count = len(df[df['vmc_priority'] == 'MOYENNE'])
        faible_count = len(df[df['vmc_priority'] == 'FAIBLE'])
        
        col1.metric("Total", len(df))
        col2.metric("Critique", critique_count)
        col3.metric("Haute", haute_count)
        col4.metric("Moyenne", moyenne_count)
        col5.metric("Faible", faible_count + len(df[df['vmc_priority'] == 'STANDARD']))
        
        st.markdown("---")
        
        # --- Graphiques ---
        col_chart1, col_chart2 = st.columns(2)
        
        with col_chart1:
            st.subheader("Répartition des Risques (VMC)")
            
            priority_counts = df['vmc_priority'].value_counts()
            colors = {
                'CRITIQUE': '#ff4444',
                'HAUTE': '#ff8800',
                'MOYENNE': '#ffcc00',
                'STANDARD': '#88aaff',
                'FAIBLE': '#44ff44'
            }
            
            fig_pie = px.pie(
                names=priority_counts.index,
                values=priority_counts.values,
                color=priority_counts.index,
                color_discrete_map=colors,
                hole=0.4
            )
            fig_pie.update_layout(
                template="plotly_dark",
                height=350,
                margin=dict(l=20, r=20, t=30, b=20),
                legend=dict(orientation="h", yanchor="bottom", y=-0.2)
            )
            st.plotly_chart(fig_pie, width="stretch")
        
        with col_chart2:
            st.subheader("EPSS vs CVSS (Bubble Chart)")
            
            fig_scatter = px.scatter(
                df,
                x='cvss_score',
                y='epss_score',
                color='vmc_priority',
                color_discrete_map=colors,
                size=df['cvss_score'].fillna(5),
                hover_data=['cve_id', 'vendor'],
                labels={
                    'cvss_score': 'Score CVSS',
                    'epss_score': 'Score EPSS',
                    'vmc_priority': 'Priorité VMC'
                }
            )
            fig_scatter.update_layout(
                template="plotly_dark",
                height=350,
                margin=dict(l=20, r=20, t=30, b=20)
            )
            # Lignes de seuil
            fig_scatter.add_hline(y=0.5, line_dash="dash", line_color="orange",
                                annotation_text="EPSS > 0.5 (seuil haute)")
            fig_scatter.add_vline(x=7.0, line_dash="dash", line_color="red",
                                annotation_text="CVSS ≥ 7.0")
            st.plotly_chart(fig_scatter, width="stretch")
        

        
        # --- Tableau des vulnérabilités ---
        st.subheader("Liste des Vulnérabilités (triées par VMC)")
        
        # Filtres
        col_f1, col_f2 = st.columns(2)
        with col_f1:
            priority_filter = st.multiselect(
                "Filtrer par priorité",
                options=['CRITIQUE', 'HAUTE', 'MOYENNE', 'STANDARD', 'FAIBLE'],
                default=['CRITIQUE', 'HAUTE', 'MOYENNE']
            )
        with col_f2:
            kev_filter = st.checkbox("KEV uniquement", value=False)
        
        # Appliquer filtres
        df_filtered = df[df['vmc_priority'].isin(priority_filter)] if priority_filter else df
        if kev_filter:
            df_filtered = df_filtered[df_filtered['in_kev'] == True]
        
        # Colonnes à afficher
        display_cols = ['cve_id', 'cvss_score', 'epss_score', 'vmc_priority',
                       'vmc_code', 'in_kev', 'has_rce', 'server_name', 'status', 'vendor']
        
        available_cols = [c for c in display_cols if c in df_filtered.columns]
        
        st.dataframe(
            df_filtered[available_cols].head(50),
            width="stretch",
            column_config={
                "cve_id": "CVE ID",
                "cvss_score": st.column_config.NumberColumn("CVSS", format="%.1f"),
                "epss_score": st.column_config.NumberColumn("EPSS", format="%.4f"),
                "vmc_priority": "Priorité VMC",
                "vmc_code": "Code",
                "in_kev": st.column_config.CheckboxColumn("KEV"),
                "has_rce": st.column_config.CheckboxColumn("RCE"),
                "server_name": "Serveur",
                "status": "Statut",
                "vendor": "Vendor"
            }
        )
        
        st.caption(f"Affichage : {min(50, len(df_filtered))} / {len(df_filtered)} vulnérabilités")


# =====================================================================
# ONGLET 2 : ASSISTANT SOC (CHAT)
# =====================================================================
with tab_chat:
    st.header("Assistant SOC - Chat Sécurisé")
    st.caption("Assistant bridé : répond uniquement aux questions de cybersécurité. "
               "Mémoire conversationnelle activée.")
    
    # Initialiser l'historique
    if 'chat_history' not in st.session_state:
        st.session_state.chat_history = []
    
    # Afficher l'historique du chat
    for msg in st.session_state.chat_history:
        if msg["role"] == "user":
            with st.chat_message("user"):
                st.write(msg["content"])
        else:
            with st.chat_message("assistant"):
                st.write(msg["content"])
                if msg.get("tools_used"):
                    with st.expander("Outils utilisés"):
                        for tool in msg["tools_used"]:
                            st.write(f"- `{tool}`")
    
    # Zone de saisie
    user_input = st.chat_input("Posez votre question sécurité...")
    
    if user_input:
        # Afficher la question
        st.session_state.chat_history.append({"role": "user", "content": user_input})
        with st.chat_message("user"):
            st.write(user_input)
        
        # Charger l'assistant
        assistant = get_assistant_instance()
        
        if assistant is None:
            response_text = "[ERROR] Assistant SOC non disponible."
            tools_used = []
        else:
            with st.spinner("Analyse en cours..."):
                result = assistant.query(user_input, server_name=selected_server)
            response_text = result["answer"]
            tools_used = result["metadata"].get("tools_used", [])
        
        # Afficher la réponse
        with st.chat_message("assistant"):
            st.write(response_text)
            if tools_used:
                with st.expander("Outils utilisés"):
                    for tool in tools_used:
                        st.write(f"- `{tool}`")
        
        # Sauvegarder
        st.session_state.chat_history.append({
            "role": "assistant",
            "content": response_text,
            "tools_used": tools_used
        })
    
    # Boutons
    col1, col2 = st.columns([1, 4])
    with col1:
        if st.button("Nouvelle conversation"):
            st.session_state.chat_history = []
            assistant = get_assistant_instance()
            if assistant:
                assistant.reset_memory()
            st.rerun()
    
    # Exemples
    st.markdown("---")
    st.markdown("### Exemples")
    
    examples = [
        f"Quelles vulnérabilités sur {selected_server} ?",
        "Quelles sont les CVE critiques (KEV) ?",
        f"Analyse complète du serveur {selected_server}",
        "Que faire pour remédier à CVE-2024-0003 ?",
        "Y a-t-il des signes d'exploitation dans les logs ?"
    ]
    
    cols = st.columns(2)
    for i, ex in enumerate(examples):
        with cols[i % 2]:
            st.button(f"{ex[:50]}...", key=f"ex_{i}", disabled=True)


# =====================================================================
# ONGLET 3 : ACTIONS SOC & RAPPORTS
# =====================================================================
with tab_actions:
    st.header("Actions SOC - Simulation")
    st.caption("Simulation d'actions SOC réelles : isolement réseau, suspension de compte, génération de rapport.")
    
    # Initialiser les logs d'actions
    if 'action_logs' not in st.session_state:
        st.session_state.action_logs = []
    
    st.markdown("---")
    
    # --- Scénario 1 : Suspendre Utilisateur ---
    col_act1, col_act2 = st.columns(2)
    
    with col_act1:
        st.subheader("Scénario Compte")
        st.markdown("Suspension d'un compte utilisateur compromis.")
        
        username = st.text_input("Nom d'utilisateur", value="admin_compromis")
        reason = st.selectbox("Raison", [
            "Compte compromis (brute-force détecté)",
            "Activité suspecte (accès anormal)",
            "Violation de politique de sécurité",
            "Credential stuffing détecté"
        ])
        
        if st.button("Suspendre Utilisateur", type="primary", width="stretch"):
            action_log = generate_action_log(
                action_type="SUSPEND_USER",
                target=username,
                details={
                    "reason": reason,
                    "scope": "all_sessions",
                    "notify_manager": True,
                    "force_password_reset": True,
                    "disable_mfa_tokens": True
                }
            )
            st.session_state.action_logs.append(action_log)
            
            st.success(f"[OK] Utilisateur `{username}` suspendu")
            st.markdown(f"""
            <div class="action-log">
            <strong>Log d'action généré :</strong><br>
            Ticket: {action_log['ticket_id']}<br>
            Action: {action_log['action']}<br>
            Cible: {action_log['target']}<br>
            Statut: {action_log['status']}
            </div>
            """, unsafe_allow_html=True)
            
            with st.expander("📄 Log JSON complet"):
                st.json(action_log)
    
    with col_act2:
        st.subheader("Scénario Serveur")
        st.markdown("Isolation réseau d'un hôte compromis.")
        
        host = selected_server
        st.text(f"Hôte : {host}")
        isolation_level = st.selectbox("Niveau d'isolation", [
            "Isolation réseau complète",
            "Isolation partielle (admin uniquement)",
            "Quarantaine (monitoring passif)"
        ])
        
        if st.button("Isoler Hôte", type="primary", width="stretch"):
            action_log = generate_action_log(
                action_type="ISOLATE_HOST",
                target=host,
                details={
                    "isolation_level": isolation_level,
                    "block_inbound": True,
                    "block_outbound": True,
                    "allow_soc_access": True,
                    "snapshot_taken": True,
                    "forensic_collection": "initiated"
                }
            )
            st.session_state.action_logs.append(action_log)
            
            st.success(f"[OK] Hôte `{host}` isolé")
            st.markdown(f"""
            <div class="action-log">
            <strong>Log d'action généré :</strong><br>
            Ticket: {action_log['ticket_id']}<br>
            Action: {action_log['action']}<br>
            Cible: {action_log['target']}<br>
            Isolation: {isolation_level}<br>
            Statut: {action_log['status']}
            </div>
            """, unsafe_allow_html=True)
            
            with st.expander("Log JSON complet"):
                st.json(action_log)
    
    st.markdown("---")
    
    st.subheader("Générer Rapport de Vulnérabilités")
    
    report_server = selected_server
    st.text(f"Serveur : {report_server}")
    
    st.info("Type : Rapport de vulnérabilités complet")

    
    if st.button("Générer Rapport PDF", type="primary", use_container_width=True):
        with st.spinner("Génération du rapport via Security Assistant..."):
            try:
                # Utiliser l'assistant SOC pour générer le rapport
                assistant = get_security_assistant()
                
                # Générer rapport complet de vulnérabilités
                question = f"génère un rapport summary complet pour {report_server}"
                
                # Appeler l'assistant
                result = assistant.query(question, server_name=report_server)
                
                # Extraire le chemin du PDF depuis la réponse
                answer = result.get("answer", "")
                
                if "Rapport enregistré" in answer or "reports/" in answer:
                    # Extraire le chemin du fichier
                    import re
                    pdf_match = re.search(r'reports/[^\s]+\.pdf', answer)
                    if pdf_match:
                        pdf_path = pdf_match.group(0)
                        full_path = os.path.join(os.path.dirname(__file__), pdf_path)
                        
                        if os.path.exists(full_path):
                            st.success(f"[OK] {answer}")
                            
                            # Bouton de téléchargement
                            with open(full_path, "rb") as f:
                                st.download_button(
                                    "Télécharger le rapport PDF",
                                    data=f.read(),
                                    file_name=os.path.basename(full_path),
                                    mime="application/pdf"
                                )
                            
                            # Log d'action
                            action_log = generate_action_log(
                                action_type="GENERATE_REPORT",
                                target=report_server,
                                details={"report_type": "Rapport de vulnérabilités complet", "file": full_path}
                            )
                            st.session_state.action_logs.insert(0, action_log)
                        else:
                            st.error(f"[ERROR] Fichier PDF non trouvé : {full_path}")
                    else:
                        st.warning(f"[WARN] Réponse: {answer}")
                else:
                    st.error(f"[ERROR] Erreur génération rapport : {answer}")
                
            except Exception as e:
                st.error(f"[ERROR] Erreur : {e}")
    
    # --- Historique des actions ---
    if st.session_state.action_logs:
        st.markdown("---")
        st.subheader(" Historique des Actions SOC")
        
        for i, log in enumerate(reversed(st.session_state.action_logs)):
            icon = {"SUSPEND_USER": "[USER]", "ISOLATE_HOST": "[HOST]", "GENERATE_REPORT": "[DOC]"}.get(
                log['action'], "[ACTION]"
            )
            st.markdown(f"""
            <div class="action-log">
            {icon} <strong>{log['action']}</strong> → {log['target']}<br>
            {log['timestamp']} | {log['ticket_id']} | [STATUS] {log['status']}
            </div>
            """, unsafe_allow_html=True)


# --- FOOTER ---
st.markdown("---")
st.markdown(
    """
    <div style='text-align: center; color: #666;'>
        <p>VET - Vulnerability Exploitation Tool | 
        <strong>LangChain RAG</strong> - <strong>Chroma</strong> - 
        <strong>XGBoost VMC</strong> - <strong>Streamlit</strong></p>
    </div>
    """,
    unsafe_allow_html=True
)
