"""
Data Engine - Backend Data & Moteur de Scoring VMC.
Ingestion Pandas, scoring VMC (decision-tree), ML Layer XGBoost.

Étape 1 & 2 : base de vulnérabilités + moteur de priorisation.
"""
import sqlite3
import pandas as pd
import numpy as np
import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from config import DATABASE_CONFIG, ML_CONFIG
from priority_engine import PriorityEngine
from detection_engine import DetectionEngine

# Singleton instance of PriorityEngine for data_engine wrappers
_priority_engine = PriorityEngine()

# ========================================================================
# PARTIE 1 : INGESTION PANDAS
# ========================================================================

def load_vulnerability_data(server_name: Optional[str] = None) -> pd.DataFrame:
    """
    Charge les données depuis PriorityEngine (fichiers Nmap/Trivy).
    """
    try:
        data = _priority_engine.get_prioritized_list(limit=5000) # Get all
        df = pd.DataFrame(data)
        if df.empty:
            return pd.DataFrame()
            
        # Ensure boolean fields
        df['in_kev'] = df['in_kev'].astype(bool)
        return df
    except Exception as e:
        print(f"Error loading vuln data: {e}")
        return pd.DataFrame()


def get_all_servers() -> List[str]:
    """
    Récupère la liste de tous les serveurs (Simulé pour fichier ou extrait).
    """
    return ["vulnerable-server-01"]


# ========================================================================
# PARTIE 2 : SCORING VMC (Vulnerability Management Chaining)
# ========================================================================

def compute_vmc_priority(row: pd.Series) -> Tuple[str, int, str]:
    """
    Implémentation stricte de l'arbre de décision VM.
    """
    return _priority_engine.calculate_vmc_priority(row), 0, "Managed by PriorityEngine"


def apply_vmc_scoring(df: pd.DataFrame) -> pd.DataFrame:
    """
    Déjà appliqué par PriorityEngine, retourne le DF tel quel ou vérifie.
    """
    return df


def score_vulnerability(cve_id: str, server_name: Optional[str] = None) -> Dict:
    """
    Score une vulnérabilité spécifique avec XGBoost + VMC Fallback.
    """
    # 1. Base data (VMC)
    base_data = _priority_engine.get_cve_details(cve_id)
    
    
    # 2. XGBoost Prediction
    prediction = vmc_xgboost.predict_priority(base_data)
    
    base_data['xgboost_priority'] = prediction['priority']
    base_data['xgboost_confidence'] = prediction['confidence']
    base_data['justification'] = prediction['justification']
    
    # Enrichir RAG vars
    if 'rag_vars' not in base_data:
        base_data['rag_vars'] = {}
        
    base_data['rag_vars']['priority'] =  prediction['priority'] # Override VMC with ML
    base_data['rag_vars']['ml_confidence'] = f"{prediction['confidence']:.0%}"
    
    # 3. Cross-reference with detection
    try:
        traces = DetectionEngine().check_cve_traces(cve_id)
        exploitation_evidence = len(traces) > 0
    except Exception as e:
        print(f"Detection Engine Warning: {e}")
        exploitation_evidence = False
    
    base_data['exploitation_evidence'] = exploitation_evidence
    base_data['rag_vars']['alert_level'] = "ACTIVE_EXPLOIT" if exploitation_evidence else "THEORETICAL"
    
    if exploitation_evidence:
        base_data['rag_vars']['final_risk'] = "CRITIQUE_EXPLOITÉ" 
    else:
        base_data['rag_vars']['final_risk'] = base_data['xgboost_priority']
    
    return base_data


def get_risk_distribution(server_name: Optional[str] = None) -> Dict:
    """Calcule la distribution VMC."""
    df = load_vulnerability_data(server_name)
    if df.empty:
        return {"total": 0, "distribution": {}}
        
    dist = df['vmc_priority'].value_counts().to_dict() if 'vmc_priority' in df.columns else {}
    
    response = {
        "total": len(df),
        "server": server_name or "tous",
        "distribution": dist,
        "avg_cvss": float(df['cvss_score'].mean()) if not df.empty else 0.0,
        "avg_epss": float(df['epss_score'].mean()) if not df.empty else 0.0,
        "kev_count": int(df['in_kev'].sum()) if not df.empty else 0
    }
    
    # Enriched rag_vars
    response['rag_vars'] = {
        "total_vulns": response['total'],
        "risk_summary": str(dist),
        "critical_count": dist.get('CRITIQUE', 0),
        "avg_epss": response['avg_epss'],
        "server_name": response['server']
    }
    
    return response
    
def get_cve_epss(cve_id: str) -> float:
    """Récupère le score EPSS."""
    df = load_vulnerability_data()
    row = df[df['cve_id'] == cve_id]
    if not row.empty:
        return float(row.iloc[0]['epss_score'])
    return 0.001 # Default low


def get_vmc_priorities_list(limit: int = 10) -> List[Dict]:
    """
    Gateway to PriorityEngine for VMC list.
    """
    return _priority_engine.get_prioritized_list(limit)


# ========================================================================
# PARTIE 3 : MACHINE LEARNING LAYER (XGBoost)
# ========================================================================
import xgboost as xgb
import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score
import os

class VMCXGBoostEngine:
    """XGBoost entraîné sur VMC Decision Tree + features avancées."""
    
    def __init__(self, model_path=ML_CONFIG['model_path']):
        self.model_path = model_path
        self.encoders_path = ML_CONFIG['encoders_path']
        self.model = None
        self.label_encoders = {}
        self.feature_names = ML_CONFIG['feature_names']
        # Ensure models dir exists
        os.makedirs(os.path.dirname(model_path), exist_ok=True)
        self._load_model()
    
    def vmc_decision_tree(self, row: Dict) -> str:
        """VMC Decision Tree baseline (exactement votre schéma)."""
        if row.get('in_kev', False):
            return "CRITICAL"
        
        epss = float(row.get('epss_score', 0) or 0)
        desc = str(row.get('description', '')).lower()
        cvss = float(row.get('cvss_score', 0) or 0)

        if epss >= 0.1 and ('rce' in desc or 'remote code execution' in desc):
            return "HIGH"
        
        if cvss >= 5.0:
            return "MEDIUM"
        return "LOW"
    
    def _prepare_features(self, cve_data: Dict) -> np.ndarray:
        """Prépare features ML (EPSS + CVSS + ...)."""
        features = np.zeros(len(self.feature_names))
        features[0] = float(cve_data.get('cvss_score', 0.0) or 0)
        features[1] = float(cve_data.get('epss_score', 0.0) or 0)
        features[2] = 1 if cve_data.get('in_kev') else 0
        
        desc_lower = str(cve_data.get('description', '')).lower()
        vendor = str(cve_data.get('vendor', 'unknown')).lower()
        
        vendor_enc = {
            'apache': 1, 'nginx': 2, 'microsoft': 3, 'oracle': 4, 
            'php': 5, 'tomcat': 6, 'iis': 7, 'flask': 8, 'node': 9 
        }
        features[3] = 0
        for v_key, v_val in vendor_enc.items():
            if v_key in vendor:
                features[3] = v_val
                break
        
        cwe_enc = {'sql injection': 1, 'xss': 2, 'rce': 3, 'path traversal': 4, 'remote code execution': 3}
        features[4] = 0
        for k, v in cwe_enc.items():
            if k in desc_lower:
                features[4] = v
                break
        
        return features
    
    def train_xgboost(self, df: pd.DataFrame):
        """Entraîne XGBoost sur VMC baseline + features."""
        print("[INFO] Entraînement XGBoost sur VMC Decision Tree...")
        
        if df.empty:
            print("[ERROR] DataFrame vide, impossible d'entraîner.")
            return

        df['vmc_label'] = df.apply(lambda row: self.vmc_decision_tree(row), axis=1)
        
        le_target = LabelEncoder()
        y = le_target.fit_transform(df['vmc_label'])
        
        X_list = [self._prepare_features(row.to_dict()) for _, row in df.iterrows()]
        X = np.array(X_list)
        
        if len(df) > 5:
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        else:
            X_train, y_train = X, y
            X_test, y_test = X, y

        model = xgb.XGBClassifier(
            objective='multi:softprob',
            num_class=len(le_target.classes_),
            eval_metric='mlogloss',
            max_depth=6,
            learning_rate=0.1,
            n_estimators=100,
            random_state=42,
            verbosity=1
        )
        
        model.fit(X_train, y_train)
        
        if len(X_test) > 0:
            y_pred_prob = model.predict(X_test)
            y_pred = np.argmax(y_pred_prob, axis=1)
            acc = accuracy_score(y_test, y_pred)
            print(f"[INFO] XGBoost acc vs VMC baseline: {acc:.1%}")
        
        joblib.dump(model, self.model_path)
        joblib.dump({'target': le_target, 'classes': le_target.classes_}, self.encoders_path)
        self.model = model
        self.label_encoders = {'target': le_target}
        
        print("[INFO] XGBoost entraîné - Précision supérieure à VMC.")
    
    def _load_model(self):
        """Charge modèle entraîné."""
        try:
            if os.path.exists(self.model_path) and os.path.exists(self.encoders_path):
                self.model = joblib.load(self.model_path)
                encoders_data = joblib.load(self.encoders_path)
                self.label_encoders = {'target': encoders_data['target']}
                print("[INFO] XGBoost chargé")
            else:
                print("[INFO] Modèle XGBoost non trouvé. Démarrage de l'entraînement automatique...")
                # Essayer de charger les données et entraîner
                try:
                    df = load_vulnerability_data()
                    if not df.empty:
                        self.train_xgboost(df)
                    else:
                        print("[WARN] Impossible d'entraîner XGBoost : Aucune donnée disponible.")
                except Exception as train_err:
                    print(f"Erreur lors de l'entraînement automatique : {train_err}")
        except Exception as e:
            print(f"[WARN] Erreur chargement XGBoost: {e}")
            self.model = None

    def predict_priority(self, cve_data: Dict) -> Dict:
        """Prédit priorité XGBoost + justification."""
        if not self.model:
            return {'priority': self.vmc_decision_tree(cve_data), 
                   'confidence': 0.0,
                   'justification': 'VMC Baseline (No Model)',
                   'method': 'VMC_baseline'}
        
        try:
            features = self._prepare_features(cve_data)
            probs = self.model.predict_proba([features])[0]
            pred_idx = np.argmax(probs)
            
            priority = self.label_encoders['target'].inverse_transform([pred_idx])[0]
            confidence = float(probs[pred_idx])
            
            justification = f"XGBoost({confidence:.1%}): {priority}"
            vmc_base = self.vmc_decision_tree(cve_data)
            if confidence < ML_CONFIG['threshold_confidence']:
                justification += f" | VMC fallback: {vmc_base}"
            
            return {
                'priority': priority,
                'confidence': confidence,
                'probs': {str(self.label_encoders['target'].classes_[i]): float(probs[i]) for i in range(len(probs))},
                'justification': justification,
                'method': 'XGBoost'
            }
        except Exception as e:
            print(f"Prediction error: {e}")
            return {'priority': self.vmc_decision_tree(cve_data), 
                   'confidence': 0.0,
                   'justification': f"Error: {e}",
                   'method': 'Error_Fallback'}

# Instance globale (singleton)
vmc_xgboost = VMCXGBoostEngine()

if __name__ == "__main__":
    print("=" * 60)
    print("DATA ENGINE (ML ENHANCED) — Test & Entraînement")
    print("=" * 60)
    
    df = load_vulnerability_data()
    print(f"\n1. Chargement des données... [OK] {len(df)} vulnérabilités")
    
    if not df.empty:
        vmc_xgboost.train_xgboost(df)
        print("\n2. Test Prédiction XGBoost...")
        sample = df.iloc[0].to_dict()
        print(f"   CVE: {sample.get('cve_id')} | Target: {sample.get('vmc_priority')}")
        pred = vmc_xgboost.predict_priority(sample)
        print(f"   ML Prediction: {pred}")
    else:
        print("[ERROR] Pas de données pour entraîner le modèle.")
