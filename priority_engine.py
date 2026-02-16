"""
Priority Engine - Cerveau de la priorisation des vulnérabilités.
Calcule les scores de risque (VMC) en utilisant des règles déterministes et du Machine Learning.
"""
from typing import List, Dict, Any, Optional
import pandas as pd
import json
import sqlite3
import os
from config import DATABASE_CONFIG

class PriorityEngine:
    """
    Core engine for prioritizing vulnerabilities detected on the server.
    Uses Machine Learning (XGBoost) and Decision Trees to calculate risk scores.
    Source of data: Database (server_vulns + cve tables) & Vectorstore (RAG).
    """
    
    def __init__(self, db_path: str = DATABASE_CONFIG["db_path"]):
        self.db_path = db_path
        self._vulnerabilities = None
        self._kev_list = None
        
        # Load ML Configuration
        pass # Placeholder for ML model loading if needed in init, kept simple here

    def _get_kev_list(self) -> List[str]:
        """Retrieves KEV CVE IDs directly from DB."""
        if self._kev_list is not None:
            return self._kev_list
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT cve_id FROM cve WHERE in_kev = 1")
            self._kev_list = [row[0] for row in cursor.fetchall()]
            conn.close()
        except Exception as e:
            print(f"Error loading KEV list from DB: {e}")
            self._kev_list = []
            
        return self._kev_list

    def _load_data(self) -> pd.DataFrame:
        """Loads data from Database (server_vulns) and/or Vectorstore."""
        if self._vulnerabilities is not None:
            return self._vulnerabilities
        
        # 1. Load from DB (server_vulns JOIN cve)
        try:
            conn = sqlite3.connect(self.db_path)
            query = """
                SELECT sv.server_name, sv.cve_id, sv.status, sv.detected_date,
                       c.description, c.cvss_score, c.epss_score, 
                       c.in_kev, c.vendor, c.product, c.cwe_id
                FROM server_vulns sv
                LEFT JOIN cve c ON sv.cve_id = c.cve_id
                WHERE sv.status = 'open'
            """
            server_df = pd.read_sql(query, conn)
            conn.close()
            
            if not server_df.empty:
                # Ensure float types
                server_df['cvss_score'] = server_df['cvss_score'].astype(float).fillna(0.0)
                server_df['epss_score'] = server_df['epss_score'].astype(float).fillna(0.0)
                server_df['in_kev'] = server_df['in_kev'].astype(bool).fillna(False)
                
                self._vulnerabilities = server_df
                print(f"[INFO] Loaded {len(server_df)} CVEs from Database.")
                return server_df
                
        except Exception as e:
            print(f"[WARN] Error loading from DB: {e}")

        # 2. Fallback: Vectorstore (Semantic Search)
        # Only if DB is empty or failed, try to find *something* relevant (e.g. general web vulns)
        # This is more of a demo fallback or for RAG context
        print("[WARN] Database empty or failed, attempting Vectorstore fallback...")
        try:
            from utils.vectorstore import load_vectorstore, search_similar
            vectorstore = load_vectorstore()
            if vectorstore:
                # Search for "web server vulnerability" to populate context
                results = search_similar(vectorstore, "web server vulnerability", k=50)
                vulns = []
                for doc, score in results:
                    if score < 0.4:  # Relevance threshold
                        vulns.append({
                            'cve_id': doc.metadata.get('cve_id', 'Unknown'),
                            'description': doc.page_content,
                            'cvss_score': float(doc.metadata.get('cvss_score', 0.0)),
                            'epss_score': float(doc.metadata.get('epss_score', 0.0)),
                            'in_kev': bool(doc.metadata.get('in_kev', False)),
                            'vendor': doc.metadata.get('vendor', 'Unknown'),
                            'product': doc.metadata.get('product', 'Unknown'),
                            'source': 'vectorstore',
                            'server_name': 'vectorstore-context'
                        })
                
                if vulns:
                    self._vulnerabilities = pd.DataFrame(vulns)
                    print(f"[INFO] Loaded {len(vulns)} CVEs from Vectorstore.")
                    return self._vulnerabilities

        except ImportError:
            print("[WARN] Vectorstore modules not found.")
        except Exception as e:
            print(f"[WARN] Vectorstore fallback failed: {e}")

        print("[ERROR] No data available (DB empty, Vectorstore failed).")
        return pd.DataFrame()

    def get_cve_details(self, cve_id: str) -> Dict:
        """Retrieves full CVE details from DB (priority) or Vectorstore."""
        
        # 1. DB Lookup
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.execute("""
                SELECT description, cvss_score, epss_score, vendor, product, 
                       in_kev, cwe_id 
                FROM cve WHERE cve_id = ?
            """, (cve_id,))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                return {
                    'cve_id': cve_id,
                    'description': row[0] or '',
                    'cvss_score': row[1] or 0.0,
                    'epss_score': row[2] or 0.0,
                    'vendor': row[3] or 'Unknown',
                    'product': row[4] or 'Unknown',
                    'in_kev': bool(row[5]),
                    'cwe_id': row[6] or '',
                    'source': 'cve_database'
                }
        except Exception as e:
            print(f"Error fetching details from DB for {cve_id}: {e}")

        # 2. Vectorstore Lookup
        try:
            from utils.vectorstore import load_vectorstore, search_similar
            
            # Assuming we can mock a search or retrieve by metadata if vectorstore supports it
            # Standard search_similar searches by content embedding. 
            # We search for the ID itself as query
            results = search_similar(load_vectorstore(), cve_id, k=1)
            if results:
                doc, score = results[0]
                # Check if it's the right CVE (simple check on content or metadata)
                if cve_id in doc.page_content or doc.metadata.get('cve_id') == cve_id:
                    return {
                        'cve_id': cve_id,
                        'description': doc.page_content,
                        'cvss_score': doc.metadata.get('cvss_score', 0.0),
                        'epss_score': doc.metadata.get('epss_score', 0.0),
                        'vendor': doc.metadata.get('vendor', 'Unknown'),
                        'in_kev': doc.metadata.get('in_kev', False),
                        'source': 'vectorstore'
                    }
        except Exception:
            pass
            
        return {'cve_id': cve_id, 'description': 'Description non trouvée.', 'source': 'missing'}

    def score_vulnerability(self, cve_data: Dict) -> Dict:
        """
        Calculates VMC Score (Priorité) based on CVSS, EPSS, KEV and Context.
        Returns dict with score, priority_level, and factors.
        """
        # ... (Existing scoring logic logic remains valid, but using input dict)
        # We can reuse the existing logic if we map the DataFrame row to dict
        
        cvss = float(cve_data.get('cvss_score', 0.0))
        epss = float(cve_data.get('epss_score', 0.0))
        in_kev = bool(cve_data.get('in_kev', False))
        has_rce = "remote code execution" in str(cve_data.get('description', '')).lower()
        
        # --- Scoring VMC (Simplifié pour l'instant, ou appel ML) ---
        # 1. Base Score (CVSS max 10) -> 40%
        score = cvss * 4.0
        
        # 2. Threat Score (EPSS + KEV) -> 40%
        threat_score = 0
        if in_kev:
            threat_score += 20
        threat_score += (epss * 20) # EPSS is 0-1
        score += threat_score
        
        # 3. Context Score (RCE, Business Criticality) -> 20%
        context_score = 0
        if has_rce:
            context_score += 10
        # Placeholder for asset criticality (default High server)
        context_score += 5 
        score += context_score
        
        # Normalize to 0-100
        final_score = min(100.0, score)
        
        # Determine Priority
        if final_score >= 90:
            priority = "CRITIQUE"
        elif final_score >= 70:
            priority = "HAUTE"
        elif final_score >= 40:
            priority = "MOYENNE"
        else:
            priority = "FAIBLE"
            
        return {
            "vmc_score": round(final_score, 1),
            "vmc_priority": priority,
            "vmc_code": f"VMC-{int(final_score)}",
            "has_rce": has_rce
        }

    def get_prioritized_list(self, limit: int = 20) -> List[Dict]:
        """Returns the prioritized list of vulnerabilities."""
        df = self._load_data()
        
        if df.empty:
            return []
            
        results = []
        for _, row in df.iterrows():
            # Convert row to dict
            cve_data = row.to_dict()
            
            # Calculate Score
            score_info = self.score_vulnerability(cve_data)
            
            # Merge info
            cve_data.update(score_info)
            results.append(cve_data)
            
        # Sort by VMC Score
        results.sort(key=lambda x: x['vmc_score'], reverse=True)
        
        return results[:limit]
