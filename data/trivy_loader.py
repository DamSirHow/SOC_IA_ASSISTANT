"""
Trivy Loader & EPSS Updater - Script unifié pour l'import des scans Trivy et la mise à jour des scores EPSS.
Ce script remplace la logique de importers.py (pour Trivy) et epss_updater.py.

Fonctionnalités :
1. Parse le rapport Trivy (JSON ou XML).
2. Insère ou met à jour les vulnérabilités dans la base de données SQLite (table 'cve' et 'server_vulns').
3. Met à jour les scores EPSS pour ces CVEs via l'API FIRST.org.

Usage:
    python3 data/trivy_loader.py
    python3 data/trivy_loader.py --date 2024-01-12
"""

import sys
import os
import sqlite3
import json
import requests
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import List, Dict, Any, Optional
import argparse


# Configuration paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
from config import DATABASE_CONFIG

TRIVY_FILE = os.path.join(BASE_DIR, "data", "trivy_report_final.xml")
EPSS_API_URL = "https://api.first.org/data/v1/epss"


def parse_trivy(file_path: str) -> List[Dict[str, Any]]:
    """
    Parses Trivy report (JSON or XML) to extract vulnerabilities.
    Returns: List of dicts with keys: cve_id, cvss_score, description, source.
    """
    if not os.path.exists(file_path):
        print(f"Trivy file not found: {file_path}")
        return []

    cve_list = []
    
    # Try parsing as JSON first
    try:
        with open(file_path, 'r') as f:
            content = f.read().strip()
            
        if content.startswith('{'):
            data = json.loads(content)
            # CycloneDX JSON
            if data.get('bomFormat') == 'CycloneDX':
                for vuln in data.get('vulnerabilities', []):
                    cve_id = vuln.get('id')
                    if not cve_id: continue

                    cvss_score = 0.0
                    if 'ratings' in vuln:
                        for rating in vuln['ratings']:
                            if 'score' in rating:
                                try:
                                    cvss_score = float(rating['score'])
                                    break
                                except ValueError:
                                    pass
                    
                    cve_list.append({
                        "cve_id": cve_id,
                        "cvss_score": cvss_score,
                        "description": vuln.get('description', 'Imported from Trivy JSON'),
                        "source": "Trivy (JSON)"
                    })
                return cve_list
    except Exception as e:
        print(f"JSON parsing failed, falling back to XML: {e}")

    # Fallback to XML parsing (CycloneDX XML)
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
        
        # Define namespaces to try
        namespaces = [
            {'b': 'http://cyclonedx.org/schema/bom/1.4'},
            {'b': 'http://cyclonedx.org/schema/bom/1.5'},
            {'b': 'http://cyclonedx.org/schema/bom/1.3'},
            {'b': 'http://cyclonedx.org/schema/bom/1.2'},
            {} # No namespace
        ]

        vulns = []
        used_ns = {}
        
        # Try to find vulnerabilities with different namespaces
        for ns in namespaces:
            if ns:
                found = root.findall(".//b:vulnerability", ns)
                if found:
                    vulns = found
                    used_ns = ns
                    break
            else:
                found = root.findall(".//vulnerability")
                if found:
                    vulns = found
                    break
        
        # If still no vulnerabilities found, try a broader search (ignoring namespace)
        if not vulns:
             # Iterate all elements and check tag name
             for elem in root.iter():
                 if elem.tag.endswith('vulnerability'):
                     vulns.append(elem)

        print(f"   [INFO] Found {len(vulns)} potential vulnerabilities in XML structure.")

        for vuln in vulns:
            # Extract ID
            cve_id = None
            # Try specific namespace first if we found one
            if used_ns:
                id_elem = vuln.find("b:id", used_ns)
                if id_elem is not None: cve_id = id_elem.text
            
            # Fallback to local name search if naive search failed or no namespace used
            if not cve_id:
                for child in vuln:
                    if child.tag.endswith('id'):
                        cve_id = child.text
                        break
            
            if not cve_id: continue
            
            # Cleanup CVE ID (sometimes it might be a URL or have extras)
            if not cve_id.startswith("CVE-"):
                # Check if it has an alias that is a CVE
                # (Implementation detail: sometimes source is GHSA, but aliases has CVE)
                # For now, let's just stick to what we find in ID, or look for references if needed.
                # But typically Trivy reports put CVE-xxx in id or references.
                pass

            cvss_score = 0.0
            
            # Extract Ratings
            ratings_elem = None
            if used_ns:
                ratings_elem = vuln.find("b:ratings", used_ns)
            
            if not ratings_elem:
                for child in vuln:
                    if child.tag.endswith('ratings'):
                        ratings_elem = child
                        break

            if ratings_elem is not None:
                for rating in ratings_elem:
                    score_elem = None
                    if used_ns:
                        score_elem = rating.find("b:score", used_ns)
                    
                    if not score_elem:
                        for child in rating:
                            if child.tag.endswith('score'):
                                score_elem = child
                                break
                    
                    if score_elem is not None:
                        try:
                            cvss_score = float(score_elem.text)
                            if cvss_score > 0: break # Keep first valid score
                        except (ValueError, TypeError):
                            pass
            
            # Extract Description
            description = "Imported from Trivy XML"
            desc_elem = None
            if used_ns:
                desc_elem = vuln.find("b:description", used_ns)
            
            if not desc_elem:
                for child in vuln:
                    if child.tag.endswith('description'):
                        desc_elem = child
                        break
            
            if desc_elem is not None and desc_elem.text:
                description = desc_elem.text

            cve_list.append({
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "description": description,
                "source": "Trivy (XML)"
            })
            
        return cve_list
    except Exception as e:
        print(f"Error parsing Trivy XML: {e}")
        return []


def sync_to_database(vulns: List[Dict[str, Any]]) -> List[str]:
    """
    Inserts or updates vulnerabilities in SQLite.
    Returns: List of CVE IDs processed.
    """
    if not vulns:
        return []

    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()
    server_name = "vulnerable-server-01"
    
    # Filtrage et déduplication
    unique_vulns = {}

    
    for v in vulns:
        cve_id = v['cve_id']
        # if not cve_id.startswith("CVE-"): continue # Allow non-CVEs if they are important? No, system focuses on CVEs.
        
        if cve_id not in unique_vulns:
            unique_vulns[cve_id] = v
        else:
            if v['cvss_score'] > unique_vulns[cve_id]['cvss_score']:
                unique_vulns[cve_id]['cvss_score'] = v['cvss_score']
            if len(v['description']) > len(unique_vulns[cve_id]['description']):
                unique_vulns[cve_id]['description'] = v['description']

    print(f"Syncing {len(unique_vulns)} unique vulnerabilities to DB...")
    
    cve_ids = []
    
    for cve_id, data in unique_vulns.items():
        cve_ids.append(cve_id)
        
        # 1. UPSERT into 'cve' table
        cursor.execute("""
            INSERT INTO cve (cve_id, description, cvss_score, in_kev, epss_score)
            VALUES (?, ?, ?, 0, 0.0)
            ON CONFLICT(cve_id) DO UPDATE SET
                description = CASE 
                    WHEN (description IS NULL OR description LIKE 'Imported%' OR length(description) < 10) 
                    THEN excluded.description 
                    ELSE description 
                END,
                cvss_score = CASE 
                    WHEN (cvss_score = 0.0 OR cvss_score IS NULL) 
                    THEN excluded.cvss_score 
                    ELSE cvss_score 
                END
        """, (cve_id, data['description'], data['cvss_score']))
        
        # 2. Link to server in 'server_vulns'
        cursor.execute("""
            INSERT OR IGNORE INTO server_vulns (server_name, cve_id, detected_date, status)
            VALUES (?, ?, ?, 'open')
        """, (server_name, cve_id, datetime.now().strftime("%Y-%m-%d")))

    conn.commit()
    conn.close()
    return cve_ids


def update_epss(cve_ids: List[str], date: Optional[str] = None):
    """
    Fetches and updates EPSS scores for the given CVE IDs.
    """
    if not cve_ids:
        print("No CVEs provided for EPSS update.")
        return

    print(f"Updating EPSS for {len(cve_ids)} CVEs...")
    
    chunk_size = 50
    chunks = [cve_ids[i:i + chunk_size] for i in range(0, len(cve_ids), chunk_size)]
    
    updated_count = 0
    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()

    for chunk in chunks:
        # Filter only valid CVE format for API
        valid_cves = [c for c in chunk if c.startswith("CVE-")]
        if not valid_cves: continue

        params = {"cve": ",".join(valid_cves)}
        if date: params["date"] = date
        
        try:
            response = requests.get(EPSS_API_URL, params=params, timeout=30)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "OK":
                    for entry in data.get("data", []):
                        epss_date = entry.get("date", datetime.now().strftime("%Y-%m-%d"))
                        cursor.execute("""
                            UPDATE cve SET
                                epss_score = ?,
                                epss_percentile = ?,
                                epss_date = ?
                            WHERE cve_id = ?
                        """, (
                            float(entry["epss"]),
                            float(entry["percentile"]),
                            epss_date,
                            entry["cve"]
                        ))
                        updated_count += 1
            else:
                print(f"EPSS API Error: {response.status_code}")
        except Exception as e:
            print(f"Network error updating EPSS: {e}")

    conn.commit()
    conn.close()
    print(f"{updated_count}/{len(cve_ids)} EPSS scores updated.")



def get_server_cves_from_db() -> List[str]:
    """Retrieves CVE IDs associated with servers to update their EPSS."""
    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()
    cursor.execute("SELECT DISTINCT cve_id FROM server_vulns")
    rows = cursor.fetchall()
    conn.close()
    return [row[0] for row in rows]


def main():
    parser = argparse.ArgumentParser(description="Trivy Importer & EPSS Updater")
    parser.add_argument("--date", type=str, default=None, help="Date for historical EPSS scores (YYYY-MM-DD)")
    parser.add_argument("--update", action="store_true", help="Only update EPSS scores for existing Server CVEs")
    args = parser.parse_args()

    print("Starting Trivy Import & EPSS Update...")

    cve_ids = []

    if args.update:
        print("Update mode: Skipping new import, updating EPSS for Server CVEs only.")
        cve_ids = get_server_cves_from_db()
        print(f"Found {len(cve_ids)} Server CVEs in database.")
    else:
        # 1. Parse Trivy
        print(f"Parsing: {os.path.basename(TRIVY_FILE)}")
        trivy_data = parse_trivy(TRIVY_FILE)
        if not trivy_data:
            print("No data found in Trivy report.")
            return

        # 2. Sync DB
        cve_ids = sync_to_database(trivy_data)
    
    # 3. Update EPSS
    if cve_ids:
        update_epss(cve_ids, args.date)
    
    print("Completed.")

if __name__ == "__main__":
    main()

