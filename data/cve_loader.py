"""
CVE Database Loader — Table Unique (serveur HTTP).
Télécharge et fusionne : NVD API 2.0 + CISA KEV + EPSS FIRST.org
dans une seule table 'cve'.

Cible : CVEs affectant un serveur HTTP/web (Apache, Nginx, Flask, etc.)

Usage:
    python3 data/cve_loader.py              # Pipeline complet
    python3 data/cve_loader.py --kev-only   # MAJ KEV uniquement
    python3 data/cve_loader.py --epss-only  # MAJ EPSS uniquement
    python3 data/cve_loader.py --stats      # Statistiques
"""
import requests
import sqlite3
import json
import time
import sys
import os
from datetime import datetime
from typing import List, Dict, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import DATABASE_CONFIG

# ============================================================
# CONFIGURATION
# ============================================================

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

# NVD rate limit: 5 req/30s sans API key, 50 req/30s avec
NVD_API_KEY = os.environ.get("NVD_API_KEY", None)
NVD_DELAY = 6.5 if not NVD_API_KEY else 0.6
NVD_PAGE_SIZE = 2000

# Mots-clés pour chercher les CVEs affectant un serveur HTTP/web
HTTP_SERVER_KEYWORDS = [
    "apache http server",
    "nginx",
    "flask",
    "django",
    "node.js http",
    "express.js",
    "tomcat",
    "IIS web server",
    "web server remote code execution",
    "web server SQL injection",
    "web server cross-site scripting",
    "web server path traversal",
    "web server SSRF",
    "web server command injection",
    "web application deserialization",
    "HTTP server denial of service",
    "web server authentication bypass",
    "web server file upload",
]


# ============================================================
# PARTIE 1 : CRÉATION DE LA BASE DE DONNÉES
# ============================================================

def create_database():
    """Crée la BDD SQLite avec la table unique 'cve' et 'server_vulns'."""
    db_path = DATABASE_CONFIG["db_path"]
    os.makedirs(os.path.dirname(db_path) if os.path.dirname(db_path) else ".", exist_ok=True)

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Table unique CVE (NVD + KEV + EPSS fusionnés)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cve (
            cve_id TEXT PRIMARY KEY,
            description TEXT,
            cvss_score REAL,
            cvss_vector TEXT,
            published_date TEXT,
            last_modified TEXT,
            cwe_id TEXT,
            vendor TEXT,
            product TEXT,
            in_kev INTEGER DEFAULT 0,
            kev_date_added TEXT,
            kev_due_date TEXT,
            kev_action TEXT,
            kev_ransomware TEXT,
            epss_score REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            epss_date TEXT
        )
    """)

    # Table des vulnérabilités détectées sur les serveurs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS server_vulns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_name TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            detected_date TEXT,
            status TEXT DEFAULT 'open',
            FOREIGN KEY (cve_id) REFERENCES cve(cve_id)
        )
    """)

    # Index pour performance
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cve_kev ON cve(in_kev)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cve_epss ON cve(epss_score)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cve_cvss ON cve(cvss_score)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sv_server ON server_vulns(server_name)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sv_cve ON server_vulns(cve_id)")

    conn.commit()
    conn.close()
    print(f"[OK] Base de données créée : {db_path}")


# ============================================================
# PARTIE 2 : TÉLÉCHARGEMENT NVD (CVEs serveurs HTTP)
# ============================================================

def _extract_cvss(metrics: dict) -> Tuple[float, str]:
    """Extrait CVSS score + vecteur (préfère v3.1 > v3.0 > v2)."""
    for key in ["cvssMetricV31", "cvssMetricV30"]:
        if key in metrics and metrics[key]:
            data = metrics[key][0]["cvssData"]
            return data.get("baseScore", 0.0), data.get("vectorString", "")
    if "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
        data = metrics["cvssMetricV2"][0]["cvssData"]
        return data.get("baseScore", 0.0), data.get("vectorString", "")
    return 0.0, ""


def _extract_cwe(weaknesses: list) -> str:
    """Extrait le CWE ID principal."""
    for w in weaknesses:
        for desc in w.get("description", []):
            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                return desc["value"]
    return ""


def _extract_vendor_product(configurations: list) -> Tuple[str, str]:
    """Extrait vendor et product depuis CPE."""
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                cpe = match.get("criteria", "")
                parts = cpe.split(":")
                if len(parts) >= 5:
                    return parts[3], parts[4]
    return "", ""


def _parse_nvd_cve(item: dict) -> Optional[tuple]:
    """Parse un objet CVE de l'API NVD en tuple pour insertion."""
    cve = item.get("cve", {})
    cve_id = cve.get("id", "")
    if not cve_id:
        return None

    # Description anglaise
    descriptions = cve.get("descriptions", [])
    desc = ""
    for d in descriptions:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    if not desc and descriptions:
        desc = descriptions[0].get("value", "")

    cvss_score, cvss_vector = _extract_cvss(cve.get("metrics", {}))
    cwe_id = _extract_cwe(cve.get("weaknesses", []))
    vendor, product = _extract_vendor_product(cve.get("configurations", []))
    published = cve.get("published", "")[:10]
    modified = cve.get("lastModified", "")[:10]

    return (cve_id, desc, cvss_score, cvss_vector,
            published, modified, cwe_id, vendor, product)


def _fetch_nvd_keyword(keyword: str, headers: dict) -> List[tuple]:
    """Fetch toutes les CVEs pour un mot-clé NVD avec pagination."""
    results = []
    start_index = 0

    while True:
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": NVD_PAGE_SIZE,
            "startIndex": start_index
        }

        try:
            response = requests.get(NVD_API_URL, params=params,
                                    headers=headers, timeout=120)
            response.raise_for_status()
            data = response.json()
        except Exception as e:
            print(f"      ⚠️ Erreur: {e}")
            time.sleep(30)
            continue

        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities", [])

        for item in vulns:
            parsed = _parse_nvd_cve(item)
            if parsed:
                results.append(parsed)

        if start_index + len(vulns) >= total or not vulns:
            break

        start_index += NVD_PAGE_SIZE
        time.sleep(NVD_DELAY)

    return results


def download_nvd_cves():
    """
    Télécharge les CVEs affectant les serveurs HTTP/web depuis NVD API 2.0.
    Utilise des mots-clés ciblés pour chaque technologie web.
    """
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    print("[INFO] Téléchargement CVEs serveurs HTTP depuis NVD API 2.0...")
    print(f"   API Key: {'[OK] Oui' if NVD_API_KEY else '[WARN] Non (rate limit 5 req/30s)'}")
    print(f"   [INFO] {len(HTTP_SERVER_KEYWORDS)} catégories de recherche\n")

    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()

    all_cve_ids = set()
    total_new = 0

    for i, keyword in enumerate(HTTP_SERVER_KEYWORDS, 1):
        print(f"   [{i}/{len(HTTP_SERVER_KEYWORDS)}] \"{keyword}\"...", end=" ", flush=True)

        results = _fetch_nvd_keyword(keyword, headers)

        # Dédupliquer et insérer
        new_count = 0
        for row in results:
            cve_id = row[0]
            if cve_id not in all_cve_ids:
                all_cve_ids.add(cve_id)
                cursor.execute("""
                    INSERT INTO cve
                    (cve_id, description, cvss_score, cvss_vector,
                     published_date, last_modified, cwe_id, vendor, product)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        description = excluded.description,
                        cvss_score = excluded.cvss_score,
                        cvss_vector = excluded.cvss_vector,
                        published_date = excluded.published_date,
                        last_modified = excluded.last_modified,
                        cwe_id = excluded.cwe_id,
                        vendor = excluded.vendor,
                        product = excluded.product
                """, row)
                if cursor.rowcount > 0:
                    new_count += 1

        conn.commit()
        total_new += new_count
        print(f"-> {len(results)} résultats, {new_count} nouvelles")

        time.sleep(NVD_DELAY)

    conn.close()
    print(f"\n[OK] NVD: {len(all_cve_ids)} CVEs uniques, {total_new} nouvelles insérées.")


# ============================================================
# PARTIE 3 : ENRICHISSEMENT KEV (CISA)
# ============================================================

def download_kev_catalog():
    """
    Télécharge le catalogue CISA KEV et enrichit la table cve.
    Marque chaque CVE connue avec in_kev=1 + métadonnées.
    """
    print("\n[INFO] Téléchargement catalogue CISA KEV...")

    try:
        response = requests.get(KEV_URL, timeout=30)
        response.raise_for_status()
        kev_data = response.json()
    except Exception as e:
        print(f"   [ERROR] Erreur: {e}")
        return

    vulnerabilities = kev_data.get("vulnerabilities", [])
    print(f"   [INFO] {len(vulnerabilities)} CVEs dans le catalogue KEV")

    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()

    updated = 0
    for vuln in vulnerabilities:
        cve_id = vuln.get("cveID", "")
        if not cve_id:
            continue

        # Mettre à jour si la CVE est dans notre base
        cursor.execute("""
            UPDATE cve SET
                in_kev = 1,
                kev_date_added = ?,
                kev_due_date = ?,
                kev_action = ?,
                kev_ransomware = ?
            WHERE cve_id = ?
        """, (
            vuln.get("dateAdded", ""),
            vuln.get("dueDate", ""),
            vuln.get("requiredAction", ""),
            vuln.get("knownRansomwareCampaignUse", "Unknown"),
            cve_id
        ))
        if cursor.rowcount > 0:
            updated += 1

    conn.commit()
    conn.close()
    print(f"[OK] KEV: {updated} CVEs de notre base marquées comme KEV.")


# ============================================================
# PARTIE 4 : SCORES EPSS (FIRST.org API)
# ============================================================

def download_epss_scores():
    """
    Télécharge les scores EPSS pour toutes les CVEs de la base.
    Appels batch de 30 CVEs par requête.
    """
    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()

    cursor.execute("SELECT cve_id FROM cve ORDER BY cve_id")
    all_cves = [row[0] for row in cursor.fetchall()]

    if not all_cves:
        print("   [ERROR] Aucune CVE dans la base.")
        conn.close()
        return

    print(f"\n[INFO] Téléchargement scores EPSS pour {len(all_cves):,} CVEs...")

    batch_size = 30
    total_updated = 0
    today = datetime.now().strftime("%Y-%m-%d")

    for i in range(0, len(all_cves), batch_size):
        batch = all_cves[i:i + batch_size]
        cve_param = ",".join(batch)

        try:
            response = requests.get(EPSS_API_URL,
                                    params={"cve": cve_param}, timeout=30)
            response.raise_for_status()
            data = response.json()

            if data.get("status") == "OK" and data.get("data"):
                for entry in data["data"]:
                    cursor.execute("""
                        UPDATE cve SET
                            epss_score = ?,
                            epss_percentile = ?,
                            epss_date = ?
                        WHERE cve_id = ?
                    """, (
                        float(entry["epss"]),
                        float(entry["percentile"]),
                        entry.get("date", today),
                        entry["cve"]
                    ))
                    total_updated += 1

            conn.commit()
        except Exception as e:
            print(f"   [WARN] Erreur batch EPSS (index {i}): {e}")

        # Progress tous les 100 batches
        if (i // batch_size) % 100 == 0 and i > 0:
            print(f"   [INFO] {i:,}/{len(all_cves):,} — {total_updated:,} scores EPSS")

        time.sleep(0.5)

    conn.close()
    print(f"[OK] EPSS: {total_updated:,}/{len(all_cves):,} scores mis à jour.")


# ============================================================
# PARTIE 5 : FONCTIONS UTILITAIRES (pour le RAG)
# ============================================================

def get_all_cve_descriptions() -> List[Dict]:
    """
    Récupère toutes les descriptions de CVE pour l'indexation RAG.
    Utilisé par vectorstore.py.
    """
    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()

    cursor.execute("""
        SELECT cve_id, description, cvss_score, vendor, product,
               in_kev, epss_score
        FROM cve
        WHERE description IS NOT NULL AND description != ''
    """)

    results = []
    for row in cursor.fetchall():
        results.append({
            "cve_id": row[0],
            "description": row[1],
            "metadata": {
                "cvss_score": row[2],
                "vendor": row[3],
                "product": row[4],
                "in_kev": bool(row[5]) if row[5] is not None else False,
                "epss_score": row[6] if row[6] is not None else 0.0
            }
        })

    conn.close()
    return results


def get_stats() -> Dict:
    """Retourne les statistiques de la base."""
    conn = sqlite3.connect(DATABASE_CONFIG["db_path"])
    cursor = conn.cursor()

    stats = {}
    cursor.execute("SELECT COUNT(*) FROM cve")
    stats["total_cves"] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM cve WHERE in_kev = 1")
    stats["kev_count"] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM cve WHERE epss_score > 0")
    stats["epss_count"] = cursor.fetchone()[0]

    cursor.execute("SELECT AVG(cvss_score) FROM cve WHERE cvss_score > 0")
    avg = cursor.fetchone()[0]
    stats["avg_cvss"] = round(avg, 2) if avg else 0

    cursor.execute("SELECT COUNT(DISTINCT server_name) FROM server_vulns")
    stats["servers"] = cursor.fetchone()[0]

    conn.close()
    return stats


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="CVE Database Loader — Serveur HTTP")
    parser.add_argument("--kev-only", action="store_true",
                        help="Mettre à jour uniquement le catalogue KEV")
    parser.add_argument("--epss-only", action="store_true",
                        help="Mettre à jour uniquement les scores EPSS")
    parser.add_argument("--stats", action="store_true",
                        help="Afficher les statistiques")
    args = parser.parse_args()

    print("=" * 60)
    print("CVE DATABASE LOADER — Serveur HTTP")
    print("=" * 60)

    if args.stats:
        stats = get_stats()
        print(f"\n[INFO] Statistiques :")
        for k, v in stats.items():
            print(f"   {k}: {v:,}" if isinstance(v, int) else f"   {k}: {v}")
        sys.exit(0)

    # Toujours créer/vérifier la structure
    create_database()

    if args.kev_only:
        download_kev_catalog()
    elif args.epss_only:
        download_epss_scores()
    else:
        # Pipeline complet
        print(f"\n{'='*60}")
        print("ÉTAPE 1/3 : CVEs serveurs HTTP (NVD API 2.0)")
        print(f"{'='*60}")
        download_nvd_cves()

        print(f"\n{'='*60}")
        print("ÉTAPE 2/3 : Catalogue CISA KEV")
        print(f"{'='*60}")
        download_kev_catalog()

        print(f"\n{'='*60}")
        print("ÉTAPE 3/3 : Scores EPSS FIRST.org")
        print(f"{'='*60}")
        download_epss_scores()

    # Stats finales
    print(f"\n{'='*60}")
    stats = get_stats()
    print(f"[INFO] Base de données finale :")
    print(f"   Total CVEs   : {stats['total_cves']:,}")
    print(f"   KEV actives   : {stats['kev_count']:,}")
    print(f"   Avec EPSS     : {stats['epss_count']:,}")
    print(f"   CVSS moyen    : {stats['avg_cvss']}")
    print(f"   Serveurs      : {stats['servers']}")
    print(f"{'='*60}")
    print("[OK] Terminé !")
