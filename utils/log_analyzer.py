"""
Analyseur de logs de sécurité pour détection d'exploitation.
Supporte différents formats : syslog, Apache, NGINX, custom.
"""
import re
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any
from collections import Counter


class SecurityLogAnalyzer:
    """Analyse les logs de sécurité pour détecter tentatives d'exploitation."""
    
    # Patterns d'attaque connus
    ATTACK_PATTERNS = {
        'sql_injection': [
            r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
            r"(union.*select|select.*from|insert.*into)",
            r"(or\s+1\s*=\s*1|and\s+1\s*=\s*1)",
            r"(exec\s*\(|execute\s*\()",
        ],
        'xss': [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*=",
        ],
        'path_traversal': [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e",
        ],
        'command_injection': [
            r"(;|\||&)\s*(cat|ls|wget|curl|nc|bash|sh|ping)",
            r"(exec|system|passthru|shell_exec)",
            r"/etc/passwd",
            r"/etc/shadow",
            r"/dev/tcp/",
        ],
        'rce': [
            r"eval\s*\(",
            r"base64_decode",
            r"system\s*\(",
            r"__import__",
            r"exec\s*\(",
            r"compile\s*\(",
        ],
        'ssrf': [
            r"169\.254\.169\.254",
            r"127\.0\.0\.1:\d+",
            r"10\.0\.0\.\d+",
            r"fetch\?url=",
            r"metadata",
        ],
        'deserialization': [
            r"deserialize",
            r"pickle",
            r"serialize/exec",
        ],
        'credential_exposure': [
            r"/debug/users",
            r"/api/config",
            r"secret",
            r"password",
        ],
        'file_upload': [
            r"/upload/exec",
            r"/upload",
        ],
        'template_injection': [
            r"\{\{.*\}\}",
            r"__class__",
            r"__globals__",
        ],
    }
    
    
    def __init__(self, log_dir: str = "data/logs"):
        """
        Initialize avec dossier de logs (défaut: data/logs).
        Lit apache_access.log, apache_error.log, etc.
        """
        self.log_dir = log_dir
        self.log_files = [
            "apache_access.log", 
            "apache_error.log",
            "apache_other.log"
        ]
        self.findings = []
        
        # Patterns UA suspects
        self.MALICIOUS_UA = [
            r"sqlmap", r"nikto", r"w3af", r"dirbuster",
            r"python-requests", r"golang", r"curl", r"wget", r"nmap",
            r"Greenbone", r"OpenVAS"
        ]

    def get_logs(self) -> List[Dict[str, Any]]:
        """Lit les logs pré-parsés (JSON) ou fallback sur parsing complet."""
        import os
        try:
            from data.log_parser import load_parsed_logs, parse_logs as do_parse_logs, DEFAULT_JSON_PATH
        except ImportError:
            import sys
            sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__))))
            from data.log_parser import load_parsed_logs, parse_logs as do_parse_logs, DEFAULT_JSON_PATH

        if os.path.exists(DEFAULT_JSON_PATH):
             return load_parsed_logs(DEFAULT_JSON_PATH)
             
        return do_parse_logs(self.log_dir)

    def analyze_logs(self, 
                     server_name: str, 
                     cve_description: str,
                     since_date: str,
                     log_content: Optional[List[Dict[str, Any]]] = None) -> Dict:
        """
        Analyse les logs pour détecter exploitation.
        """
        # 1. Charger les logs si nécessaire
        if log_content is None:
            logs = self.get_logs()
        else:
            logs = log_content
            
        # 2. Filtre Temporel (since_date) et Structure
        try:
            since_dt = datetime.strptime(since_date, '%Y-%m-%d')
        except ValueError:
            print(f"[WARN] Date format error: {since_date}")
            since_dt = datetime(1970, 1, 1) # All time

        # Filter logs recent enough
        filtered_logs = []
        for log in logs:
            if log.get('timestamp') == 'unknown':
                continue
            try:
                # Support ISO format from JSON or raw string
                ts_str = str(log['timestamp'])
                if 'T' in ts_str:
                    log_dt = datetime.fromisoformat(ts_str)
                else:
                    # Fallback for old format if mixed
                    # 14/Feb/2026:15:28:41 +0000
                    log_dt = datetime.strptime(ts_str.split()[0], "%d/%b/%Y:%H:%M:%S")

                if log_dt >= since_dt:
                    filtered_logs.append(log)
            except (ValueError, TypeError):
                continue

        # Limit analysis to recent logs for performance
        if len(filtered_logs) > 5000:
             filtered_logs = filtered_logs[-5000:]
            
        # 3. Préparation Analyse Patterns
        attack_types = self._identify_attack_types(cve_description)
        endpoint = self._extract_endpoint(cve_description)
        
        compiled_patterns = {}
        for attack_type in attack_types:
            raw_patterns = self.ATTACK_PATTERNS.get(attack_type, [])
            compiled_patterns[attack_type] = [
                re.compile(p, re.IGNORECASE) for p in raw_patterns
            ]
        
        suspicious_entries = []
        source_ips = Counter()
        ua_patterns = [re.compile(p, re.IGNORECASE) for p in self.MALICIOUS_UA]
        
        for log in filtered_logs:
            line = log.get('raw', '')
            action = log.get('action', '')
            
            # --- Détection Malicious User-Agent ---
            # Try to find UA in raw line 
            ua_match = re.search(r'"([^"]+)"$', line.strip())
            is_bad_ua = False
            if ua_match:
                ua = ua_match.group(1)
                for pat in ua_patterns:
                    if pat.search(ua):
                        is_bad_ua = True
                        break
            
            # Si endpoint connu, filtrer (sauf si Bad UA)
            if endpoint and endpoint not in line and not is_bad_ua:
                try:
                    # Also check in normalized action just in case
                    if endpoint not in action:
                        continue
                except:
                    continue
                
            # --- Check Attack Patterns ---
            matched = False
            confidence = 'low'
            match_reason = ''
            match_type = ''

            for attack_type, patterns in compiled_patterns.items():
                for pat in patterns:
                    # Check in the Request URL/Action primarily, or raw line
                    if pat.search(line):
                        matched = True
                        confidence = 'high'
                        match_reason = f"Matches pattern for {attack_type}"
                        match_type = attack_type
                        break
                if matched: break
            
            # If specifically looking for an endpoint and it matches, bump confidence
            if endpoint and endpoint in line:
                 matched = True
                 confidence = 'high'
                 match_reason = f"Access to vulnerable endpoint {endpoint}"
                 match_type = 'endpoint_access'

            # If not matched by pattern but IS bad UA
            if not matched and is_bad_ua:
                matched = True
                confidence = 'low'
                match_reason = 'Malicious User-Agent (Scanner)'
                match_type = 'scanner_activity'

            if matched:
                ip = log.get('ip')
                if ip and ip != 'unknown':
                    source_ips[ip] += 1
                
                suspicious_entries.append({
                    'line': line[:300], 
                    'attack_type': match_type,
                    'reason': match_reason,
                    'confidence': confidence,
                    'timestamp': log.get('timestamp')
                })

            if len(suspicious_entries) >= 50: 
                break
        
        # Determine if exploitation is detected based on HIGH confidence matches
        high_conf_entries = [e for e in suspicious_entries if e['confidence'] == 'high']
        
        return {
            'exploitation_detected': len(high_conf_entries) > 0,
            'suspicious_activity_detected': len(suspicious_entries) > 0,
            'suspicious_count': len(high_conf_entries) if high_conf_entries else len(suspicious_entries),
            'attack_types': list(set(e['attack_type'] for e in suspicious_entries)),
            'source_ips': dict(source_ips.most_common(5)),
            'sample_entries': high_conf_entries[:5] if high_conf_entries else suspicious_entries[:5],
            'analysis_period': since_date,
            'confidence': 'high' if high_conf_entries else 'low'
        }
        
    def _extract_endpoint(self, description: str) -> Optional[str]:
        """Extrait l'endpoint cible depuis la description CVE."""
        # Chercher un pattern /endpoint dans la description
        match = re.search(r'(/[a-z_/]+)', description.lower())
        if match:
            endpoint = match.group(1)
            # Ignorer les chemins système comme /etc/ 
            if not endpoint.startswith('/etc') and not endpoint.startswith('/dev') and not endpoint.startswith('/proc'):
                return endpoint
        return None
    
    def _identify_attack_types(self, description: str) -> List[str]:
        """Identifie les types d'attaque depuis la description CVE."""
        description_lower = description.lower()
        types = []
        
        if any(word in description_lower for word in ['sql', 'injection', 'sqli', 'query']):
            types.append('sql_injection')
        if any(word in description_lower for word in ['xss', 'cross-site', 'script', 'encoding']):
            types.append('xss')
        if any(word in description_lower for word in ['traversal', 'path', 'directory', '../']):
            types.append('path_traversal')
        if any(word in description_lower for word in ['rce', 'remote code', 'eval', 'exec', 'execution', 'arbitrary code']):
            types.append('rce')
        if any(word in description_lower for word in ['command injection', 'arbitrary command', 'os command', 'subprocess', 'shell']):
            types.append('command_injection')
        if any(word in description_lower for word in ['ssrf', 'server-side request', 'fetch', 'requests.get', 'url']):
            types.append('ssrf')
        if any(word in description_lower for word in ['deserialization', 'pickle', 'deserialize', 'serialize']):
            types.append('deserialization')
        if any(word in description_lower for word in ['credential', 'password', 'api key', 'secret', 'debug', 'config', 'disclosure', 'information']):
            types.append('credential_exposure')
        if any(word in description_lower for word in ['upload', 'file upload']):
            types.append('file_upload')
        if any(word in description_lower for word in ['template', 'render_template', 'ssti', 'jinja']):
            types.append('template_injection')
        
        return types if types else ['sql_injection', 'xss', 'command_injection']

    def _generate_demo_logs(self, *args):
        return ""
    
    def get_reputation(self, ip: str) -> str:
        """Vérifie la réputation d'une IP (simplifié)."""
        # IPs connues malveillantes (liste simplifiée)
        known_malicious = {
            '45.142.212.61': 'Botnet C&C',
            '185.220.101.32': 'Tor exit node',
            '192.99.38.17': 'Known scanner'
        }
        
        return known_malicious.get(ip, 'Unknown')
