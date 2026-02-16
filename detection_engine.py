"""
Detection Engine - Moteur de détection et corrélation des logs.
Analyse les logs système (Apache) pour identifier des tentatives d'exploitation actives.
"""
from typing import List, Dict, Any
import os
from data.log_parser import parse_logs

class DetectionEngine:
    def __init__(self, log_dir: str = "data/logs"):
        self.log_dir = log_dir
        # Cache logs to avoid re-parsing on every call (in a real app, use a DB or Index)
        self.logs = parse_logs(log_dir)

    def get_normalized_user_logs(self, username: str, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Retrieves normalized logs for a specific user to be analyzed by the LLM.
        """
        user_logs = [
            log for log in self.logs 
            if log.get("user") == username
        ]
        
        # Sort by timestamp if possible, otherwise keep order
        try:
            user_logs.sort(key=lambda x: x['timestamp'])
        except:
            pass # Keep original order if timestamp parsing failed
            
        return user_logs[:limit]

    def check_cve_traces(self, cve_id: str) -> List[Dict[str, Any]]:
        """
        Searches logs for patterns related to a specific CVE (Exploitation Traces).
        This is a heuristic matching based on common exploit patterns.
        """
        # CROSS-REFERENCE with SecurityLogAnalyzer
        from utils.log_analyzer import SecurityLogAnalyzer
        
        # Use existing logs or re-analyze specifically for this CVE
        # Since SecurityLogAnalyzer is optimized (O(n)), we can call it.
        analyzer = SecurityLogAnalyzer()
        
        # We assume standard server name "web-server-01" or try to deduce
        server_name = "vulnerable-server-01" 
        
        # Analyze using the robust patterns
        log_result = analyzer.analyze_logs(server_name, f"CVE {cve_id}", "2024-01-01")
        
        if log_result['exploitation_detected']:
            return log_result['sample_entries']
        
        return []
