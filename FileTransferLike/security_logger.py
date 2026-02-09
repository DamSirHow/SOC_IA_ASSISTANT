"""
Logging module pour l'application Flask vulnérable
Envoie les logs en JSON pour le SOC
"""
import json
import logging
import os
from datetime import datetime
from pythonjsonlogger import jsonlogger
import sys

class SecurityEventLogger:
    """Enregistre les événements de sécurité pertinents pour le SOC"""
    
    def __init__(self, app=None):
        self.app = app
        self.logger = None
        self._ensure_logger()
        if app:
            self.init_app(app)
    
    def init_app(self, app):
        """Initialise le logging pour l'app Flask"""
        self.app = app
        self._ensure_logger()
        
        # Créer le dossier des logs
        base_dir = os.path.dirname(os.path.abspath(__file__))
        log_dir = os.path.join(base_dir, 'logs')
        os.makedirs(log_dir, exist_ok=True)
        
        # Logger pour les événements de sécurité
        self.logger = logging.getLogger('app.security')
        self.logger.setLevel(logging.INFO)
        
        # Handler pour fichier JSON
        handler = logging.FileHandler(os.path.join(log_dir, 'security.json'))
        formatter = jsonlogger.JsonFormatter()
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
        
        # Handler console aussi
        # Ajouter le handler console uniquement si absent pour éviter les doublons
        has_console = any(isinstance(h, logging.StreamHandler) for h in self.logger.handlers)
        if not has_console:
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(formatter)
            self.logger.addHandler(console_handler)

    def _ensure_logger(self):
        """Crée un logger console par défaut si init_app n'a pas été appelé."""
        if self.logger:
            return
        self.logger = logging.getLogger('app.security')
        self.logger.setLevel(logging.INFO)
        if not self.logger.handlers:
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(jsonlogger.JsonFormatter())
            self.logger.addHandler(console_handler)
    
    def log_event(self, event_type, severity, details, username=None, ip=None):
        """Enregistre un événement de sécurité"""
        event = {
            'timestamp': datetime.utcnow().isoformat(),
            'event_type': event_type,
            'severity': severity,
            'username': username,
            'ip': ip,
            'details': details
        }
        self.logger.info(json.dumps(event))
    
    def log_sql_injection_attempt(self, endpoint=None, payload=None, username=None, ip=None, ip_address=None, user_agent=None, error=None):
        """Enregistre une tentative d'injection SQL (paramètres flexibles pour compatibilité)."""
        resolved_ip = ip_address or ip
        details = {
            'endpoint': endpoint or '/login',
            'payload': (payload or '')[:200]
        }
        if user_agent:
            details['user_agent'] = user_agent
        if error:
            details['error'] = error

        self.log_event(
            event_type='SQL_INJECTION_ATTEMPT',
            severity='CRITICAL',
            details=details,
            username=username,
            ip=resolved_ip
        )
    
    def log_command_injection_attempt(self, command, ip):
        """Enregistre une tentative d'injection de commandes"""
        self.log_event(
            event_type='COMMAND_INJECTION_ATTEMPT',
            severity='CRITICAL',
            details={'command': command[:200]},
            ip=ip
        )
    
    def log_path_traversal_attempt(self, path, ip):
        """Enregistre une tentative de path traversal"""
        self.log_event(
            event_type='PATH_TRAVERSAL_ATTEMPT',
            severity='HIGH',
            details={'path': path},
            ip=ip
        )
    
    def log_unauthorized_access(self, endpoint, username, ip):
        """Enregistre une tentative d'accès non autorisé"""
        self.log_event(
            event_type='UNAUTHORIZED_ACCESS',
            severity='HIGH',
            details={'endpoint': endpoint},
            username=username,
            ip=ip
        )
    
    def log_authentication_failure(self, username, reason=None, ip=None, ip_address=None, user_agent=None):
        """Enregistre un échec d'authentification"""
        resolved_ip = ip_address or ip
        details = {'reason': reason}
        if user_agent:
            details['user_agent'] = user_agent

        self.log_event(
            event_type='AUTHENTICATION_FAILURE',
            severity='MEDIUM',
            details=details,
            username=username,
            ip=resolved_ip
        )
    
    def log_authentication_success(self, username, ip=None, ip_address=None, user_agent=None):
        """Enregistre une authentification réussie"""
        resolved_ip = ip_address or ip
        details = {}
        if user_agent:
            details['user_agent'] = user_agent

        self.log_event(
            event_type='AUTHENTICATION_SUCCESS',
            severity='LOW',
            details=details,
            username=username,
            ip=resolved_ip
        )

# Instance globale
security_logger = SecurityEventLogger()
