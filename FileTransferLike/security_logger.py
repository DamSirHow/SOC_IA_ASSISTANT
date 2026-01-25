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
        
        # Créer le dossier des logs dans le répertoire de l'application
        app_dir = os.path.dirname(os.path.abspath(__file__))
        log_dir = os.path.join(app_dir, 'logs')
        os.makedirs(log_dir, exist_ok=True)
        
        # Logger pour les événements de sécurité
        self.logger = logging.getLogger('app.security')
        self.logger.setLevel(logging.INFO)
        
        # Supprimer les handlers existants pour éviter les doublons
        for handler in self.logger.handlers[:]:
            self.logger.removeHandler(handler)
        
        # Handler pour fichier JSON
        handler = logging.FileHandler(f'{log_dir}/security.json')
        formatter = jsonlogger.JsonFormatter()
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
        
        # Handler console aussi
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
            # Créer logs directory dans le répertoire de l'app
            app_dir = os.path.dirname(os.path.abspath(__file__))
            log_dir = os.path.join(app_dir, 'logs')
            os.makedirs(log_dir, exist_ok=True)
            
            # Handler fichier
            file_handler = logging.FileHandler(f'{log_dir}/security.json')
            file_handler.setFormatter(jsonlogger.JsonFormatter())
            self.logger.addHandler(file_handler)
            
            # Handler console
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(jsonlogger.JsonFormatter())
            self.logger.addHandler(console_handler)
    
    def log_event(self, event_type, severity, details, username=None, ip=None):
        """Enregistre un événement de sécurité"""
        # Ensure logger is properly initialized
        if self.logger is None or len(self.logger.handlers) == 0:
            self._ensure_logger()
        
        event = {
            'timestamp': datetime.utcnow().isoformat(),
            'event_type': event_type,
            'severity': severity,
            'username': username,
            'ip': ip,
            'details': details
        }
        self.logger.info(json.dumps(event))
        
        # Force flush to ensure logs are written immediately
        for handler in self.logger.handlers:
            handler.flush()
    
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
            details={'command': (command or '')[:200]},
            ip=ip
        )
    
    def log_path_traversal_attempt(self, path, ip):
        """Enregistre une tentative de path traversal"""
        self.log_event(
            event_type='PATH_TRAVERSAL_ATTEMPT',
            severity='HIGH',
            details={'path': (path or '')[:200]},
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
    
    def log_xss_attempt(self, endpoint=None, payload=None, ip=None):
        """Enregistre une tentative XSS"""
        self.log_event(
            event_type='XSS_ATTEMPT',
            severity='HIGH',
            details={'endpoint': endpoint or 'unknown', 'payload': (payload or '')[:200]},
            ip=ip
        )
    
    def log_ssrf_attempt(self, url=None, ip=None):
        """Enregistre une tentative SSRF"""
        self.log_event(
            event_type='SSRF_ATTEMPT',
            severity='HIGH',
            details={'url': (url or '')[:200]},
            ip=ip
        )
    
    def log_path_traversal(self, path=None, ip=None):
        """Enregistre une tentative de path traversal"""
        self.log_event(
            event_type='PATH_TRAVERSAL_ATTEMPT',
            severity='HIGH',
            details={'path': (path or '')[:200]},
            ip=ip
        )
    
    def log_idor_attempt(self, endpoint=None, resource_id=None, ip=None):
        """Enregistre une tentative IDOR"""
        self.log_event(
            event_type='IDOR_ATTEMPT',
            severity='HIGH',
            details={'endpoint': endpoint or 'unknown', 'resource_id': resource_id},
            ip=ip
        )
    
    def log_info_disclosure(self, endpoint=None, info_type=None, ip=None):
        """Enregistre une tentative d'accès à des informations sensibles"""
        self.log_event(
            event_type='INFO_DISCLOSURE',
            severity='MEDIUM',
            details={'endpoint': endpoint or 'unknown', 'info_type': info_type or 'sensitive_data'},
            ip=ip
        )
    
    def log_privilege_escalation_attempt(self, attempted_role=None, username=None, ip=None):
        """Enregistre une tentative d'escalade de privilèges"""
        self.log_event(
            event_type='PRIVILEGE_ESCALATION_ATTEMPT',
            severity='CRITICAL',
            details={'attempted_role': attempted_role or 'admin'},
            username=username,
            ip=ip
        )

# Instance globale
security_logger = SecurityEventLogger()
