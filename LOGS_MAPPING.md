# 📋 Correspondance des Fichiers de Logs

Ce fichier liste la correspondance exacte entre les fichiers générés dans `logs/capture_.../getmynote-server_internal/` et leur source originale dans le conteneur serveur.

| Fichier Capturé (.log) | Source dans le conteneur | Description |
|------------------------|--------------------------|-------------|
| **gunicorn_access.log** | `/home/user/app/logs/gunicorn_access.log` | Requêtes HTTP reçues par l'application Web (Flask) |
| **gunicorn_error.log** | `/home/user/app/logs/gunicorn_error.log` | Erreurs d'exécution de l'application Python |
| **filebeat_log.log** | `/home/user/app/logs/beats/filebeat` | Logs agrégés au format JSON par l'agent Filebeat |
| **app_security.json** | `logs/security.json` | Alertes de sécurité détectées par le code (SSTI, SQLi...) |
| **auth_log.log** | `/var/log/auth.log` | Authentifications Système, SSH, Sudo, Cron |
| **syslog.log** | `/var/log/syslog` | Journal système global (messages généraux) |
| **kern_log.log** | `/var/log/kern.log` | Messages du noyau Linux (Kernel) |
| **dmesg.log** | `dmesg` (commande) | Tampon des messages de démarrage et matériel |
| **apache_access.log** | `/var/log/apache2/access.log` | Accès au serveur web Apache (Port 80) |
| **apache_error.log** | `/var/log/apache2/error.log` | Erreurs du serveur web Apache |
| **mysql_error.log** | `/var/log/mysql/error.log` | Erreurs du serveur de base de données MySQL |
| **vsftpd.log** | `/var/log/vsftpd.log` | Logs du serveur FTP |
| **journalctl_all.log** | `journalctl` (commande) | Tous les logs gérés par systemd (consolidé) |
| **journalctl_auth.log** | `journalctl -t sshd -t sudo` | Filtre systemd : uniquement SSH et Sudo |
| **journalctl_mysql.log** | `journalctl -t mysql` | Filtre systemd : uniquement MySQL |
| **journalctl_apache.log** | `journalctl -t apache2` | Filtre systemd : uniquement Apache |
| **journalctl_errors.log** | `journalctl -p err` | Filtre systemd : uniquement les erreurs critiques |
| **process_list.log** | `ps aux` (commande) | Liste des processus en cours d'exécution |
| **netstat.log** | `netstat -anp` (commande) | Liste des connexions réseau actives et ports ouverts |


