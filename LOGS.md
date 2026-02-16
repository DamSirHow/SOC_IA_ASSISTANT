# Guide d'utilisation : Logs et Journalctl


## Architecture Journalctl

- **systemd-journald** : Démarré manuellement au lancement du conteneur (PID 9).
- **Journal runtime** : `/run/log/journal/54cfd40fbae94a5798c54ad5eff4f2a5/system.journal`.
- **rsyslog** : Capture les logs vers `/var/log/*` (pas de transfert vers journald).

## Génération d'activité

Le script `generate_activity.sh` simule une activité sur l'ensemble des services (SSH, Apache, Flask, MySQL, FTP, Telnet, événements système et sécurité) afin de peupler les logs.

```bash
./generate_activity.sh
```

**Volume** : Environ 35 événements par exécution.

## Collection automatique des logs

Le script `collect_deployment_logs.py` collecte les logs de l'ensemble des conteneurs (serveur, clients, pare-feu) et les archive dans un répertoire horodaté.


### Exécution

```bash
python3 collect_deployment_logs.py
```

### Résultat
Un dossier `logs/capture_YYYY-MM-DD_HH-MM-SS/` est créé avec la structure suivante :

#### 1. Logs Docker Standard (STDOUT/STDERR)
Sortie standard des conteneurs (équivalent à `docker logs`) :
- `fw.log` : Firewall
- `getmynote-server.log` : Serveur vulnérable
- `pc1.log`, `pc2.log`, `pc3.log` : Clients simulés
- `soc-ai-assistant.log` : SOC Assistant

#### 2. Logs Internes (Extraits des conteneurs)
Logs système et applicatifs collectés à l'intérieur de chaque conteneur. Dossiers : `getmynote-server_internal/`, `fw_internal/`, `pcX_internal/`, `host_system/`, etc.

#### 3. Logs Applicatifs Agrégés
- `app_security.json` : Alertes de sécurité détectées par le code (SSTI, SQLi, etc.).

### Détail des fichiers collectés (Interne)

Liste des fichiers récupérés dans `getmynote-server_internal/` par le script de collecte :

| Fichier Généré | Commande / Source Docker | Description |
|---|---|---|
| `dmesg.log` | `dmesg` | Messages du noyau et du démarrage |
| `process_list.log` | `ps aux` | Liste des processus en cours |
| `netstat.log` | `netstat -anp` | Connexions réseau et ports ouverts |
| `journalctl_all.log` | `journalctl -n 1000` | Derniers 1000 logs systemd consolidés |
| `journalctl_kernel.log` | `journalctl -k` | Logs du noyau via journald |
| `journalctl_auth.log` | `journalctl -t sshd -t sudo -t su` | Authentification (SSH, Sudo, Su) via journald |
| `journalctl_apache.log` | `journalctl -t apache2 -t httpd` | Service Apache via journald |
| `journalctl_mysql.log` | `journalctl -t mysql -t mysqld` | Service MySQL via journald |
| `journalctl_errors.log` | `journalctl -p err` | Erreurs système critiques |
| `auth_log.log` | `/var/log/auth.log` | Authentification système classique |
| `syslog.log` | `/var/log/syslog` | Journal système standard |
| `messages.log` | `/var/log/messages` | Messages système généraux (Alpine) |
| `kern_log.log` | `/var/log/kern.log` | Logs du noyau Linux |
| `audit_log.log` | `/var/log/audit/audit.log` | Auditd logs |
| `apache_access.log` | `/var/log/apache2/access.log` | Requêtes HTTP Apache |
| `apache_error.log` | `/var/log/apache2/error.log` | Erreurs Apache |
| `apache_other.log` | `/var/log/apache2/other_vhosts_access.log` | Autres accès vhosts Apache |
| `mysql_error.log` | `/var/log/mysql/error.log` | Erreurs MySQL |
| `mysql_slow.log` | `/var/log/mysql/slow.log` | Requêtes MySQL lentes |
| `vsftpd.log` | `/var/log/vsftpd.log` | Logs FTP VSFTPD |
| `xferlog.log` | `/var/log/xferlog` | Logs de transfert FTP standard |
| `flask_app.log` | `/home/user/app/logs/flask.log` | Logs de l'application Flask |
| `gunicorn_access.log` | `/home/user/app/logs/gunicorn_access.log` | Accès HTTP Gunicorn |
| `gunicorn_error.log` | `/home/user/app/logs/gunicorn_error.log` | Erreurs Gunicorn |
| `filebeat_log.log` | `/home/user/app/logs/beats/filebeat` | Logs Filebeat |
| `auditbeat_stdout.log` | `/home/user/app/logs/beats/auditbeat` | Logs Auditbeat |
