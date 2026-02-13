# Guide d'utilisation de journalctl dans le container Docker

## 📋 Vue d'ensemble

Le container `getmynote-server` est maintenant configuré avec **systemd-journald** opérationnel, permettant la collecte centralisée des logs via `journalctl`.

## 🔧 Configuration actuelle

### Architecture
- **systemd-journald** : Démarré manuellement au lancement du container (PID 9)
- **Journal runtime** : `/run/log/journal/54cfd40fbae94a5798c54ad5eff4f2a5/system.journal`
- **Capacité** : 8.0M alloué, max 4.0G, 3.9G libre
- **rsyslog** : Capture les logs vers `/var/log/*` (ne forward PAS vers journald)

### Pourquoi systemd n'est pas PID 1 ?
Le host utilise **cgroup v2**, incompatible avec systemd d'Ubuntu 18.04 qui nécessite **cgroup v1**.  
**Solution** : systemd-journald lancé manuellement en background (`/lib/systemd/systemd-journald &`).

## 📝 Envoi de logs vers journald

### ⚠️ IMPORTANT : logger vs systemd-cat

```bash
# ❌ NE FONCTIONNE PAS (va dans syslog, pas journald)
logger "Message de test"

# ✅ FONCTIONNE (va directement dans journald)
echo "Message de test" | systemd-cat -t mon-service -p info
```

### Syntaxe systemd-cat

```bash
# Syntaxe de base
echo "VOTRE_MESSAGE" | systemd-cat -t TAG -p PRIORITY

# Exemples
echo "SSH login success" | systemd-cat -t sshd -p info
echo "Query executed" | systemd-cat -t mysql -p notice
echo "Critical failure" | systemd-cat -p err
```

### Niveaux de priorité (-p)
- `emerg` : Système inutilisable
- `alert` : Action immédiate requise
- `crit` : Condition critique
- `err` : Erreur
- `warning` : Avertissement
- `notice` : Notice normale
- `info` : Information
- `debug` : Debug

### Tags courants (-t)
- `sshd` : Logs SSH
- `apache2` : Logs Apache HTTP
- `mysql` : Logs MySQL
- `gunicorn` : Logs Flask/Gunicorn
- `vsftpd` : Logs FTP
- `telnetd` : Logs Telnet
- `auditd` : Logs audit
- `firewall` : Logs firewall
- `kernel` : Logs kernel

## 🔍 Consultation des logs

### Commandes de base

```bash
# Tous les logs (50 dernières lignes)
docker exec getmynote-server journalctl --no-pager -n 50

# Logs d'un service spécifique
docker exec getmynote-server journalctl -t sshd --no-pager
docker exec getmynote-server journalctl -t apache2 --no-pager
docker exec getmynote-server journalctl -t mysql --no-pager

# Logs par priorité
docker exec getmynote-server journalctl -p err --no-pager        # Erreurs uniquement
docker exec getmynote-server journalctl -p warning --no-pager    # Warnings et plus grave

# Logs kernel
docker exec getmynote-server journalctl -k --no-pager

# Logs en temps réel
docker exec getmynote-server journalctl -f

# Logs dans une fenêtre de temps
docker exec getmynote-server journalctl --since "2026-02-13 12:00:00" --no-pager
docker exec getmynote-server journalctl --since "5 min ago" --no-pager
```

### Filtres avancés

```bash
# Plusieurs tags
docker exec getmynote-server journalctl -t sshd -t sudo --no-pager

# Combinaison priorité + tag
docker exec getmynote-server journalctl -t apache2 -p warning --no-pager

# Format JSON
docker exec getmynote-server journalctl -o json --no-pager -n 10

# Format verbeux
docker exec getmynote-server journalctl -o verbose --no-pager -n 5
```

## 🎯 Script de génération d'activité

Le script `generate_activity.sh` simule de l'activité sur tous les services :

```bash
./generate_activity.sh
```

**Contenu généré** :
- ✅ 5 événements SSH (connexions, échecs d'auth, sudo)
- ✅ 4 événements Apache (GET, 404, erreurs)
- ✅ 4 événements Flask/Gunicorn (login, register, upload)
- ✅ 5 événements MySQL (connexions, queries, denied)
- ✅ 4 événements FTP (connect, login, upload, fail)
- ✅ 3 événements Telnet/RSH
- ✅ 3 événements système (kernel, systemd, cron)
- ✅ 3 événements sécurité (auditd, firewall, filebeat)

**Total** : ~35 événements par exécution

## 📦 Collection automatique des logs

Le script `collect_deployment_logs.py` collecte automatiquement :

| Fichier | Commande | Contenu |
|---------|----------|---------|
| `journalctl_all.log` | `journalctl -n 1000` | Tous les événements (max 1000) |
| `journalctl_kernel.log` | `journalctl -k -n 500` | Logs kernel uniquement |
| `journalctl_auth.log` | `journalctl -t sshd -t sudo -n 200` | Authentification SSH et sudo |
| `journalctl_apache.log` | `journalctl -t apache2 -n 200` | Requêtes HTTP Apache |
| `journalctl_mysql.log` | `journalctl -t mysql -n 200` | Activité MySQL |
| `journalctl_errors.log` | `journalctl -p err -n 300` | Erreurs uniquement |

**Exécution** :
```bash
python3 collect_deployment_logs.py
```

**Résultat** : Dossier `logs/capture_YYYY-MM-DD_HH-MM-SS/getmynote-server_internal/`

## 🚀 Workflow recommandé

1. **Générer de l'activité** (optionnel si système en production) :
   ```bash
   ./generate_activity.sh
   ```

2. **Vérifier les logs en temps réel** :
   ```bash
   docker exec getmynote-server journalctl -f
   ```

3. **Collecter tous les logs** :
   ```bash
   python3 collect_deployment_logs.py
   ```

4. **Analyser les logs collectés** :
   ```bash
   ls -lh logs/capture_*/getmynote-server_internal/journalctl_*.log
   cat logs/capture_*/getmynote-server_internal/journalctl_errors.log
   ```

## 📊 Statistiques actuelles

Dernière collecte : **2026-02-13 13:05:38**

| Fichier | Lignes | Événements clés |
|---------|--------|-----------------|
| journalctl_all.log | 36 | Tous les événements depuis le démarrage |
| journalctl_apache.log | 5 | Requêtes HTTP, 404, erreurs |
| journalctl_auth.log | 7 | Connexions SSH, échecs d'auth, sudo |
| journalctl_mysql.log | 7 | Connexions DB, queries, denied |
| journalctl_errors.log | 2 | Erreurs critiques |
| journalctl_kernel.log | 2 | Événements kernel |

## 🔗 Intégration avec les autres logs

journald complète les logs traditionnels :

| Type | journalctl | Fichiers traditionnels |
|------|-----------|----------------------|
| SSH | `journalctl -t sshd` | `/var/log/auth.log` |
| Apache | `journalctl -t apache2` | `/var/log/apache2/error.log` |
| MySQL | `journalctl -t mysql` | `/var/log/mysql/error.log` |
| Système | `journalctl -k` | `/var/log/syslog` |

**Avantage** : journalctl offre un format unifié avec métadonnées (timestamp précis, PID, priority, etc.)

## 💡 Cas d'usage avancés

### Scripter l'envoi de logs depuis les applications

Ajoutez dans vos scripts :
```bash
#!/bin/bash
# Script de backup
echo "Starting backup process" | systemd-cat -t backup -p info
rsync -av /data /backup/ 2>&1 | systemd-cat -t backup -p notice
if [ $? -eq 0 ]; then
    echo "Backup completed successfully" | systemd-cat -t backup -p info
else
    echo "Backup failed with error code $?" | systemd-cat -t backup -p err
fi
```

### Rediriger stderr vers journald

```bash
# Dans l'entrypoint du container
some-service 2>&1 | systemd-cat -t service-name -p info &
```

### Logger depuis Python

```python
import subprocess

def log_to_journal(message, tag='app', priority='info'):
    cmd = f'echo "{message}" | systemd-cat -t {tag} -p {priority}'
    subprocess.run(cmd, shell=True, capture_output=True)

log_to_journal("Application started", tag="gunicorn", priority="info")
log_to_journal("Database connection failed", tag="gunicorn", priority="err")
```

## 📖 Ressources

- [systemd-journald documentation](https://www.freedesktop.org/software/systemd/man/systemd-journald.service.html)
- [journalctl man page](https://www.freedesktop.org/software/systemd/man/journalctl.html)
- [systemd-cat man page](https://www.freedesktop.org/software/systemd/man/systemd-cat.html)

## ⚙️ Troubleshooting

### journalctl ne retourne rien
```bash
# Vérifier que systemd-journald est actif
docker exec getmynote-server ps aux | grep journald
# Doit montrer : /lib/systemd/systemd-journald
```

### Les logs n'apparaissent pas dans journald
```bash
# Assurez-vous d'utiliser systemd-cat et NON logger
echo "test" | systemd-cat -t test -p info
docker exec getmynote-server journalctl -t test --no-pager
```

### Vérifier l'espace journal
```bash
docker exec getmynote-server journalctl --disk-usage
```
