# 📋 Mapping des fichiers de logs

## 📂 Structure générale

```
logs/
├── capture_2026-02-13_18-05-51/              # Dernière capture (timestamp)
│   ├── fw.log                                # Logs Docker firewall
│   ├── getmynote-server.log                  # Logs Docker serveur principal
│   ├── pc1.log, pc2.log, pc3.log            # Logs Docker clients
│   ├── soc-ai-assistant.log                 # Logs Docker assistant IA
│   ├── app_security.json                    # Logs sécurité Flask (JSON)
│   ├── fw_internal/                         # Logs internes firewall
│   ├── pc1_internal/, pc2_internal/,        # Logs internes PC clients
│   │    pc3_internal/
│   ├── soc-ai-assistant_internal/           # Logs internes assistant
│   ├── getmynote-server_internal/           # ⭐ Logs internes serveur (PRINCIPAL)
│   │   ├── journalctl_*.log                 # Journaux systemd
│   │   ├── *.log                            # Logs traditionnels
│   │   └── ...
│   └── host_system/                         # Logs du système hôte
├── capture_2026-02-13_13-08-49/             # Capture précédente
└── [autres captures...]
```

---

## 🔍 Fichiers dans `getmynote-server_internal/`

### 📝 **Journaux systemd (journalctl)** ⭐

Ces fichiers contiennent les logs collectés via `journalctl` directement depuis systemd-journald du container.

| Fichier | Commande | Contenu | Utilité |
|---------|----------|---------|---------|
| **journalctl_all.log** | `journalctl --no-pager -n 1000` | **Tous les événements du système** (jusqu'à 1000 lignes) | Vue globale de tous les logs |
| **journalctl_auth.log** | `journalctl -t sshd -t sudo -n 200` | **SSH + Sudo** : connexions, authentifications, commandes | Tracer les accès SSH et exécutions privilegiées |
| **journalctl_apache.log** | `journalctl -t apache2 -n 200` | **Requêtes HTTP Apache** : GET, POST, codes status | Analyser le trafic web sur le port 80 |
| **journalctl_mysql.log** | `journalctl -t mysql -n 200` | **Événements MySQL** : connexions, queries, erreurs | Suivre l'activité base de données |
| **journalctl_kernel.log** | `journalctl -k --no-pager -n 500` | **Messages du kernel** : boot, hardware, drivers | Diagnostiquer les problèmes bas niveau |
| **journalctl_errors.log** | `journalctl -p err --no-pager -n 300` | **Erreurs uniquement** (priorité err et crit) | Identifier rapidement les problèmes critiques |

### 📄 **Logs traditionnels (/var/log)** 

Ces fichiers sont les logs standard du système Linux, complètes par des logs applicatifs.

#### Authentification & Système
| Fichier | Source | Contenu | Utilité |
|---------|--------|---------|---------|
| **auth_log.log** | `/var/log/auth.log` | Tentatives de login, sudo, PAM events | Auditer les accès système |
| **syslog.log** | `/var/log/syslog` | **Messages système principaux** : services, démons, warnings | Diagnostiquer l'état global du système |
| **kern_log.log** | `/var/log/kern.log` | Messages du kernel (dmesg) | Suivre les événements kernel |
| **dmesg.log** | `dmesg` | Boot messages et hardware events (complet) | Troubleshoot les problèmes matériel |

#### Web & Application
| Fichier | Source | Contenu | Utilité |
|---------|--------|---------|---------|
| **apache_access.log** | `/var/log/apache2/access.log` | Requêtes HTTP Apache (format combined) | Analyser le trafic Web (port 80/443) |
| **apache_error.log** | `/var/log/apache2/error.log` | Erreurs Apache, PHP warnings | Déboguer les problèmes Apache |
| **gunicorn_access.log** | `/home/user/app/logs/gunicorn_access.log` | Requêtes HTTP Flask/Gunicorn (port 8000) | Tracer les accès à l'app Flask |
| **gunicorn_error.log** | `/home/user/app/logs/gunicorn_error.log` | Erreurs Python/Flask, tracebacks | Déboguer l'application Flask |

#### Bases de données
| Fichier | Source | Contenu | Utilité |
|--------|--------|---------|---------|
| **mysql_error.log** | `/var/log/mysql/error.log` | Erreurs et warnings MySQL | Diagnostiquer les problèmes BD |

#### Beats / Log Shipping
| Fichier | Source | Contenu | Utilité |
|--------|--------|---------|---------|
| **filebeat_log.log** | `/home/user/app/logs/beats/filebeat` | Logs Filebeat (shipper vers ELK) | Vérifier l'export vers Elasticsearch |
| **auditbeat_stdout.log** | `/home/user/app/logs/auditbeat_stdout.log` | Logs Auditbeat (security events) | Tracer l'audit système |

#### Système & Processus
| Fichier | Source | Contenu | Utilité |
|--------|--------|---------|---------|
| **process_list.log** | `ps aux` | **Snapshot des processus actifs** | Voir les services tournants |
| **netstat.log** | `netstat -anp` | **Connexions réseau actives** | Vérifier les ports ouverts |

---

## 🖥️ Fichiers dans `host_system/`

| Fichier | Contenu | Utilité |
|---------|---------|---------|
| **journal_last_100.log** | 100 derniers événements journald du **host** | État du système hôte |
| **journal_last_100_error.log** | Erreurs du **host** uniquement | Problèmes hôte |
| **dmesg_error.log** | Messages kernel hôte avec erreurs | Kernel issues hôte |

---

## 🔒 Fichier de sécurité

| Fichier | Source | Format | Contenu |
|---------|--------|--------|---------|
| **app_security.json** | `Conteneur_Architecture/logs/security.json` | JSON | Événements sécurité de l'app Flask (88 Ko) |

---

## 📊 Mappings par service

### 🌐 **Apache (port 80)**
- `journalctl_apache.log` ← journalctl
- `apache_access.log` ← /var/log/apache2/access.log
- `apache_error.log` ← /var/log/apache2/error.log

### 🔐 **SSH (port 22/2222)**
- `journalctl_auth.log` ← journalctl -t sshd
- `auth_log.log` ← /var/log/auth.log

### 🗄️ **MySQL (port 3306/3307)**
- `journalctl_mysql.log` ← journalctl -t mysql
- `mysql_error.log` ← /var/log/mysql/error.log

### 🐍 **Flask/Gunicorn (port 8000/8081)**
- `gunicorn_access.log` ← /home/user/app/logs/gunicorn_access.log
- `gunicorn_error.log` ← /home/user/app/logs/gunicorn_error.log

### ⚙️ **Système**
- `journalctl_all.log` ← journalctl (tous les logs)
- `journalctl_kernel.log` ← journalctl -k
- `journalctl_errors.log` ← journalctl -p err
- `syslog.log` ← /var/log/syslog
- `kern_log.log` ← /var/log/kern.log
- `dmesg.log` ← dmesg

### 📡 **Log Shipping (ELK Stack)**
- `filebeat_log.log` ← Filebeat (expédie vers Elasticsearch)
- `auditbeat_stdout.log` ← Auditbeat (audit events)

### 🔍 **Monitoring**
- `process_list.log` ← ps aux (processus actifs)
- `netstat.log` ← netstat -anp (connexions réseau)

---

## 💡 Quick Reference

### Chercher des **attaques ZAP** ?
→ `gunicorn_access.log` et `gunicorn_error.log`

### Chercher des **accès non autorisés** ?
→ `journalctl_auth.log` et `auth_log.log`

### Chercher des **erreurs applicatives** ?
→ `gunicorn_error.log` et `app_security.json`

### Chercher des **requêtes HTTP** ?
→ `apache_access.log` , `gunicorn_access.log` et `journalctl_apache.log`

### Chercher des **problèmes systèmes** ?
→ `syslog.log` , `kern_log.log` , `dmesg.log` et `journalctl_all.log`

### Chercher des **erreurs bases de données** ?
→ `mysql_error.log` et `journalctl_mysql.log`

### Voir **tout en une vue** ?
→ `journalctl_all.log` (consolidé)

---

## 🗂️ Structure de répertoires complète

```
capture_2026-02-13_18-05-51/
├── fw.log                          ← Logs Docker (firewall)
├── getmynote-server.log            ← Logs Docker (serveur)
├── pc1.log                         ← Logs Docker (client 1)
├── pc2.log                         ← Logs Docker (client 2)
├── pc3.log                         ← Logs Docker (client 3)
├── soc-ai-assistant.log            ← Logs Docker (assistant)
├── app_security.json               ← Sécurité Flask (JSON)
│
├── fw_internal/                    ← [Logs internes FW]
├── pc1_internal/                   ← [Logs internes PC1]
├── pc2_internal/                   ← [Logs internes PC2]
├── pc3_internal/                   ← [Logs internes PC3]
├── soc-ai-assistant_internal/      ← [Logs internes Assistant]
│
├── host_system/                    ← Logs du système hôte
│   ├── dmesg_error.log
│   ├── journal_last_100.log
│   └── journal_last_100_error.log
│
└── getmynote-server_internal/      ⭐ **PRINCIPAL - Serveur applicatif**
    ├── journalctl_all.log          ← Tous les événements systemd
    ├── journalctl_auth.log         ← SSH & Sudo
    ├── journalctl_apache.log       ← Apache Web
    ├── journalctl_mysql.log        ← MySQL DB
    ├── journalctl_kernel.log       ← Kernel events
    ├── journalctl_errors.log       ← Erreurs uniquement
    │
    ├── auth_log.log                ← /var/log/auth.log
    ├── syslog.log                  ← /var/log/syslog
    ├── kern_log.log                ← /var/log/kern.log
    ├── dmesg.log                   ← dmesg complet
    │
    ├── apache_access.log           ← /var/log/apache2/access.log
    ├── apache_error.log            ← /var/log/apache2/error.log
    ├── mysql_error.log             ← /var/log/mysql/error.log
    │
    ├── gunicorn_access.log         ← Flask/Gunicorn requêtes
    ├── gunicorn_error.log          ← Flask/Gunicorn erreurs
    │
    ├── filebeat_log.log            ← Filebeat (ELK)
    ├── auditbeat_stdout.log        ← Auditbeat (Audit)
    ├── process_list.log            ← ps aux
    └── netstat.log                 ← netstat -anp
```

---

## 📍 Localisation complète

```bash
# Accès direct
/home/damien/m2/VET-Projet/soc-ia-orange-vet-2025-26/logs/capture_2026-02-13_18-05-51/

# Dernière capture
/home/damien/m2/VET-Projet/soc-ia-orange-vet-2025-26/logs/capture_*/

# Logs Docker (avant collecte)
docker logs getmynote-server
docker logs fw
docker logs pc1 / pc2 / pc3
docker logs soc-ai-assistant
```

---

## ✅ Checklist pour analyses courantes

- [ ] **Sécurité** : `journalctl_auth.log` + `app_security.json`
- [ ] **Performance** : `gunicorn_error.log` + `mysql_error.log` + `dmesg.log`
- [ ] **Attaques** : `gunicorn_access.log` + `journalctl_all.log`
- [ ] **Erreurs** : `journalctl_errors.log` + `apache_error.log`
- [ ] **Trafic réseau** : `apache_access.log` + `gunicorn_access.log` + `netstat.log`
- [ ] **État système** : `syslog.log` + `process_list.log`

