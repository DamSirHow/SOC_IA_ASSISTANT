# Vulnérabilités Architecturales du Serveur - CVE Reference

## Vue d'overview
Ce conteneur simule un serveur **extrêmement vulnérable** pour des exercices de pentesting et d'analyse SOC avec mise à jour vers des CVE spécifiques.

## Vulnérabilités Implémentées

### 1. Système d'exploitation obsolète
- **CVE-2021-3493**: Ubuntu OverlayFS privilege escalation
- **CVE-2021-22555**: Netfilter remote code execution
- **CVE-2021-3156**: Sudo buffer overflow (Sudo: Pwn3d)
- **Base**: Ubuntu 18.04 (EOL depuis April 2023)
- **Impact**: Centaines de CVE kernel, bibliothèques système vulnérables
- **Exploit**: Heap overflow, container escape possible

### 2. Services réseau non sécurisés

#### SSH (Port 2222 sur host)
- **CVE-2018-15473**: OpenSSH username enumeration attack
- **CVE-2018-20225**: OpenSSH information disclosure
- Authentification root autorisée (PermitRootLogin yes)
- Authentification par password activée (#PasswordAuthentication)
- Mots de passe vides autorisés (PermitEmptyPasswords yes)
- Comptes par défaut: root/root, user/user, admin/admin123

#### FTP (Port 2121 sur host) 
- **CVE-2011-2189**: vsftpd DoS via ABOR command
- **CVE-2011-3623**: vsftpd memory leak in PORT command parsing
- Accès anonyme activé (anonymous_enable=YES)
- Upload de fichiers arbitraires (anon_upload_enable=YES)
- Création de répertoires (anon_mkdir_write_enable=YES)
- Transmission en clair

#### Telnet (Port 2323 sur host)
- **CVE-2020-10188**: Telnet client arbitrary code execution (vulnerable version)
- Protocole non chiffré
- Tous les mots de passe/commandes en clair sur le réseau
- Accès shell direct sans authentification forte

#### RSH (Port 5140 sur host)
- **CVE-2011-1763**: rsh/rlogin authentication bypass
- Ni ".rhosts" ni authentification password fortement appliquées
- Exécution de commandes à distance directe

#### Apache2 (Port 8080 sur host)
- **CVE-2018-1312**: Apache 2.4.29 multiple vulnerabilities
- **CVE-2017-9798**: Apache mod_auth_digest information disclosure
- Version obsolète (2.4.29) EOL depuis longtemps
- Configuration par défaut non durcie

#### MySQL (Port 3307 sur host)
- **CVE-2019-2529**: MySQL privilege escalation vulnerability
- **CVE-2018-2562**: MySQL authentication bypass
- Version 5.7 obsolète (EOL depuis octobre 2021)
- Pas de mot de passe root
- Écoute sur toutes les interfaces (bind-address = 0.0.0.0 implicite)

### 3. Gestion des privilèges

#### Sudo sans mot de passe
- **CVE-2021-3156**: Sudo buffer overflow (escalade depuis user/admin)
- `user ALL=(ALL) NOPASSWD:ALL`
- `admin ALL=(ALL) NOPASSWD:ALL`
- Escalade de privilèges directe vers root

#### Permissions fichiers critiques
- **CVE-2021-22555**: Exploitation via permissions faibles
- `/etc/passwd`: chmod 777 (lecture/écriture par tous)
- `/etc/shadow`: chmod 777 (hashes de mots de passe accessibles)
- `/etc/sudoers`: chmod 777 (modification du fichier sudo possible)
- `/var/log`: chmod 777 (modification/suppression des logs possible)

### 4. Comptes utilisateurs faibles
- **Hard-coded credentials** (credential exposure via source/logs)
- **Weak password patterns** (single word, simple increment)

| Utilisateur | Mot de passe | Privilèges |
|-------------|--------------|------------|
| root        | root         | root       |
| user        | user         | sudo NOPASSWD|
| admin       | admin123     | sudo NOPASSWD|
| test        | test         | standard   |
| guest       | guest        | standard   |
| ftpuser     | ftp          | standard   |

## Ports exposés

| Port Host | Port Container | Service | CVE Principal |
|-----------|-----------------|---------|---------------|
| 2222      | 22              | SSH     | CVE-2018-15473|
| 2121      | 21              | FTP     | CVE-2011-2189 |
| 2020      | 20              | FTP     | CVE-2011-3623 |
| 8080      | 80              | Apache  | CVE-2017-9798 |
| 5140      | 514             | RSH     | CVE-2011-1763 |
| 3307      | 3306            | MySQL   | CVE-2019-2529 |
| 8081      | 8000            | Flask   | Application vuln |

## Scénarios d'attaque possibles

1. **SSH CVE-2018-15473**: Enumération des utilisateurs valides
2. **SSH Brute force**: Comptes avec mots de passe triviaux
3. **FTP CVE-2011-2189**: DoS via ABOR commands
4. **FTP Anonymous Upload**: Webshell upload + exécution via Apache
5. **Modification /etc/passwd**: CVE-2021-22555 via permissions 777
6. **Lecture /etc/shadow**: Cracking de hashes (CVE via permissions)
7. **Escalade CVE-2021-3156**: Sudo buffer overflow sur user/admin
8. **Suppression logs**: CVE-2021-22555 logs destruction
9. **Telnet sniffing**: Capture de credentials CVE-2020-10188 context
10. **MySQL CVE-2019-2529**: Privilege escalation authentication bypass
11. **RSH CVE-2011-1763**: Commandes distantes sans auth forte

## Utilisation SOC

Ces vulnérabilités génèrent des **logs riches** pour l'entraînement SOC:
- Tentatives de connexion SSH multiples (CVE-2018-15473)
- Accès FTP anonyme (CVE-2011-2189)
- Modifications de fichiers système (CVE-2021-22555)
- Escalades de privilèges (CVE-2021-3156)
- Connexions Telnet interceptables (CVE-2020-10188)
- Requêtes MySQL suspectes (CVE-2019-2529)
- Commandes RSH, portscans (CVE-2011-1763)

## ⚠️ AVERTISSEMENT

Ce conteneur contient **MULTIPLES CVE CRITIQUES** et doit **JAMAIS** être exposé sur Internet ou un réseau de production.

Usage exclusif: **Environnement de lab isolé uniquement**.
