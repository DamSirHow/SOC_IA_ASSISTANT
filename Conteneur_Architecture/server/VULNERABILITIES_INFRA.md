# Vulnérabilités Architecturales du Serveur

## Vue d'ensemble
Ce conteneur simule un serveur **extrêmement vulnérable** pour des exercices de pentesting et d'analyse SOC.

## Vulnérabilités Implémentées

### 1. Système d'exploitation obsolète
- **CWE-1104**: Use of Unmaintained Third Party Components
- **Base**: Ubuntu 16.04 (EOL depuis avril 2021)
- **Impact**: Centaines de CVE connues et non patchées
- **Exploit**: Nombreuses CVE kernel, bibliothèques système vulnérables

### 2. Services réseau non sécurisés

#### SSH (Port 22)
- **CWE-306**: Missing Authentication for Critical Function
- **CWE-521**: Weak Password Requirements
- Authentification root autorisée
- Mots de passe vides autorisés
- Comptes par défaut: root/root, user/user, admin/admin123

#### FTP (Ports 21, 20)
- **CWE-306**: Missing Authentication for Critical Function
- Accès anonyme activé (lecture + écriture)
- Upload de fichiers arbitraires possible
- Pas de chiffrement (transmission en clair)

#### Telnet (Port 23)
- **CWE-319**: Cleartext Transmission of Sensitive Information
- Protocole non chiffré
- Tous les mots de passe/commandes en clair
- Accès shell direct

#### RSH (Port 514)
- **CWE-306**: Missing Authentication for Critical Function
- Aucune authentification forte
- Exécution de commandes à distance sans mot de passe

#### Apache2 (Port 80)
- Version obsolète avec CVE connues
- Configuration par défaut non durcie

#### MySQL (Port 3306)
- Version obsolète
- Pas de mot de passe root par défaut
- Écoute sur toutes les interfaces

### 3. Gestion des privilèges

#### Sudo sans mot de passe
- **CWE-269**: Improper Privilege Management
- Utilisateurs `user` et `admin` peuvent devenir root sans mot de passe
- Escalade de privilèges triviale

#### Permissions fichiers critiques
- **CWE-732**: Incorrect Permission Assignment for Critical Resource
- `/etc/passwd`: 777 (lecture/écriture par tous)
- `/etc/shadow`: 777 (hashes de mots de passe accessibles)
- `/etc/sudoers`: 777 (modification du fichier sudo possible)
- `/var/log`: 777 (modification/suppression des logs)

### 4. Comptes utilisateurs faibles
- **CWE-798**: Use of Hard-coded Credentials
- **CWE-521**: Weak Password Requirements

| Utilisateur | Mot de passe | Privilèges |
|-------------|--------------|------------|
| root        | root         | root       |
| user        | user         | sudo       |
| admin       | admin123     | sudo       |
| test        | test         | standard   |
| guest       | guest        | standard   |
| ftp         | ftp          | standard   |

## Ports exposés

| Port | Service | Vulnérabilité |
|------|---------|---------------|
| 22   | SSH     | Auth faible, root login |
| 21/20| FTP     | Anonyme, cleartext |
| 23   | Telnet  | Cleartext, obsolète |
| 80   | Apache  | Version obsolète |
| 514  | RSH     | Aucune auth |
| 3306 | MySQL   | Version obsolète, no password |
| 8000 | Flask   | Application vulnérable |

## Scénarios d'attaque possibles

1. **Brute force SSH**: Comptes avec mots de passe triviaux
2. **FTP Anonymous**: Upload de webshell via FTP, exécution via Apache
3. **Modification /etc/passwd**: Ajout de compte root sans mot de passe
4. **Lecture /etc/shadow**: Cracking de mots de passe
5. **Escalade privilèges**: sudo sans mot de passe
6. **Suppression logs**: Effacement des traces dans /var/log
7. **Telnet sniffing**: Capture de credentials en clair
8. **MySQL injection**: Exploitation de MySQL sans authentification

## Utilisation SOC

Ces vulnérabilités génèrent des **logs riches** pour l'entraînement SOC:
- Tentatives de connexion SSH multiples
- Accès FTP anonyme
- Modifications de fichiers système
- Escalades de privilèges
- Connexions Telnet interceptables
- Requêtes MySQL suspectes

## ⚠️ AVERTISSEMENT

Ce conteneur est **EXTRÊMEMENT DANGEREUX** et ne doit **JAMAIS** être exposé sur Internet ou un réseau de production.

Usage exclusif: **Environnement de lab isolé uniquement**.
