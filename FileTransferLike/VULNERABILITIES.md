# 🔴 Vulnérabilités Intentionnelles - FileTransferLike

⚠️ **ATTENTION**: Cette application contient des vulnérabilités INTENTIONNELLES à des fins de formation et de test SOC. **NE JAMAIS DÉPLOYER EN PRODUCTION**.

Ce document recense toutes les failles implémentées dans l'application Flask (`app.py`) et l'infrastructure Docker (`Dockerfile`).

## 1. Vulnérabilités d'Infrastructure (Docker / Système)

Ces vulnérabilités sont présentes au niveau du système d'exploitation du conteneur `getmynote-server`. (Total: 21)

| ID | Vulnérabilité (CVE/CWE) | Port/Service | Description |
|----|-------------------------|--------------|-------------|
| **INF-01** | **DistCC RCE** (CVE-2004-2687) | 3632/TCP | Exécution de commandes arbitraires via le démon de compilation distribuée. |
| **INF-02** | **Tomcat Ghostcat** (CVE-2020-1938) | 8009/TCP | Lecture de fichiers arbitraires et RCE via protocole AJP. |
| **INF-03** | **Redis Unprotected** (CWE-306) | 6379/TCP | Base de données NoSQL exposée sans authentification (Bind 0.0.0.0). |
| **INF-04** | **Samba SMBv1** (CVE-2017-0144) | 445/TCP | Configuration vulnérable à EternalBlue + Partage inscriptible (SambaCry). |
| **INF-05** | **VSFTPD Backdoor** (CVE-2011-2523) | 6200/TCP | Backdoor Python simulant la faille : accès root sur port 6200. |
| **INF-06** | **Shellshock** (CVE-2014-6271) | HTTP Headers | Bash obsolète vulnérable aux injections via variables d'environnement. |
| **INF-07** | **Struts2 S2-045** (CVE-2017-5638) | 8080/TCP | RCE via Header `Content-Type` sur l'app Tomcat. |
| **INF-08** | **WebLogic T3 RCE** (Simulé) | 7001/TCP | Simulation de service vulnérable à la désérialisation Java. |
| **INF-09** | **Elasticsearch RCE** (CVE-2014-3120) | 9200/TCP | Simulation de l'exécution de script Groovy sandbox bypass. |
| **INF-10** | **Telnet Cleartext** (CWE-319) | 23/TCP | Service Telnet non chiffré exposé via Xinetd. |
| **INF-11** | **Heartbleed** (CVE-2014-0160) | N/A | OpenSSL 1.0.1f compilé manuellement vulnérable au vol de mémoire. |
| **INF-12** | **SSH Root Login** (CVE-2018-15473) | 22/TCP | SSH autorise root + mots de passe vides + énumération utilisateurs. |
| **INF-13** | **TFTP Writable** (CVE-2018-1111) | 69/UDP | TFTP permet l'upload de fichiers arbitraires sans auth. |
| **INF-14** | **NFS No Root Squash** (Misconfig) | 2049/TCP | Partage NFS montable avec droits root complets sur le serveur. |
| **INF-15** | **Sudo NOPASSWD** (CVE-2021-3156) | Ligne de com. | Utilisateurs `user` et `admin` peuvent passer root sans mot de passe. |
| **INF-16** | **Insecure Permissions** (PrivEsc) | FS Local | `/etc/passwd`, `/etc/shadow` en 777 (modifiables par tous). |
| **INF-17** | **Weak Passwords** (CWE-521) | Auth | Comptes `admin:admin123` et `user:user` présents. |
| **INF-18** | **SNMP Public** (CVE-1999-0517) | 161/UDP | Communauté SNMP `public` par défaut (info disclosure). |
| **INF-19** | **Anonymous FTP** (CWE-284) | 21/TCP | VSFTPD autorise upload et création de dossier en anonyme. |
| **INF-20** | **Netcat Backdoor** (Misconfig) | Ligne de com. | Binaire `nc` avec option `-e` disponible (reverse shell facile). |
| **INF-21** | **PHP Webshell** (Backdoor) | 80/TCP | Webshell `/shell.php` pré-installé sur le serveur Web. |

---

## 2. Vulnérabilités Applicatives (Web / app.py)

Code source : `FileTransferLike/app.py`

### Fondamentales (1-18)
| ID | Nom | Endpoint | Description |
|----|-----|----------|-------------|
| **V01** | Weak Secret Key | `Global` | Clé secrète `super_secret_key_123` hardcodée prédictible. |
| **V02** | Debug Mode | `Global` | `app.config['DEBUG'] = True` activé en production. |
| **V03** | SQL Injection | `/login` | Concaténation directe de chaînes dans la requête SQL login. |
| **V04** | Info Disclosure | `/login` | Messages d'erreurs SQL détaillés retournés au client. |
| **V05** | Weak Passwords | `/register` | Aucune politique de complexité de mot de passe. |
| **V06** | Cleartext Passwords | `Database` | Stockage des mots de passe en clair (pas de hash). |
| **V07** | Path Traversal | `/upload` | Paramètre `custom_filename` permet d'écrire hors du dossier upload. |
| **V08** | Unrestricted Upload | `/upload` | Pas de validation de type de fichier (webshells possibles). |
| **V09** | IDOR (Files) | `/file/<id>` | Accès aux fichiers d'autres utilisateurs sans vérification. |
| **V10** | Command Injection | `/ping` | Paramètre `host` passé directement au shell système. |
| **V11** | SSRF | `/fetch` | Paramètre `url` permet de scanner le réseau interne/localhost. |
| **V12** | Reflected XSS | `/search` | Paramètre `q` réinjecté dans le HTML sans échappement. |
| **V13** | Debug Endpoint | `/debug/users`| Route cachée exposant toute la base utilisateurs (JSON). |
| **V14** | Broken Access Control | `/admin` | Panneau admin accessible par simple URL sans rôle admin. |
| **V15** | Mass Assignment | `/profile/update`| Modification possible du champ `role` via JSON. |
| **V16** | Exposed Interface | `Main` | Bind sur `0.0.0.0` exposant le service au réseau externe. |
| **V17** | Insecure Deserialization | `/deserialize` | Utilisation de `pickle.load()` sur entrée utilisateur (RCE). |
| **V18** | XXE Injection | `/parse_xml` | Parser XML configuré pour résoudre les entités externes. |

### Failles Logiques & Avancées (19-30)
| ID | Nom | Endpoint | Description |
|----|-----|----------|-------------|
| **V19** | Open Redirect | `/redirect` | Redirection vers URL arbitraire sans validation. |
| **V20** | Race Condition | `/download/<id>` | Time-of-check Time-of-use (TOCTOU) sur téléchargement. |
| **V21** | Insecure Randomness | `/generate_token` | Utilisation de `random` (non-crypto) pour tokens sécurité. |
| **V22** | Hardcoded Credentials | `/api/config` | API Key et AWS Secret hardcodés et exposés en JSON. |
| **V23** | Arbitrary File Read | `/download_any` | Lecture de n'importe quel fichier système (`/etc/passwd`). |
| **V24** | NoSQL/SQL Injection | `/filter` | Injection dans clause WHERE via JSON non assaini. |
| **V25** | CRLF Injection | `/goto` | Injection de headers HTTP via paramètre `target` (Split Response). |
| **V26** | Broken Crypto | `/encrypt` | Utilisation d'un IV hardcodé et statique pour AES. |
| **V27** | Unsafe Reflection | `/library/<lib>` | Import dynamique de modules Python arbitraires. |
| **V28** | Integer Overflow | `/transfer` | Transfert de montants négatifs pour créditer un compte. |
| **V29** | Missing CSRF | `/delete_account` | Suppression de compte par simple requête POST sans token. |
| **V30** | Excessive Data Exposure | `/api/all_files` | Dump complet des métadonnées fichiers sans auth. |

### Extension Phase 2 (31-55)
| ID | Nom | Endpoint | Description |
|----|-----|----------|-------------|
| **V31** | Command Injection (subprocess) | `/execute` | Injection via `subprocess.run` sans shell=True mais args unsafe. |
| **V32** | IDOR (Profile) | `/api/user/<id>/profile` | Lecture profil autre utilisateur par ID numérique. |
| **V33** | Arbitrary DB Query | `/db/query` | Exécution de SQL brut passé en JSON. |
| **V34** | Session Hijacking | `/api/session/hijack` | Génération de Session ID prédictible. |
| **V35** | Upload Executable | `/upload/exec` | Upload spécifique autorisant `.exe`/`.sh` et exécution immédiate. |
| **V36** | Sensitive Logging | `/api/log/sensitive` | Écriture de secrets dans `/tmp/app_debug.log` lisible. |
| **V37** | SSRF (Proxy) | `/proxy` | Proxy ouvert permettant d'attaquer l'intranet. |
| **V38** | RFI (Remote File Incl.) | `/include` | Inclusion de code python distant via URL. |
| **V39** | JSON Deserialization | `/deserialize/json` | Désérialisation unsafe d'objets JSON complexes. |
| **V40** | Weak Registration | `/register/weak` | Autorise password="1" pour admin. |
| **V41** | Auth Bypass | `/auth/bypass` | Login possible par manipulation de paramètres booléens. |
| **V42** | Open Redirect (Alt) | `/redir/open` | Variante open redirect sur endpoint différent. |
| **V43** | Privilege Escalation | `/admin/grant` | Endpoint permettant de se self-grant admin. |
| **V44** | Timing Attack | `/timing/check` | Vérification de PIN vulnérable aux attaques temporelles. |
| **V45** | Weak Crypto (Algo) | `/crypto/weak` | Utilisation d'algorithmes obsolètes (DES/RC4). |
| **V46** | Verbose Errors | `/error/verbose` | Stacktrace complète exposée publiquement. |
| **V47** | Eval Injection | `/calc` | Utilisation de `eval()` python sur input utilisateur. |
| **V48** | Exec Injection | `/serialize/exec` | Utilisation de `exec()` sur payload sérialisé. |
| **V49** | Mass Assignment (Alt) | `/profile/update/mass` | Variante sur champs critiques (crédits, id). |
| **V50** | Search SQL Injection | `/search/inject` | Variante SQLi sur champ recherche. |
| **V51** | Insecure Auth | `/api/auth/insecure` | Authentification basique transmettant creds sans protection. |
| **V52** | Client-Side Validation | `/validate/client` | Sécurité reposant uniquement sur JS (bypassable). |
| **V53** | Missing ACL | `/api/admin/settings` | Settings admin sans contrôle de liste d'accès. |
| **V54** | Download Traversal | `/file/download/any` | Variante traversal pour téléchargement. |
| **V55** | Weak Cipher Mode | `/cipher/mode` | Utilisation mode ECB (Electronic Code Book). |

### Ciblées pour Scanner DAST / ZAP (56-68)
| ID | Nom | Endpoint | Description |
|----|-----|----------|-------------|
| **V56** | Missing Security Headers | `Global` | Absence de HSTS, X-Frame-Options, CSP, X-Content-Type-Options. |
| **V57** | Insecure CORS | `/api/cors/data` | Header `Access-Control-Allow-Origin: *`. |
| **V58** | Insecure Cookies | `/set_insecure_cookie` | Cookies sans flags `Secure` ou `HttpOnly`. |
| **V59** | Comments Leakage | `/comments` | Commentaires HTML contenant des secrets/TODOs. |
| **V60** | Stored XSS | `/guestbook` | XSS persistant stocké en base et réaffiché. |
| **V61** | Cache Poisoning | `/api/sensitive/cached` | Headers de cache mal configurés sur données privées. |
| **V62** | Basic Auth HTTP | `/basic_auth` | Auth Basic sur port 80 (reniflage trivial). |
| **V63** | Source Code Disclosure | `/app.py.bak` | Fichier de sauvegarde du code source accessible. |
| **V64** | User-Agent SQLi | `/log/ua` | Injection SQL via le header HTTP `User-Agent`. |
| **V65** | URL Path XSS | `/welcome/<name>` | XSS reflété via le chemin de l'URL (URL encoding bypass). |
| **V66** | Unrestricted Upload | `/avatar/upload` | Upload sans vérification MIME (variante). |
| **V67** | Clickjacking | `/iframe/widget` | Page sensible intégrable dans une iframe. |
| **V68** | HTTP Parameter Pollution | `/social/feed` | Comportement indéfini lors de paramètres dupliqués. |

---

## Scénarios d'Attaque Recommandés

### 1. Scénario "Full Compromise"
1. **Reconnaissance**: Scanner les ports (Nmap) -> Découverte Tomcat (8009) ou Web (8000).
2. **Intrusion**: Utiliser Shellshock (Port 80) ou Tomcat Ghostcat pour RCE initial.
3. **Persistance**: Créer un user backdoor via l'application Web (`/register`).
4. **Pivot**: Utiliser le SSRF (`/fetch`) pour scanner le localhost et trouver le port Redis (6379).
5. **Exfiltration**: Dumper la base de données via SQL Injection (`/login`).

### 2. Scénario "Web Application" (OWASP Top 10)
1. **Injection**: SQLi sur `/login`.
2. **Auth**: Bruteforce sur `/login` ou création compte faible.
3. **XSS**: Vol de session admin via `/search` (Reflected) ou `/guestbook` (Stored).
4. **Désérialisation**: RCE via upload pickle sur `/deserialize`.
5. **Composants**: Exploitation Struts2 ou bibliothèque Python vulnérable.

### 3. Scénario "Réseau Interne"
1. **Accès initial**: Via SMB (EternalBlue simulé) ou FTP Backdoor (port 6200).
2. **Mouvement Latéral**: Utilisation de `distcc` pour compiler/exécuter du code sur les voisins.
