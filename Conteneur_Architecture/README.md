# 🏗️ Conteneur_Architecture - Environnement de Test SOC

Architecture Docker pour simuler un environnement réseau avec serveur vulnérable, firewall et clients de test.

## 📋 Architecture

```
┌─────────────────────────────────────────────────┐
│           Réseau: getmynote_net                 │
│                                                 │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐ │
│  │   PC1    │    │   PC2    │    │   PC3    │ │
│  │ (Client) │    │ (Client) │    │ (Client) │ │
│  │ + Tools  │    │ + Tools  │    │ + Tools  │ │
│  └────┬─────┘    └────┬─────┘    └────┬─────┘ │
│       │               │               │        │
│       └───────────────┼───────────────┘        │
│                       │                        │
│                  ┌────▼────┐                   │
│                  │ Firewall│                   │
│                  │  (fw)   │                   │
│                  └────┬────┘                   │
│                       │                        │
│                  ┌────▼────────────────┐       │
│                  │   Server Vulnérable │       │
│                  │  (FileTransferLike) │       │
│                  │   Port: 8000→8080   │       │
│                  └─────────────────────┘       │
└─────────────────────────────────────────────────┘
```

## 🚀 Démarrage Rapide

### 1. Construire et lancer les conteneurs

```bash
cd Conteneur_Architecture
docker compose up --build
```

### 2. Accéder aux différents conteneurs

```bash
# Se connecter au serveur
docker exec -it getmynote-server bash

# Se connecter au firewall
docker exec -it fw bash

# Se connecter aux clients
docker exec -it pc1 bash
docker exec -it pc2 bash
docker exec -it pc3 bash
```

### 3. Accéder à l'application web

L'application est accessible depuis votre navigateur sur:
```
http://localhost:8080
```

## 🔧 Composants

### 🖥️ Serveur (getmynote-server)
- **Image**: Ubuntu 22.04
- **Application**: FileTransferLike (intentionnellement vulnérable)
- **Port**: 8000 (mappé sur 8080 de l'hôte)
- **Outils**: Python3, Flask, Neovim, nmap, tcpdump

### 🛡️ Firewall (fw)
- **Image**: Alpine Linux
- **Outils**: iptables, tcpdump, nmap
- **Capacités**: NET_ADMIN (pour configuration réseau)
- **Usage**: Monitoring du trafic, règles de filtrage

### 💻 Clients (pc1, pc2, pc3)
- **Image**: Ubuntu 22.04
- **Outils de pentest**:
  - nmap (scan de ports)
  - sqlmap (injection SQL)
  - nikto (scan web)
  - curl/wget
  - netcat
  - tcpdump
  - Python3 + requests

## 🎯 Cas d'Usage pour Test SOC

### Test 1: Scan de Réseau
```bash
# Depuis pc1
docker exec -it pc1 bash
nmap -sV getmynote-server
```

### Test 2: Test de Pénétration Web
```bash
# Scan de vulnérabilités
nikto -h http://getmynote-server:8000

# Injection SQL manuelle
curl -X POST http://getmynote-server:8000/login \
  -d "username=admin' OR '1'='1' --&password=test"
```

### Test 3: Exploitation SSRF
```bash
# Accès aux endpoints internes
curl "http://getmynote-server:8000/fetch?url=http://localhost:8000/debug/users"
```

### Test 4: Command Injection
```bash
curl "http://getmynote-server:8000/ping?host=localhost;id"
```

### Test 5: Monitoring Réseau (Firewall)
```bash
# Depuis le firewall
docker exec -it fw bash
tcpdump -i any port 8000 -n
```

## 📊 Monitoring et Logs

### Voir les logs du serveur
```bash
docker logs -f getmynote-server
```

### Capturer le trafic réseau
```bash
# Depuis le firewall
docker exec -it fw tcpdump -i any -w /tmp/capture.pcap
```

### Inspecter le réseau Docker
```bash
docker network inspect conteneur_architecture_getmynote_net
```

## 🔍 Adresses IP des Conteneurs

```bash
# Lister toutes les IPs
docker inspect -f '{{.Name}} - {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $(docker ps -q)
```

Typiquement:
- Server: 172.x.0.x
- Firewall: 172.x.0.x
- PC1-3: 172.x.0.x

## 🧪 Tests Automatisés

### Script de Test SQL Injection
```bash
#!/bin/bash
# test_sqli.sh

SERVER="http://getmynote-server:8000"

# Test 1: Basic SQL Injection
curl -X POST $SERVER/login \
  -d "username=admin' OR '1'='1' --&password=test"

# Test 2: UNION-based SQLi
curl -X POST $SERVER/login \
  -d "username=admin' UNION SELECT 1,2,3,4,5--&password=test"
```

### Script de Test Command Injection
```bash
#!/bin/bash
# test_cmdi.sh

SERVER="http://getmynote-server:8000"

# Test whoami
curl "$SERVER/ping?host=localhost;whoami"

# Test lecture de fichier
curl "$SERVER/ping?host=localhost;cat%20/etc/passwd"
```

## 🤖 Intégration IA SOC

L'IA SOC devrait analyser:

1. **Logs d'application** (`/home/user/app/`)
2. **Logs réseau** (tcpdump, iptables)
3. **Patterns d'attaque**:
   - Tentatives répétées de login
   - Payloads SQL suspects
   - Scans de ports
   - Requêtes vers endpoints debug
   - Commandes système dans les paramètres

4. **Priorisation**:
   - CRITIQUE: SQL Injection, Command Injection
   - HAUTE: SSRF, IDOR, Upload malveillant
   - MOYENNE: XSS, Information Disclosure

## 🛑 Arrêt et Nettoyage

```bash
# Arrêter les conteneurs
docker compose down

# Arrêter et supprimer volumes
docker compose down -v

# Nettoyer complètement
docker compose down -v --rmi all
```

## ⚠️ Avertissements de Sécurité

- ⛔ **NE JAMAIS exposer ce serveur sur Internet**
- ⛔ **Usage uniquement en environnement de test isolé**
- ⛔ **Contient des vulnérabilités INTENTIONNELLES**
- ⛔ **Ne pas utiliser en production**

## 📚 Ressources

- [Documentation des vulnérabilités](../FileTransferLike/VULNERABILITIES.md)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE Database](https://cwe.mitre.org/)

---
**Projet**: M2 SOC IA  
**Date**: Janvier 2026  
**Objectif**: Formation et test de systèmes de détection d'intrusion
