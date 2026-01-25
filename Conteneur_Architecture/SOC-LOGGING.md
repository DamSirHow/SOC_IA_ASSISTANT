# 🔐 Stack ELK + SOC Analyzer

Système de logging et monitoring style SOC pour le projet GetMyNote.

## 🎯 Composants

### 1. **ELK Stack**
- **Elasticsearch** (9200) : Base de données centralisée pour tous les logs
- **Kibana** (5601) : Dashboard pour visualiser les logs et créer des alertes
- **Filebeat** : Collecte les logs des conteneurs et de l'hôte
- **Auditbeat** : Monitore les événements système (équivalent Sysmon sous Linux)

### 2. **SOC AI Analyzer**
- Analyse les logs en temps réel
- Priorise les incidents par sévérité
- Génère des rapports d'analyse

## 🚀 Démarrage

### Option 1: Utiliser la stack ELK complète

```bash
cd Conteneur_Architecture

# Lancer avec logging ELK
docker compose -f docker-compose-elk.yml up -d

# Attendre que Elasticsearch et Kibana démarrent (~30 secondes)
sleep 30

# Vérifier que tout est prêt
curl http://localhost:9200  # Devrait retourner JSON
curl http://localhost:5601  # Kibana
```

### Option 2: Utiliser juste le logging sans ELK

Si vous ne voulez pas ELK, les logs seront écrits en JSON localement :

```bash
cd Conteneur_Architecture
docker compose up -d

# Consulter les logs en JSON
tail -f logs/security.json
```

## 📊 Accès aux interfaces

### Kibana (Dashboard SOC)
```
http://localhost:5601
```

**Étapes d'initialisation:**
1. Créer un index pattern: `filebeat-*`
2. Aller dans "Discover" pour voir les logs
3. Créer des visualisations et des alertes

### Analyse SOC
```bash
# Voir les rapports d'analyse
docker logs -f soc-ai-assistant

# Consulter le rapport généré
cat Conteneur_Architecture/logs/soc_report.txt
```

## 🔍 Types d'événements collectés

### Sécurité (Application)
- `AUTHENTICATION_SUCCESS` - Connexion réussie
- `AUTHENTICATION_FAILURE` - Tentative de login échouée
- `SQL_INJECTION_ATTEMPT` - Injection SQL détectée 🔴
- `COMMAND_INJECTION_ATTEMPT` - Injection de commande 🔴
- `PATH_TRAVERSAL_ATTEMPT` - Path traversal 🟠
- `UNAUTHORIZED_ACCESS` - Accès non autorisé 🟠

### Système (Linux - Auditbeat)
- Changements de fichiers sensibles (`/etc/shadow`, `/etc/passwd`)
- Exécutions de commandes
- Accès aux ressources

### Réseau (Filebeat)
- Logs Docker
- Logs système
- Logs des applications

## 🎓 Cas d'usage pour test

### 1. Déclencher une injection SQL
```bash
docker exec -it pc1 bash

# Depuis le PC
curl -X POST http://localhost:8000/login \
  -d "username=admin' OR '1'='1' --&password=test"

# Vérifier dans Kibana: chercher "SQL_INJECTION_ATTEMPT"
```

### 2. Déclencher une injection de commande
```bash
curl "http://localhost:8000/ping?host=localhost;whoami"

# Vérifier dans Kibana: chercher "COMMAND_INJECTION_ATTEMPT"
```

### 3. Consulter les rapports SOC
```bash
# Logs JSON en temps réel
docker exec soc-ai-assistant tail -f /var/log/app/security.json

# Rapport d'analyse
docker exec soc-ai-assistant cat /var/log/app/soc_report.txt
```

## 🔧 Configuration personnalisée

### Modifier les règles Auditbeat
Éditer: `Conteneur_Architecture/auditbeat.yml`

### Modifier la collecte Filebeat
Éditer: `Conteneur_Architecture/filebeat.yml`

### Ajouter des événements de sécurité
Éditer: `FileTransferLike/security_logger.py`

## 📈 Priorisation des incidents

L'analyseur SOC classe les incidents selon:

1. **CRITICAL** (5/5) : SQL Injection, Command Injection
2. **HIGH** (4/5) : Path Traversal, Unauthorized Access
3. **MEDIUM** (3/5) : Authentication Failures
4. **LOW** (2/5) : Successful logins

Les IPs avec plusieurs tentatives sont signalées comme suspectes.

## 📡 Architecture

```
┌─────────────────────────────────────────────┐
│   Événements de Sécurité                    │
│   (SQL Injection, Auth, etc.)               │
└──────────────────┬──────────────────────────┘
                   │
        ┌──────────┴──────────┐
        │                     │
        ▼                     ▼
   Filebeat              Auditbeat
   (Logs App)            (Logs Système)
        │                     │
        └──────────┬──────────┘
                   │
                   ▼
          Elasticsearch
          (Index logs)
                   │
        ┌──────────┼──────────┐
        │          │          │
        ▼          ▼          ▼
      Kibana   Analyzer    Alertes
     (UI SOC)  (Python)    (Règles)
```

## 🚨 Alertes recommandées

Pour Kibana, créer des alertes sur:
- Plusieurs tentatives de login échouées (> 5)
- Toute tentative d'injection SQL
- Toute tentative d'injection de commande
- Accès à `/admin` ou `/debug/*`

## 📝 Notes

- **Performance**: Elasticsearch avec 512MB de RAM pour le lab
- **Rétention**: Logs conservés 7 jours par défaut
- **Sécurité**: Mode X-Pack DÉSACTIVÉ pour la simplicité (à activer en production)

---

**Pour plus d'infos**: Voir [VULNERABILITIES.md](../FileTransferLike/VULNERABILITIES.md)
