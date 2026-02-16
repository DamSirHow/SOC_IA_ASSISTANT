# Projet SOC & IA

## Lancement

Démarrer l'infrastructure et construire les conteneurs :

```bash
docker compose -f Conteneur_Architecture/docker-compose.yml up --build -d
```

## Génération d'Activité

Simuler du trafic et des événements pour peupler les logs :

```bash
./generate_activity.sh
```

## Récupération des Logs

Collecter les logs de l'ensemble des services dans le dossier `logs/` :

```bash
python3 collect_deployment_logs.py
```

## Arrêt

Arrêter les conteneurs :

```bash
docker compose -f Conteneur_Architecture/docker-compose.yml down
```

---
Documentation : [LOGS.md](LOGS.md), [VULNERABILITIES.md](VULNERABILITIES.md)
