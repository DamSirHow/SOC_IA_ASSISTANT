FROM python:3.11-slim

# Installer les outils nécessaires
RUN apt-get update && apt-get install -y \
    curl \
    nmap \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Installer les dépendances Python
RUN pip install --no-cache-dir \
    requests \
    lxml \
    pyyaml

# Créer la structure des répertoires
RUN mkdir -p /scripts /reports /scans /data

# Copier les scripts
COPY ./generate_report.py /scripts/generate_report.py
COPY ./scan_server.sh /scripts/scan_server.sh

RUN chmod +x /scripts/scan_server.sh

WORKDIR /scripts

# Exposer les ports (compatibilité avec docker-compose)
EXPOSE 9392 9391

# Commande de démarrage
CMD ["python3", "/scripts/generate_report.py"]
