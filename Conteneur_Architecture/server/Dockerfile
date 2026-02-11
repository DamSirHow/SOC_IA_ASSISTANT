FROM ubuntu:22.04

# Installer python, flask, neovim et utilitaires réseau
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    neovim \
    curl \
    git \
    iputils-ping \
    iproute2 \
    net-tools \
    sudo \
    nmap \
    tcpdump \
    rsyslog \
    auditd \
    && rm -rf /var/lib/apt/lists/*

# Installer Filebeat et Auditbeat
RUN curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-7.14.0-amd64.deb && \
    dpkg -i filebeat-7.14.0-amd64.deb && \
    rm filebeat-7.14.0-amd64.deb && \
    curl -L -O https://artifacts.elastic.co/downloads/beats/auditbeat/auditbeat-7.14.0-amd64.deb && \
    dpkg -i auditbeat-7.14.0-amd64.deb && \
    rm auditbeat-7.14.0-amd64.deb

# Copier les configurations Beat
COPY Conteneur_Architecture/server/filebeat.yml /etc/filebeat/filebeat.yml
COPY Conteneur_Architecture/server/auditbeat.yml /etc/auditbeat/auditbeat.yml

# Fixer les permissions (important pour ELK)
RUN chmod 600 /etc/filebeat/filebeat.yml && \
    chmod 600 /etc/auditbeat/auditbeat.yml && \
    chown root:root /etc/filebeat/filebeat.yml /etc/auditbeat/auditbeat.yml

# Créer un utilisateur normal
RUN useradd -ms /bin/bash user && echo "user:user" | chpasswd && adduser user sudo

# Créer le script d'entrée directement dans l'image
RUN echo '#!/bin/bash' > /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting system services..."' >> /entrypoint.sh && \
    echo 'if [ -x /usr/sbin/rsyslogd ]; then' >> /entrypoint.sh && \
    echo '    echo "[Entrypoint] Starting rsyslog..."' >> /entrypoint.sh && \
    echo '    rsyslogd' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'if [ -x /usr/sbin/auditd ]; then' >> /entrypoint.sh && \
    echo '    echo "[Entrypoint] Starting auditd..."' >> /entrypoint.sh && \
    echo '    service auditd start || echo "[Entrypoint] Warning: Failed to start auditd"' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Filebeat..."' >> /entrypoint.sh && \
    echo 'filebeat -c /etc/filebeat/filebeat.yml > /home/user/app/logs/filebeat_stdout.log 2>&1 &' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Auditbeat..."' >> /entrypoint.sh && \
    echo 'auditbeat -c /etc/auditbeat/auditbeat.yml > /home/user/app/logs/auditbeat_stdout.log 2>&1 &' >> /entrypoint.sh && \
    echo 'touch /var/log/auth.log /var/log/syslog /var/log/kern.log' >> /entrypoint.sh && \
    echo 'chmod 644 /var/log/auth.log /var/log/syslog /var/log/kern.log' >> /entrypoint.sh && \
    echo 'mkdir -p /home/user/app/logs' >> /entrypoint.sh && \
    echo 'chown -R user:user /home/user/app' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Application (Gunicorn) as user..."' >> /entrypoint.sh && \
    echo 'exec runuser -u user -- gunicorn --bind 0.0.0.0:8000 --access-logfile /home/user/app/logs/access.log --error-logfile /home/user/app/logs/error.log --log-level debug app:app' >> /entrypoint.sh && \
    chmod +x /entrypoint.sh

# Copier l'application vulnérable FileTransferLike
WORKDIR /home/user/app
COPY --chown=user:user FileTransferLike /home/user/app/

# Créer les fichiers nécessaires s'ils n'existent pas et assurer les permissions
RUN touch app.db users.json && \
    mkdir -p uploads && \
    chown -R user:user . && \
    chmod 755 /home/user/app

# Installer les dépendances
RUN pip3 install --no-cache-dir -r requirements.txt

# NOTE: On reste en ROOT pour l'entrypoint (qui lancera les services système puis switchera user)
# USER user  <- Commenté

# Exposer le port de l'application
EXPOSE 8000

# Utiliser le script d'entrée personnalisé
ENTRYPOINT ["/entrypoint.sh"]
