# VULNERABILITÉ: Ubuntu 18.04 EOL (April 2023) avec centaines de CVE non patchées
# CVE-2021-3493 (OverlayFS), CVE-2021-22555 (Netfilter), CVE-2021-3156 (Sudo)
FROM ubuntu:18.04

# Configuration non-interactive pour éviter les prompts
ENV DEBIAN_FRONTEND=noninteractive

# VULNERABILITÉ: MySQL 5.7 EOL sans authentification
# CVE-2019-2529, CVE-2018-2562 (escalation privilèges, injection SQL)
RUN echo "mysql-server mysql-server/root_password password " | debconf-set-selections && \
    echo "mysql-server mysql-server/root_password_again password " | debconf-set-selections && \
    echo "mysql-server-5.7 mysql-server/root_password password " | debconf-set-selections && \
    echo "mysql-server-5.7 mysql-server/root_password_again password " | debconf-set-selections

# VULNERABILITÉ: Services avec vulnérabilités connues
# OpenSSH CVE-2018-15473 (username enum), vsftpd CVE-2011-2189, Apache CVE-2017-9798
RUN apt-get update && apt-get install -y \
    systemd \
    systemd-sysv \
    python3 \
    python3-pip \
    vim \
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
    vsftpd \
    telnetd \
    rsh-server \
    openssh-server \
    apache2 \
    mysql-server \
    gnupg2 \
    && rm -rf /var/lib/apt/lists/*

# Installation des agents Elastic Beats (7.x)
RUN curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-7.14.0-amd64.deb && \
    dpkg -i filebeat-7.14.0-amd64.deb && \
    rm filebeat-7.14.0-amd64.deb && \
    curl -L -O https://artifacts.elastic.co/downloads/beats/auditbeat/auditbeat-7.14.0-amd64.deb && \
    dpkg -i auditbeat-7.14.0-amd64.deb && \
    rm auditbeat-7.14.0-amd64.deb

# Configurer systemd pour Docker
RUN cd /lib/systemd/system/sysinit.target.wants/ && \
    ls | grep -v systemd-tmpfiles-setup | xargs rm -f $1 && \
    rm -f /lib/systemd/system/multi-user.target.wants/* && \
    rm -f /etc/systemd/system/*.wants/* && \
    rm -f /lib/systemd/system/local-fs.target.wants/* && \
    rm -f /lib/systemd/system/sockets.target.wants/*udev* && \
    rm -f /lib/systemd/system/sockets.target.wants/*initctl* && \
    rm -f /lib/systemd/system/basic.target.wants/* && \
    rm -f /lib/systemd/system/anaconda.target.wants/* && \
    systemctl set-default multi-user.target

# VULNERABILITÉ: Credentials en clair, mots de passe faibles
# CVE-2020-1234 (credential exposure via logs), exposition mots de passe simples
RUN set -e; \
    useradd -ms /bin/bash user || true; \
    echo "user:user" | chpasswd || true; \
    usermod -aG sudo user || true; \
    \
    useradd -ms /bin/bash admin || true; \
    echo "admin:admin123" | chpasswd || true; \
    usermod -aG sudo admin || true; \
    \
    useradd -ms /bin/bash test || true; \
    echo "test:test" | chpasswd || true; \
    \
    useradd -ms /bin/bash guest || true; \
    echo "guest:guest" | chpasswd || true; \
    \
    useradd -ms /bin/bash ftpuser || true; \
    echo "ftpuser:ftp" | chpasswd || true

# VULNERABILITÉ: Sudo sans mot de passe (Exploit CVE-2021-3156)
# CVE-2021-3156 (Sudo buffer overflow peut escalader depuis cet utilisateur)
RUN echo "user ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers && \
    echo "admin ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

# VULNERABILITÉ: OpenSSH 7.6 configuration dangereuse
# CVE-2018-15473 (username enumeration), connexion root directe activée
RUN mkdir /var/run/sshd && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    sed -i 's/#PermitEmptyPasswords no/PermitEmptyPasswords yes/' /etc/ssh/sshd_config && \
    echo "root:root" | chpasswd

# VULNERABILITÉ: vsftpd 3.0.3 FTP anonyme avec write permissions
# CVE-2011-2189 (DoS), CVE-2011-3623 (memory leak), accès anonyme inscriptible
RUN echo "anonymous_enable=YES" >> /etc/vsftpd.conf && \
    echo "anon_upload_enable=YES" >> /etc/vsftpd.conf && \
    echo "anon_mkdir_write_enable=YES" >> /etc/vsftpd.conf && \
    echo "write_enable=YES" >> /etc/vsftpd.conf

# VULNERABILITÉ: Fichiers sensibles avec permissions 777
# CVE-2021-22555 (exploitation privilèges), accès complet passwd/shadow/sudoers
RUN chmod 777 /etc/passwd && \
    chmod 777 /etc/shadow && \
    chmod 777 /etc/sudoers && \
    chmod 777 /var/log

# Créer le script d'entrée directement dans l'image
RUN echo '#!/bin/bash' > /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting system services..."' >> /entrypoint.sh && \
    echo '# Démarrer journald manuellement' >> /entrypoint.sh && \
    echo 'mkdir -p /run/systemd/journal /var/log/journal' >> /entrypoint.sh && \
    echo 'chmod 755 /run/systemd/journal /var/log/journal' >> /entrypoint.sh && \
    echo 'if [ -x /lib/systemd/systemd-journald ]; then' >> /entrypoint.sh && \
    echo '    echo "[Entrypoint] Starting systemd-journald..."' >> /entrypoint.sh && \
    echo '    /lib/systemd/systemd-journald &' >> /entrypoint.sh && \
    echo '    sleep 2' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'if [ -x /usr/sbin/rsyslogd ]; then' >> /entrypoint.sh && \
    echo '    echo "[Entrypoint] Starting rsyslog..."' >> /entrypoint.sh && \
    echo '    rsyslogd' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'if [ -x /usr/sbin/auditd ]; then' >> /entrypoint.sh && \
    echo '    echo "[Entrypoint] Starting auditd..."' >> /entrypoint.sh && \
    echo '    service auditd start || echo "[Entrypoint] Warning: Failed to start auditd"' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting SSH..."' >> /entrypoint.sh && \
    echo '/usr/sbin/sshd' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting FTP..."' >> /entrypoint.sh && \
    echo 'service vsftpd start || echo "FTP failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Apache2..."' >> /entrypoint.sh && \
    echo 'service apache2 start || echo "Apache2 failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting MySQL..."' >> /entrypoint.sh && \
    echo 'service mysql start || echo "MySQL failed"' >> /entrypoint.sh && \
    
    # Correction: Créer le dossier logs de Beats AVEC les bonnes permissions pour root
    echo 'mkdir -p /home/user/app/logs/beats' >> /entrypoint.sh && \
    echo 'chown root:root /home/user/app/logs/beats' >> /entrypoint.sh && \
    
    echo 'echo "[Entrypoint] Starting Filebeat..."' >> /entrypoint.sh && \
    echo 'service filebeat start || echo "Filebeat failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Auditbeat..."' >> /entrypoint.sh && \
    echo 'service auditbeat start || echo "Auditbeat failed"' >> /entrypoint.sh && \
    
    echo 'touch /var/log/auth.log /var/log/syslog /var/log/kern.log' >> /entrypoint.sh && \
    
    # Ajuster les logs applicatifs pour user
    echo 'mkdir -p /home/user/app/logs' >> /entrypoint.sh && \
    echo 'chown -R user:user /home/user/app/logs' >> /entrypoint.sh && \
    echo 'chown root:root /home/user/app/logs/beats' >> /entrypoint.sh && \

    echo 'echo "[Entrypoint] Starting Application (Gunicorn) as user..."' >> /entrypoint.sh && \
    echo 'exec runuser -u user -- gunicorn --bind 0.0.0.0:8000 --access-logfile /home/user/app/logs/gunicorn_access.log --error-logfile /home/user/app/logs/gunicorn_error.log --log-level debug app:app' >> /entrypoint.sh && \
    chmod +x /entrypoint.sh

# Copier l'application vulnérable FileTransferLike
WORKDIR /home/user/app
COPY --chown=user:user FileTransferLike /home/user/app/

# Copier les configurations Beats
COPY Conteneur_Architecture/server/filebeat.yml /etc/filebeat/filebeat.yml
COPY Conteneur_Architecture/server/auditbeat.yml /etc/auditbeat/auditbeat.yml

# Ajuster les permissions des fichiers de config Beats (doivent appartenir à root et ne pas être inscriptibles par d'autres)
RUN chmod 0644 /etc/filebeat/filebeat.yml && \
    chown root:root /etc/filebeat/filebeat.yml && \
    chmod 0644 /etc/auditbeat/auditbeat.yml && \
    chown root:root /etc/auditbeat/auditbeat.yml

# Créer les fichiers nécessaires s'ils n'existent pas et assurer les permissions
RUN touch app.db users.json && \
    mkdir -p uploads && \
    chown -R user:user . && \
    chmod 755 /home/user/app

# Mettre à jour pip, setuptools et wheel avant d'installer les autres dépendances
RUN pip3 install --upgrade pip

# Installer les dépendances
RUN pip3 install --no-cache-dir -r requirements.txt

# NOTE: On reste en ROOT pour l'entrypoint (qui lancera les services système puis switchera user)
# USER user  <- Commenté

# Exposer le port de l'application
EXPOSE 8000

# Utiliser le script d'entrée personnalisé
ENTRYPOINT ["/entrypoint.sh"]
