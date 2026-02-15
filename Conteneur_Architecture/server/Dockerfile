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

# VULNERABILITÉ: Version 1.0.1f de OpenSSL (Heartbleed CVE-2014-0160)
# Note: Difficile d'installer exactement cette version sur 18.04, on simule via une vieille libssl
# VULNERABILITÉ: Bash Shellshock (CVE-2014-6271)
RUN apt-get update && apt-get install -y --allow-downgrades \
    bash=4.4.18-2ubuntu1 \
    systemd \
    systemd-sysv \
    systemd-sysv \
    python3 \
    python3-pip \
    vim \
    curl \
    git \
    wget \
    make \
    gcc \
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
    libapache2-mod-wsgi-py3 \
    mysql-server \
    samba \
    redis-server \
    tftpd-hpa \
    netcat-traditional \
    telnetd \
    xinetd \
    distcc \
    snmp \
    snmpd \
    gnupg2 \
    default-jdk \
    && rm -rf /var/lib/apt/lists/*

# ==========================================
# BOOSTER KIT DE VULNERABILITÉS (Pour OpenVAS)
# ==========================================

# 1. DistCC RCE (CVE-2004-2687) - Toujours actif et détectable
# Configuration pour écouter sur toutes les interfaces et autoriser tout le monde
RUN sed -i 's/STARTDISTCC="false"/STARTDISTCC="true"/' /etc/default/distcc && \
    sed -i 's/ALLOWEDNETS="127.0.0.1"/ALLOWEDNETS="0.0.0.0\/0"/' /etc/default/distcc && \
    sed -i 's/LISTENER="127.0.0.1"/LISTENER="0.0.0.0"/' /etc/default/distcc && \
    echo 'DISTCC_ARGS="--allow 0.0.0.0/0 --nice 5 --jobs 5"' >> /etc/default/distcc

# 2. config Samba Vulnérable (Anonymous Write + Old Protocol)
# Simule une configuration susceptible aux ransomwares type WannaCry
RUN mkdir -p /srv/samba/share && \
    chmod 777 /srv/samba/share && \
    echo "[global]\n\
    workgroup = WORKGROUP\n\
    server string = Vulnerable Samba %v\n\
    netbios name = VULN_SERVER\n\
    security = user\n\
    map to guest = bad user\n\
    dns proxy = no\n\
    # Paramètres dangereux pour Legacy\n\
    server min protocol = NT1\n\
    ntlm auth = yes\n\
    lanman auth = yes\n\
    client lanman auth = yes\n\
    \n\
    [Anonymous]\n\
    path = /srv/samba/share\n\
    browsable = yes\n\
    writable = yes\n\
    guest ok = yes\n\
    read only = no\n\
    create mask = 0777\n\
    directory mask = 0777\n" > /etc/samba/smb.conf

# 3. Tomcat 8.5.5 (Ghostcat CVE-2020-1938 + Default Creds)
# Version spécifique connue pour Ghostcat
RUN mkdir -p /opt/tomcat && \
    wget https://archive.apache.org/dist/tomcat/tomcat-8/v8.5.5/bin/apache-tomcat-8.5.5.tar.gz -O /tmp/tomcat.tar.gz && \
    tar xzvf /tmp/tomcat.tar.gz -C /opt/tomcat --strip-components=1 && \
    rm /tmp/tomcat.tar.gz && \
    # Ajout utilisateur admin/admin dans tomcat-users.xml
    sed -i 's/<\/tomcat-users>/<role rolename="manager-gui"\/>\n<role rolename="admin-gui"\/>\n<user username="admin" password="admin" roles="manager-gui,admin-gui"\/>\n<\/tomcat-users>/' /opt/tomcat/conf/tomcat-users.xml

# 4. Webshell PHP (Backdoor simple)
RUN echo "<?php if(isset(\$_REQUEST['cmd'])){ system(\$_REQUEST['cmd']); } ?>" > /var/www/html/shell.php

# 5. Configuration SSH Faible (Root Login)
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config

# 6. vsftpd 2.3.4 Backdoor Simulation (Port 6200 backdoor)
# On va utiliser un script Python pour simuler le comportement du backdoor vsftpd 2.3.4
# OpenVAS check la bannière et le port 6200
COPY vsftpd_backdoor.py /usr/local/bin/vsftpd_backdoor.py

# Installation depuis les sources car impossible via apt sur 18.04
RUN wget https://www.openssl.org/source/old/1.0.1/openssl-1.0.1f.tar.gz && \
    tar -xvf openssl-1.0.1f.tar.gz && \
    cd openssl-1.0.1f && \
    ./config && make && make install_sw && \
    ln -sf /usr/local/ssl/bin/openssl /usr/bin/openssl && \
    cd .. && rm -rf openssl-1.0.1f*

# VULNERABILITÉ: Bash Shellshock (Simulation) - CVE-2014-6271
# On force l'export de variables vulnérables pour simuler l'état
ENV BASH_ENV='() { :;}; echo "Vulnerable to Shellshock"'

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

# VULNERABILITÉ: Redis 5.0.3 ouvert à tous sans mot de passe
# CVE-2015-4335, CVE-2018-11218, Exploitation RCE via Lua ou SSH key write
RUN sed -i 's/^bind 127.0.0.1 ::1/bind 0.0.0.0/' /etc/redis/redis.conf && \
    sed -i 's/^protected-mode yes/protected-mode no/' /etc/redis/redis.conf

# VULNERABILITÉ: Samba avec SMBv1 (EternalBlue vuln) et partage inscriptible
# CVE-2017-7494 (SambaCry)
RUN echo "[global]" > /etc/samba/smb.conf && \
    echo "   workgroup = WORKGROUP" >> /etc/samba/smb.conf && \
    echo "   server string = Samba Server" >> /etc/samba/smb.conf && \
    echo "   log file = /var/log/samba/log.%m" >> /etc/samba/smb.conf && \
    echo "   max log size = 1000" >> /etc/samba/smb.conf && \
    echo "   logging = file" >> /etc/samba/smb.conf && \
    echo "   panic action = /usr/share/samba/panic-action %d" >> /etc/samba/smb.conf && \
    echo "   server role = standalone server" >> /etc/samba/smb.conf && \
    echo "   map to guest = Bad User" >> /etc/samba/smb.conf && \
    echo "   min protocol = NT1" >> /etc/samba/smb.conf && \
    echo "" >> /etc/samba/smb.conf && \
    echo "[public]" >> /etc/samba/smb.conf && \
    echo "   comment = Public Share" >> /etc/samba/smb.conf && \
    echo "   path = /srv/samba/share" >> /etc/samba/smb.conf && \
    echo "   browsable = yes" >> /etc/samba/smb.conf && \
    echo "   guest ok = yes" >> /etc/samba/smb.conf && \
    echo "   read only = no" >> /etc/samba/smb.conf && \
    echo "   create mask = 0777" >> /etc/samba/smb.conf && \
    mkdir -p /srv/samba/share && \
    chmod 777 /srv/samba/share

# VULNERABILITÉ: TFTP ouvert en lecture/écriture
# CVE-2018-1111 (si un exploit DHCP proxy), fuite de configuration
RUN echo 'TFTP_USERNAME="tftp"' > /etc/default/tftpd-hpa && \
    echo 'TFTP_DIRECTORY="/var/lib/tftpboot"' >> /etc/default/tftpd-hpa && \
    echo 'TFTP_ADDRESS=":69"' >> /etc/default/tftpd-hpa && \
    echo 'TFTP_OPTIONS="--secure --create"' >> /etc/default/tftpd-hpa && \
    mkdir -p /var/lib/tftpboot && \
    chmod 777 /var/lib/tftpboot

# VULNERABILITÉ: Netcat avec option -e (backdoor facile)
RUN update-alternatives --set nc /bin/nc.traditional

# VULNERABILITÉ: DistCC (Distributed C Compiler) - RCE (CVE-2004-2687)
# Port 3632 par défaut. Permet l'exécution de commandes arbitraires.
RUN echo 'STARTDISTCC="true"' > /etc/default/distcc && \
    echo 'ALLOWEDNETS="0.0.0.0/0"' >> /etc/default/distcc && \
    echo 'LISTENER="0.0.0.0"' >> /etc/default/distcc

# VULNERABILITÉ: Telnet (Backdoor Login) via xinetd
# CVE très classique: protocole en clair, souvent backdooré sur les routeurs
RUN echo "service telnet" > /etc/xinetd.d/telnet && \
    echo "{" >> /etc/xinetd.d/telnet && \
    echo "    flags       = REUSE" >> /etc/xinetd.d/telnet && \
    echo "    socket_type = stream" >> /etc/xinetd.d/telnet && \
    echo "    wait        = no" >> /etc/xinetd.d/telnet && \
    echo "    user        = root" >> /etc/xinetd.d/telnet && \
    echo "    server      = /usr/sbin/in.telnetd" >> /etc/xinetd.d/telnet && \
    echo "    log_on_failure += USERID" >> /etc/xinetd.d/telnet && \
    echo "    disable     = no" >> /etc/xinetd.d/telnet && \
    echo "}" >> /etc/xinetd.d/telnet

# VULNERABILITÉ: SNMP Community 'public' (Information Disclosure)
# CVE-1999-0517
RUN echo "rocommunity public 0.0.0.0/0" > /etc/snmp/snmpd.conf && \
    echo "agentaddress udp:161" >> /etc/snmp/snmpd.conf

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
    # Correction: Créer le lien symbolique /dev/log vers le socket journald pour que les applis puissent logger
    echo '    if [ -S /run/systemd/journal/dev-log ]; then' >> /entrypoint.sh && \
    echo '        rm -f /dev/log' >> /entrypoint.sh && \
    echo '        ln -s /run/systemd/journal/dev-log /dev/log' >> /entrypoint.sh && \
    echo '    fi' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    # Modification: Ne pas lancer rsyslogd s'il prend le dessus sur journald, ou le configurer pour coexister.
    # Pour avoir journalctl fonctionnel, il faut que journald ait /dev/log.
    # Dans ce lab, on peut désactiver rsyslog (journald suffit et est plus moderne) ou le laisser écouter ailleurs.
    # On va commenter rsyslog pour laisser journald gérer les logs (et donc journalctl fonctionnera).
    # echo 'if [ -x /usr/sbin/rsyslogd ]; then' >> /entrypoint.sh && \
    # echo '    echo "[Entrypoint] Starting rsyslog..."' >> /entrypoint.sh && \
    # echo '    rsyslogd' >> /entrypoint.sh && \
    # echo 'fi' >> /entrypoint.sh && \
    echo 'if [ -x /usr/sbin/auditd ]; then' >> /entrypoint.sh && \
    echo '    echo "[Entrypoint] Starting auditd..."' >> /entrypoint.sh && \
    echo '    service auditd start || echo "[Entrypoint] Warning: Failed to start auditd"' >> /entrypoint.sh && \
    echo 'fi' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting SSH..."' >> /entrypoint.sh && \
    echo '/usr/sbin/sshd' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting FTP..."' >> /entrypoint.sh && \
    echo 'service vsftpd start || echo "FTP failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Redis..."' >> /entrypoint.sh && \
    echo 'service redis-server start || echo "Redis failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Samba..."' >> /entrypoint.sh && \
    echo 'service smbd start || echo "Samba SMBD failed"' >> /entrypoint.sh && \
    echo 'service nmbd start || echo "Samba NMBD failed"' >> /entrypoint.sh && \
    
    # ---------------------------------------------
    # STARTING NEW VULNERABLE SERVICES
    # ---------------------------------------------
    
    # 1. Backdoor Python vsftp 2.3.4 (Background)
    echo 'echo "[Entrypoint] Starting VSFTPD Backdoor Simulation..."' >> /entrypoint.sh && \
    echo 'nohup python3 /usr/local/bin/vsftpd_backdoor.py > /var/log/vsftpd_backdoor.log 2>&1 &' >> /entrypoint.sh && \

    # 2. Tomcat 8.5 (Background)
    echo 'echo "[Entrypoint] Starting Tomcat 8.5..."' >> /entrypoint.sh && \
    echo '/opt/tomcat/bin/startup.sh || echo "Tomcat failed"' >> /entrypoint.sh && \

    # 3. Webshell PHP (Apache is already configured)
    echo 'echo "[Entrypoint] Webshell active at /shell.php"' >> /entrypoint.sh && \

    # 4. Redis Unprotected (BIND 0.0.0.0)
    # CVE-2015-8080 (et mauvaise config générale)
    echo 'echo "[Entrypoint] Configuring Vulnerable Redis..."' >> /entrypoint.sh && \
    sed -i 's/bind 127.0.0.1 ::1/bind 0.0.0.0/' /etc/redis/redis.conf && \
    sed -i 's/protected-mode yes/protected-mode no/' /etc/redis/redis.conf && \
    service redis-server restart || echo "Redis restart failed" >> /entrypoint.sh && \

    # 5. Anonymous FTP Writable (VSFTPD)
    echo 'echo "[Entrypoint] Configuring Anonymous FTP Write..."' >> /entrypoint.sh && \
    echo "anonymous_enable=YES" >> /etc/vsftpd.conf && \
    echo "write_enable=YES" >> /etc/vsftpd.conf && \
    echo "anon_upload_enable=YES" >> /etc/vsftpd.conf && \
    echo "anon_mkdir_write_enable=YES" >> /etc/vsftpd.conf && \
    service vsftpd restart || echo "VSFTPD restart failed" >> /entrypoint.sh && \

    # 6. NFS Export Root (No Root Squash)
    # Montage NFS ouvert à tous sur le port 2049 (besoin portmap/rpcbind)
    echo 'echo "[Entrypoint] Configuring Vulnerable NFS..."' >> /entrypoint.sh && \
    mkdir -p /srv/nfs/share && chmod 777 /srv/nfs/share && \
    echo "/srv/nfs/share *(rw,sync,no_subtree_check,no_root_squash,insecure)" >> /etc/exports && \
    # service nfs-kernel-server start || echo "NFS failed (Kernel module missing in Docker?)" >> /entrypoint.sh && \
    
    # 7. Struts 2 Showcase (CVE-2017-5638) - Installation tomcat webapp
    echo 'echo "[Entrypoint] Installing Struts2 Vulnerable App..."' >> /entrypoint.sh && \
    wget https://archive.apache.org/dist/struts/2.3.12/struts-2.3.12-apps.zip -O /tmp/struts.zip && \
    unzip /tmp/struts.zip -d /tmp/struts && \
    cp /tmp/struts/struts-2.3.12/apps/struts2-showcase.war /opt/tomcat/webapps/ && \
    rm -rf /tmp/struts* && \

    # 8. WebLogic Console Simulation (Port 7001)
    # On utilise netcat pour simuler une bannière WebLogic simple sur le port 7001
    echo 'echo "[Entrypoint] Starting WebLogic Simulation (7001)..."' >> /entrypoint.sh && \
    nohup sh -c 'while true; do echo -e "HTTP/1.1 200 OK\r\nServer: WebLogic Server 10.3.6.0.0\r\n\r\nWebLogic Server" | nc -l -p 7001 -q 1; done' > /dev/null 2>&1 & && \

    # 9. Elasticsearch 1.1.1 (CVE-2014-3120) - Simulation Port 9200
    # On simule la réponse JSON d un vieux Elastic
    echo 'echo "[Entrypoint] Starting Old Elasticsearch Simulation (9200)..."' >> /entrypoint.sh && \
    nohup sh -c 'while true; do echo -e "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":200,\"name\":\"VulnerableNode\",\"cluster_name\":\"elasticsearch\",\"version\":{\"number\":\"1.1.1\",\"build_hash\":\"deadbeef\",\"build_timestamp\":\"2014-04-16T14:27:12Z\",\"build_snapshot\":false,\"lucene_version\":\"4.7\"},\"tagline\":\"You Know, for Search\"}" | nc -l -p 9200 -q 1; done' > /dev/null 2>&1 & && \
    
    # 10. PHP-CGI (CVE-2012-1823) Setup (Simulé via copie binaire)
    # Difficile d avoir le vieux binaire, on va juste s assurer que php info fuit
    echo "<?php phpinfo(); ?>" > /var/www/html/info.php && \

    echo 'echo "[Entrypoint] Starting TFTP..."' >> /entrypoint.sh && \
    echo 'service tftpd-hpa start || echo "TFTP failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting DistCC..."' >> /entrypoint.sh && \
    echo 'service distcc start || echo "DistCC failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting SNMP..."' >> /entrypoint.sh && \
    echo 'service snmpd start || echo "SNMP failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Xinetd (Telnet)..."' >> /entrypoint.sh && \
    echo 'service xinetd start || echo "Xinetd failed"' >> /entrypoint.sh && \
    echo 'echo "[Entrypoint] Starting Apache2..."' >> /entrypoint.sh && \
    # service apache2 start || echo "Apache2 failed"' >> /entrypoint.sh && \
    # Apache est lancé via foreground à la fin, pas comme service détaché ici
    echo 'service mysql start || echo "MySQL failed"' >> /entrypoint.sh && \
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

    echo 'echo "[Entrypoint] Starting Application (Apache WSGI)..."' >> /entrypoint.sh && \
    # exec runuser -u user -- gunicorn --bind 0.0.0.0:8000 --access-logfile /home/user/app/logs/gunicorn_access.log --error-logfile /home/user/app/logs/gunicorn_error.log --log-level debug app:app' >> /entrypoint.sh && \
    # On reste en root pour apachectl, qui lancera ses workers
    echo 'exec apachectl -D FOREGROUND' >> /entrypoint.sh && \
    chmod +x /entrypoint.sh

# Copier l'application vulnérable FileTransferLike
WORKDIR /home/user/app
COPY --chown=user:user FileTransferLike /home/user/app/

# Copier les configurations Beats
COPY Conteneur_Architecture/server/filebeat.yml /etc/filebeat/filebeat.yml
COPY Conteneur_Architecture/server/auditbeat.yml /etc/auditbeat/auditbeat.yml

# Copier la configuration Apache WSGI
COPY Conteneur_Architecture/server/apache-flask.conf /etc/apache2/sites-available/000-default.conf
RUN a2enmod wsgi && \
    echo "Listen 8000" >> /etc/apache2/ports.conf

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
