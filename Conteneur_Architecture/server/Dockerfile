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
    && rm -rf /var/lib/apt/lists/*

# Créer un utilisateur normal
RUN useradd -ms /bin/bash user && echo "user:user" | chpasswd && adduser user sudo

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

# Passer à l'utilisateur normal
USER user

# Exposer le port de l'application
EXPOSE 8000

# Lancer avec Gunicorn pour avoir des logs de type Apache (Common Log Format)
# Access log vers fichier, Error log vers fichier (accessibles via volume partagé)
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--access-logfile", "/home/user/app/logs/access.log", "--error-logfile", "/home/user/app/logs/error.log", "--log-level", "debug", "app:app"]
