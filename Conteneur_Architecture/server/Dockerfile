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

# Créer les fichiers et répertoires nécessaires avec les bonnes permissions
RUN touch app.db users.json && \
    mkdir -p uploads logs && \
    chown -R user:user . && \
    chmod 755 /home/user/app && \
    chmod 777 /home/user/app/logs

# Installer les dépendances
RUN pip3 install --no-cache-dir -r requirements.txt

# Passer à l'utilisateur normal
USER user

# Exposer le port de l'application
EXPOSE 8000

# Lancer Flask en arrière-plan et garder bash interactif
CMD ["sh", "-c", "python3 /home/user/app/app.py & bash"]
