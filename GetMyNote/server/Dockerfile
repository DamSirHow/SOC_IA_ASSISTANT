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
    && rm -rf /var/lib/apt/lists/*

# Créer un utilisateur normal
RUN useradd -ms /bin/bash user && echo "user:user" | chpasswd && adduser user sudo

# Copier le code de GetMyNote
WORKDIR /home/user/app
COPY --chown=user:user . /home/user/app/

# Créer les fichiers JSON vides s'ils n'existent pas et assurer les permissions
RUN touch files.json users.json && \
    mkdir -p uploads && \
    chown -R user:user files.json users.json uploads

# Installer les dépendances
RUN pip3 install -r requirements.txt

# Passer à l'utilisateur normal
USER user

# Lancer Flask en arrière-plan et garder bash interactif
CMD ["sh", "-c", "python3 /home/user/app/app.py & bash"]
