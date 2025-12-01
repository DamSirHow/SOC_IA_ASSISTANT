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
COPY app.py /home/user/app/

# Installer Flask
RUN pip3 install flask

# Passer à l'utilisateur normal
USER user

# Lancer Flask en arrière-plan et garder bash interactif
CMD ["sh", "-c", "python3 /home/user/app/app.py & bash"]
