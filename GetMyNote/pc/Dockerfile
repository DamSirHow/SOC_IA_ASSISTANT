FROM ubuntu:22.04

# Installer outils de base + Neovim + réseau
RUN apt-get update && apt-get install -y \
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

USER user

# Afficher l'adresse IP et lancer bash
CMD echo "Votre IP:" && hostname -I && bash

