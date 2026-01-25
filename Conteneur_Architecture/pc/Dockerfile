FROM ubuntu:22.04

# Installer outils de base + Neovim + réseau + outils de pentesting
RUN apt-get update && apt-get install -y \
    neovim \
    curl \
    wget \
    git \
    iputils-ping \
    iproute2 \
    net-tools \
    sudo \
    nmap \
    nikto \
    sqlmap \
    python3 \
    python3-pip \
    netcat \
    tcpdump \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Installer des outils Python pour les tests
RUN pip3 install --no-cache-dir requests beautifulsoup4 

# Créer un utilisateur normal
RUN useradd -ms /bin/bash user && echo "user:user" | chpasswd && adduser user sudo

USER user

# Afficher l'adresse IP et lancer bash
CMD echo "=== Client PC Ready ===" && \
    echo "IP Address:" && hostname -I && \
    echo "Tools available: nmap, curl, sqlmap, nikto, netcat" && \
    bash

