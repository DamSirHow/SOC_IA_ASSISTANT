FROM alpine:latest

# Installer iptables, tcpdump et autres outils de monitoring
RUN apk add --no-cache \
    iptables \
    bash \
    tcpdump \
    iptables-legacy \
    ip6tables \
    curl \
    nmap \
    bind-tools

# Script pour afficher les règles iptables au démarrage
RUN echo '#!/bin/bash' > /start.sh && \
    echo 'echo "=== Firewall Ready ===" ' >> /start.sh && \
    echo 'echo "Configuring basic iptables rules..." ' >> /start.sh && \
    echo 'iptables -L -n -v ' >> /start.sh && \
    echo 'echo "Firewall is monitoring traffic..." ' >> /start.sh && \
    echo 'sleep infinity' >> /start.sh && \
    chmod +x /start.sh

CMD ["/start.sh"]
