FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install Snort 2 and dependencies
RUN apt-get update && apt-get install -y \
    snort \
    tcpdump \
    net-tools \
    iputils-ping \
    iproute2 \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Create directories
RUN mkdir -p /etc/snort/rules /var/log/snort

# Copy configuration files
COPY snort.conf /etc/snort/snort.conf
COPY rules/ /etc/snort/rules/
COPY scripts/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

WORKDIR /var/log/snort

ENTRYPOINT ["/entrypoint.sh"]
