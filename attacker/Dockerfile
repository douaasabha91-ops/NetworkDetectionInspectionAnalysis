FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Update and install attack tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    hping3 \
    hydra \
    tcpdump \
    netcat-openbsd \
    curl \
    wget \
    python3 \
    python3-pip \
    python3-scapy \
    iputils-ping \
    net-tools \
    dnsutils \
    iproute2 \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Install Python packages
RUN pip3 install --no-cache-dir \
    scapy \
    requests \
    colorama

# Copy attack scripts
COPY scripts/ /opt/scripts/
COPY wordlists/ /opt/wordlists/

# Make scripts executable
RUN chmod +x /opt/scripts/*.sh 2>/dev/null || true
RUN chmod +x /opt/scripts/*.py 2>/dev/null || true

WORKDIR /opt/scripts

# Keep container running
CMD ["/bin/bash"]
