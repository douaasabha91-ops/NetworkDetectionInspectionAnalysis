#!/bin/bash

# Snort IDS Entrypoint Script
echo "=========================================="
echo "  Snort 2 IDS/IPS Container Starting"
echo "=========================================="

# Set up log directory
mkdir -p /var/log/snort
chmod 755 /var/log/snort
touch /var/log/snort/alert_fast.txt
touch /var/log/snort/alert.csv

# Display configuration info
echo "[*] Home Network: ${SNORT_HOME_NET:-172.20.0.0/24}"
echo "[*] Log Directory: /var/log/snort"
echo "[*] Rules Directory: /etc/snort/rules"

# List available interfaces
echo "[*] Available network interfaces:"
ip link show

# Determine interface to monitor
INTERFACE=${SNORT_INTERFACE:-eth0}
echo "[*] Monitoring interface: $INTERFACE"

# Validate configuration
echo "[*] Validating Snort configuration..."
snort -c /etc/snort/snort.conf -T 2>&1

if [ $? -eq 0 ]; then
    echo "[+] Configuration validation successful!"
else
    echo "[-] Configuration validation failed, starting with basic config..."
fi

# Start Snort in IDS mode
echo "[*] Starting Snort 2 in IDS mode..."
echo "[*] Alerts will be written to /var/log/snort/"

exec snort -c /etc/snort/snort.conf \
    -i $INTERFACE \
    -l /var/log/snort \
    -A fast \
    -k none \
    -q 2>&1
