#!/bin/bash

# ============================================
# Network Scanning Attack Script
# Using Nmap for reconnaissance
# ============================================

TARGET_NET="172.20.0.0/24"
WEB_SERVER="172.20.0.20"
SSH_SERVER="172.20.0.30"

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║           NETWORK SCANNING ATTACK SIMULATION                 ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# 1. Ping Sweep (Host Discovery)
echo "[1/8] Ping Sweep - Discovering live hosts..."
echo "Command: nmap -sn $TARGET_NET"
nmap -sn $TARGET_NET
echo ""
sleep 2

# 2. TCP SYN Scan (Stealth Scan)
echo "[2/8] TCP SYN Scan (Stealth) on Web Server..."
echo "Command: nmap -sS -p 1-1000 $WEB_SERVER"
nmap -sS -p 1-1000 $WEB_SERVER
echo ""
sleep 2

# 3. Service Version Detection
echo "[3/8] Service Version Detection..."
echo "Command: nmap -sV -p 22,80 $WEB_SERVER $SSH_SERVER"
nmap -sV -p 22,80 $WEB_SERVER $SSH_SERVER
echo ""
sleep 2

# 4. OS Detection
echo "[4/8] OS Detection Scan..."
echo "Command: nmap -O $WEB_SERVER"
nmap -O $WEB_SERVER 2>/dev/null || echo "OS detection requires root privileges"
echo ""
sleep 2

# 5. Aggressive Scan
echo "[5/8] Aggressive Scan (-A flag)..."
echo "Command: nmap -A -T4 $WEB_SERVER"
nmap -A -T4 $WEB_SERVER
echo ""
sleep 2

# 6. TCP XMAS Scan (Stealth)
echo "[6/8] TCP XMAS Scan (Stealth)..."
echo "Command: nmap -sX -p 22,80,443 $WEB_SERVER"
nmap -sX -p 22,80,443 $WEB_SERVER
echo ""
sleep 2

# 7. TCP NULL Scan (Stealth)
echo "[7/8] TCP NULL Scan (Stealth)..."
echo "Command: nmap -sN -p 22,80,443 $WEB_SERVER"
nmap -sN -p 22,80,443 $WEB_SERVER
echo ""
sleep 2

# 8. UDP Scan (Top 20 ports)
echo "[8/8] UDP Port Scan (Top 20 ports)..."
echo "Command: nmap -sU --top-ports 20 $WEB_SERVER"
nmap -sU --top-ports 20 $WEB_SERVER 2>/dev/null
echo ""

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║           NETWORK SCANNING COMPLETE                          ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
echo "[*] Snort should have detected multiple scanning activities:"
echo "    - Ping Sweep (SID: 1000003)"
echo "    - TCP SYN Scan (SID: 1000030)"
echo "    - TCP XMAS Scan (SID: 1000033)"
echo "    - TCP NULL Scan (SID: 1000034)"
echo "    - UDP Scan (SID: 1000035)"
echo ""
