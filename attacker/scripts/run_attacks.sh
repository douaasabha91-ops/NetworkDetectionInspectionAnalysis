#!/bin/bash

# ============================================
# Snort IDS/IPS Attack Simulation Suite
# Network Detection, Inspection & Analysis Lab
# ============================================

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Target definitions
WEB_SERVER="172.20.0.20"
SSH_SERVER="172.20.0.30"
TARGET_NET="172.20.0.0/24"

banner() {
    clear
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║                                                              ║"
    echo "║          SNORT IDS/IPS ATTACK SIMULATION SUITE              ║"
    echo "║                                                              ║"
    echo "║     Network Detection, Inspection & Analysis Lab            ║"
    echo "║                                                              ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    echo ""
    echo -e "${YELLOW}Target Network:${NC} $TARGET_NET"
    echo -e "${YELLOW}Web Server:${NC}     $WEB_SERVER"
    echo -e "${YELLOW}SSH Server:${NC}     $SSH_SERVER"
    echo ""
}

menu() {
    echo -e "${GREEN}Select an attack scenario:${NC}"
    echo ""
    echo "  1) Network Scanning (Nmap)"
    echo "  2) DoS Attacks (SYN Flood, ICMP Flood, Slowloris)"
    echo "  3) SSH Brute Force (Hydra)"
    echo "  4) Malformed/Suspicious Packets (Scapy)"
    echo "  5) Run ALL Attacks (Sequential)"
    echo "  6) Quick Test (Ping + Basic Scan)"
    echo ""
    echo "  0) Exit"
    echo ""
}

run_nmap_scan() {
    echo -e "${BLUE}[*] Running Network Scanning Attack...${NC}"
    /opt/scripts/nmap_scan.sh
    echo -e "${GREEN}[+] Network scanning complete.${NC}"
    echo ""
}

run_dos_attack() {
    echo -e "${BLUE}[*] Running DoS Attack Simulations...${NC}"
    /opt/scripts/dos_attack.sh
    echo -e "${GREEN}[+] DoS attacks complete.${NC}"
    echo ""
}

run_ssh_brute() {
    echo -e "${BLUE}[*] Running SSH Brute Force Attack...${NC}"
    /opt/scripts/ssh_brute.sh
    echo -e "${GREEN}[+] SSH brute force complete.${NC}"
    echo ""
}

run_malformed_packets() {
    echo -e "${BLUE}[*] Sending Malformed/Suspicious Packets...${NC}"
    python3 /opt/scripts/malformed_packets.py $WEB_SERVER
    echo -e "${GREEN}[+] Malformed packets sent.${NC}"
    echo ""
}

run_quick_test() {
    echo -e "${BLUE}[*] Running Quick Test...${NC}"
    echo ""

    echo -e "${YELLOW}[*] Pinging Web Server...${NC}"
    ping -c 5 $WEB_SERVER
    echo ""

    echo -e "${YELLOW}[*] Pinging SSH Server...${NC}"
    ping -c 5 $SSH_SERVER
    echo ""

    echo -e "${YELLOW}[*] Quick Port Scan on Web Server...${NC}"
    nmap -F $WEB_SERVER
    echo ""

    echo -e "${GREEN}[+] Quick test complete.${NC}"
}

run_all_attacks() {
    echo -e "${RED}[!] Running ALL attack scenarios...${NC}"
    echo -e "${RED}[!] This will take several minutes.${NC}"
    echo ""

    run_nmap_scan
    sleep 3

    run_dos_attack
    sleep 3

    run_ssh_brute
    sleep 3

    run_malformed_packets

    echo ""
    echo -e "${GREEN}[+] All attack scenarios completed.${NC}"
}

# Main loop
while true; do
    banner
    menu

    read -p "Enter your choice [0-6]: " choice
    echo ""

    case $choice in
        1)
            run_nmap_scan
            read -p "Press Enter to continue..."
            ;;
        2)
            run_dos_attack
            read -p "Press Enter to continue..."
            ;;
        3)
            run_ssh_brute
            read -p "Press Enter to continue..."
            ;;
        4)
            run_malformed_packets
            read -p "Press Enter to continue..."
            ;;
        5)
            run_all_attacks
            read -p "Press Enter to continue..."
            ;;
        6)
            run_quick_test
            read -p "Press Enter to continue..."
            ;;
        0)
            echo -e "${GREEN}Exiting...${NC}"
            exit 0
            ;;
        *)
            echo -e "${RED}Invalid option. Please try again.${NC}"
            sleep 2
            ;;
    esac
done
