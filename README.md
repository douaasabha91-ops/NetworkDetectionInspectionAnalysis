# Network Detection, Inspection, and Analysis Lab

A comprehensive Docker-based network security lab featuring **Snort 3 IDS/IPS** for network intrusion detection, multiple attack simulation tools, and a real-time visualization dashboard.

**Course:** ISDI 509 - Data Security & Privacy

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Components](#components)
- [Attack Scenarios](#attack-scenarios)
- [Dashboard Features](#dashboard-features)
- [Snort Rules](#snort-rules)
- [Usage Guide](#usage-guide)
- [Troubleshooting](#troubleshooting)

---

## Overview

This project implements a complete network intrusion detection and analysis system using:

- **Snort 3** - Industry-standard IDS/IPS for network traffic analysis
- **Custom Detection Rules** - Rules for scanning, DoS, brute force, and malformed packets
- **FastAPI Dashboard** - Real-time alert visualization with WebSocket support
- **Attack Simulation** - Kali Linux-based container with nmap, hping3, hydra, and scapy

### Key Features

- Real-time alert monitoring and visualization
- Four distinct attack scenario simulations
- Custom Snort rules for various threat types
- Interactive dashboard with charts and statistics
- Dockerized environment for easy deployment

---

## Architecture

### Network Topology

```
+===========================================================================+
|                        Docker Network (172.20.0.0/24)                      |
+===========================================================================+
|                                                                           |
|   +-----------+    +-----------+    +-----------+    +-------------+      |
|   | ATTACKER  |    |   SNORT   |    | WEBSERVER |    | SSH-SERVER  |      |
|   | 172.20.   |    |  IDS/IPS  |    | (Apache)  |    | (OpenSSH)   |      |
|   | 0.100     |    | 172.20.   |    | 172.20.   |    | 172.20.     |      |
|   |           |    | 0.10      |    | 0.20:80   |    | 0.30:22     |      |
|   +-----------+    +-----------+    +-----------+    +-------------+      |
|                          |                                                 |
|                    +-----+-----+    +-------------+    +-------------+    |
|                    |  Shared   |    | DASHBOARD   |    |   REDIS     |    |
|                    |   Logs    |    | 172.20.     |    | 172.20.     |    |
|                    |  Volume   |    | 0.50:8080   |    | 0.51:6379   |    |
|                    +-----------+    +-------------+    +-------------+    |
|                                                                           |
+===========================================================================+
```

### Components

| Container | IP Address | Port | Description |
|-----------|------------|------|-------------|
| snort-ids | 172.20.0.10 | - | Snort 3 IDS/IPS |
| protected-webserver | 172.20.0.20 | 80 (8081 external) | Apache web server |
| protected-ssh | 172.20.0.30 | 22 (2222 external) | OpenSSH server |
| attacker | 172.20.0.100 | - | Kali Linux attack tools |
| dashboard | 172.20.0.50 | 8080 | FastAPI visualization |
| redis | 172.20.0.51 | 6379 | Real-time message queue |
| postgres | 172.20.0.52 | 5432 | Alert storage |

---

## Prerequisites

- **Docker** (version 20.10+)
- **Docker Compose** (version 2.0+)
- **4GB+ RAM** recommended
- **10GB+ disk space**

### Verify Installation

```bash
docker --version
docker-compose --version
```

---

## Quick Start

### 1. Clone/Navigate to Project

```bash
cd NetworkDetectionInspectionAnalysis
```

### 2. Build and Start Containers

```bash
docker-compose up -d --build
```

### 3. Verify All Services Are Running

```bash
docker-compose ps
```

Expected output:
```
NAME                 STATUS
attacker             running
dashboard            running
postgres             running
protected-ssh        running
protected-webserver  running
redis                running
snort-ids            running
```

### 4. Access the Dashboard

Open your browser and navigate to:
```
http://localhost:8080
```

### 5. Run Attack Simulations

```bash
# Connect to attacker container
docker exec -it attacker bash

# Run the attack menu
./run_attacks.sh
```

---

## Components

### Snort IDS/IPS

Snort 3 is configured to monitor all traffic on the Docker network and generate alerts based on custom rules.

**Configuration:** `snort/snort.lua`
**Rules:** `snort/rules/`

### Protected Services

1. **Web Server (Apache)**
   - Hosts a sample website
   - Target for HTTP-based attacks
   - Access: http://localhost:8081

2. **SSH Server (OpenSSH)**
   - Test users: `testuser/testpass123`, `admin/admin123`
   - Target for brute force attacks
   - Access: `ssh -p 2222 testuser@localhost`

### Attack Container

Kali Linux-based container with pre-installed tools:
- **nmap** - Network scanning
- **hping3** - Packet crafting and DoS
- **hydra** - Brute force attacks
- **scapy** - Custom packet generation

### Dashboard

FastAPI-based real-time dashboard featuring:
- Live WebSocket alert streaming
- Alert statistics and charts
- Top attackers ranking
- Alert timeline visualization

---

## Attack Scenarios

### Scenario 1: Network Scanning and Enumeration

**Objective:** Discover hosts, open ports, and running services

**Attack Script:** `attacker/scripts/nmap_scan.sh`

**Techniques:**
1. Ping sweep (host discovery)
2. TCP SYN scan (stealth port scan)
3. Service version detection
4. OS fingerprinting
5. XMAS scan (stealth)
6. NULL scan (stealth)
7. UDP port scan

**Detection Rules (SIDs):**
- 1000030: TCP SYN Port Scan
- 1000033: TCP XMAS Scan
- 1000034: TCP NULL Scan
- 1000035: UDP Port Scan

**Evidence:**
```bash
# Run the scan
docker exec -it attacker /opt/scripts/nmap_scan.sh

# View alerts
docker exec snort-ids cat /var/log/snort/alert_fast.txt
```

---

### Scenario 2: DoS-Style Attacks

**Objective:** Overwhelm target services with traffic

**Attack Script:** `attacker/scripts/dos_attack.sh`

**Techniques:**
1. TCP SYN Flood
2. ICMP Flood (Ping flood)
3. UDP Flood
4. HTTP GET Flood
5. Slowloris Attack

**Detection Rules (SIDs):**
- 1000010: TCP SYN Flood
- 1000011: HTTP Flood
- 1000012: Slowloris Attack
- 1000013: UDP Flood
- 1000014: ICMP Flood

**Evidence:**
```bash
# Run DoS attacks
docker exec -it attacker /opt/scripts/dos_attack.sh

# Monitor dashboard for alerts
# http://localhost:8080
```

---

### Scenario 3: SSH Brute Force Attack

**Objective:** Attempt unauthorized access via password guessing

**Attack Script:** `attacker/scripts/ssh_brute.sh`

**Techniques:**
1. Rapid SSH connection attempts
2. Dictionary-based password attack (Hydra)
3. Multiple authentication failures

**Detection Rules (SIDs):**
- 1000020: SSH Connection Attempt
- 1000021: SSH Brute Force Attack
- 1000023: Rapid SSH Connections

**Evidence:**
```bash
# Run SSH brute force
docker exec -it attacker /opt/scripts/ssh_brute.sh

# Check Snort alerts
docker exec snort-ids grep -i ssh /var/log/snort/alert_fast.txt
```

---

### Scenario 4: Suspicious/Malformed Packets

**Objective:** Send anomalous packets to test detection

**Attack Script:** `attacker/scripts/malformed_packets.py`

**Techniques:**
1. LAND Attack (src IP = dst IP)
2. Ping of Death (oversized ICMP)
3. XMAS Tree packets (FIN+PSH+URG)
4. NULL packets (no flags)
5. Fragmented packets

**Detection Rules (SIDs):**
- 1000004: Ping of Death
- 1000015: LAND Attack
- 1000032: FIN Scan
- 1000033: XMAS Scan
- 1000034: NULL Scan

**Evidence:**
```bash
# Run malformed packet attacks
docker exec -it attacker python3 /opt/scripts/malformed_packets.py 172.20.0.20

# View detailed logs
docker logs snort-ids
```

---

## Dashboard Features

### Real-time Alert Panel
- Live streaming of Snort alerts
- Color-coded severity levels (Critical/Warning/Info)
- Auto-scroll functionality

### Statistics Cards
- Total alerts count
- Critical/Warning/Info breakdown
- Unique source IPs

### Alert Categories Chart
- Doughnut chart showing attack distribution
- Categories: Scanning, DoS, Brute Force, ICMP, Suspicious

### Top Attackers
- Source IP ranking by alert count
- Visual progress bars

### Alert Timeline
- Line chart showing alerts over time
- Helps identify attack patterns

### Demo Mode
- Generate test alerts without running actual attacks
- Useful for dashboard testing

---

## Snort Rules

### Rule Categories

| File | Purpose | SID Range |
|------|---------|-----------|
| icmp.rules | ICMP activity detection | 1000001-1000007 |
| dos.rules | DoS/DDoS attacks | 1000010-1000017 |
| ssh.rules | SSH brute force | 1000020-1000025 |
| scan.rules | Port scanning | 1000030-1000039 |

### Rule Format

```
alert <protocol> <src> <src_port> -> <dst> <dst_port> (
    msg:"<message>";
    <options>;
    sid:<id>;
    rev:<revision>;
    classtype:<classification>;
    priority:<1-3>;
)
```

### Adding Custom Rules

1. Create or edit rule files in `snort/rules/`
2. Include in `snort/rules/local.rules`
3. Restart Snort container:
   ```bash
   docker-compose restart snort
   ```

---

## Usage Guide

### Starting the Lab

```bash
# Start all containers
docker-compose up -d

# View logs
docker-compose logs -f

# Check container status
docker-compose ps
```

### Running Attacks

```bash
# Interactive attack menu
docker exec -it attacker ./run_attacks.sh

# Individual attacks
docker exec -it attacker /opt/scripts/nmap_scan.sh
docker exec -it attacker /opt/scripts/dos_attack.sh
docker exec -it attacker /opt/scripts/ssh_brute.sh
docker exec -it attacker python3 /opt/scripts/malformed_packets.py 172.20.0.20
```

### Viewing Alerts

```bash
# Snort fast alerts
docker exec snort-ids cat /var/log/snort/alert_fast.txt

# Snort JSON alerts
docker exec snort-ids cat /var/log/snort/alert_json.txt

# Follow logs in real-time
docker exec snort-ids tail -f /var/log/snort/alert_fast.txt
```

### Dashboard Access

- URL: http://localhost:8080
- API Docs: http://localhost:8080/docs
- Health Check: http://localhost:8080/api/health

### Stopping the Lab

```bash
# Stop all containers
docker-compose down

# Stop and remove volumes (clean reset)
docker-compose down -v
```

---

## Troubleshooting

### Snort Not Detecting Traffic

1. Check Snort is running:
   ```bash
   docker logs snort-ids
   ```

2. Verify network configuration:
   ```bash
   docker network inspect networkdetectioninspectionanalysis_ids_network
   ```

3. Check rule syntax:
   ```bash
   docker exec snort-ids snort -c /etc/snort/snort.lua -T
   ```

### Dashboard Not Showing Alerts

1. Check log files exist:
   ```bash
   docker exec snort-ids ls -la /var/log/snort/
   ```

2. Verify WebSocket connection in browser console

3. Try generating demo alerts:
   - Click "Generate Demo Alerts" button on dashboard

### Container Build Failures

1. Ensure sufficient disk space:
   ```bash
   docker system df
   ```

2. Clean Docker cache:
   ```bash
   docker system prune -a
   ```

3. Rebuild without cache:
   ```bash
   docker-compose build --no-cache
   ```

### Network Connectivity Issues

1. Verify network exists:
   ```bash
   docker network ls
   ```

2. Check container IPs:
   ```bash
   docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' <container_name>
   ```

---

## Project Structure

```
NetworkDetectionInspectionAnalysis/
├── docker-compose.yml
├── .env
├── README.md
├── snort/
│   ├── Dockerfile
│   ├── snort.lua
│   ├── rules/
│   │   ├── local.rules
│   │   ├── icmp.rules
│   │   ├── dos.rules
│   │   ├── ssh.rules
│   │   └── scan.rules
│   └── scripts/
│       └── entrypoint.sh
├── dashboard/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py
│       ├── services/
│       ├── static/
│       └── templates/
├── services/
│   ├── webserver/
│   └── ssh-server/
├── attacker/
│   ├── Dockerfile
│   ├── scripts/
│   └── wordlists/
└── database/
    └── init.sql
```

---

## References

- [Snort 3 Documentation](https://www.snort.org/snort3)
- [Snort Rules Writing Guide](https://docs.snort.org/rules/)
- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [Docker Compose Reference](https://docs.docker.com/compose/)

---

## License

This project is for educational purposes only. Use responsibly and only on networks you own or have permission to test.

---

**ISDI 509 - Data Security & Privacy**
Network Detection, Inspection, and Analysis Lab
