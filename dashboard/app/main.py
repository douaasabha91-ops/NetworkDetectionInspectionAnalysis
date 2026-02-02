"""
Snort IDS Dashboard - FastAPI Application
Real-time alert monitoring and visualization
"""

import asyncio
import json
import os
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Optional
from collections import defaultdict

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, JSONResponse

# Configuration
SNORT_LOG_PATH = os.getenv("SNORT_LOG_PATH", "/var/log/snort")
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))

# Initialize FastAPI app
app = FastAPI(
    title="Snort IDS Dashboard",
    description="Real-time Network Intrusion Detection System Dashboard",
    version="1.0.0"
)

# Mount static files and templates
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# In-memory storage for alerts (for simplicity)
alerts_store: List[Dict] = []
alert_stats: Dict = defaultdict(int)
source_ips: Dict = defaultdict(int)
MAX_ALERTS = 1000


class ConnectionManager:
    """WebSocket connection manager for real-time updates"""

    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)


manager = ConnectionManager()


def parse_alert_fast(line: str) -> Optional[Dict]:
    """Parse Snort alert_fast format"""
    # Format: MM/DD-HH:MM:SS.microseconds  [**] [gid:sid:rev] msg [**] ...
    try:
        # Extract timestamp
        timestamp_match = re.match(r"(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)", line)
        if not timestamp_match:
            return None

        timestamp_str = timestamp_match.group(1)

        # Extract message
        msg_match = re.search(r"\[\*\*\]\s*\[[\d:]+\]\s*(.+?)\s*\[\*\*\]", line)
        msg = msg_match.group(1) if msg_match else "Unknown"

        # Extract IPs
        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+):?(\d*)\s*->\s*(\d+\.\d+\.\d+\.\d+):?(\d*)", line)
        src_addr = ip_match.group(1) if ip_match else "0.0.0.0"
        src_port = ip_match.group(2) if ip_match and ip_match.group(2) else "0"
        dst_addr = ip_match.group(3) if ip_match else "0.0.0.0"
        dst_port = ip_match.group(4) if ip_match and ip_match.group(4) else "0"

        # Extract protocol
        proto_match = re.search(r"\{(\w+)\}", line)
        proto = proto_match.group(1) if proto_match else "TCP"

        # Extract SID
        sid_match = re.search(r"\[(\d+):(\d+):(\d+)\]", line)
        sid = sid_match.group(2) if sid_match else "0"

        # Determine priority based on message content
        priority = 3
        if "Flood" in msg or "Attack" in msg or "Brute Force" in msg:
            priority = 1
        elif "Scan" in msg or "Detected" in msg:
            priority = 2

        return {
            "timestamp": timestamp_str,
            "msg": msg,
            "src_addr": src_addr,
            "src_port": src_port,
            "dst_addr": dst_addr,
            "dst_port": dst_port,
            "proto": proto,
            "sid": sid,
            "priority": priority
        }
    except Exception:
        return None


def parse_alert_json(line: str) -> Optional[Dict]:
    """Parse Snort alert_json format"""
    try:
        data = json.loads(line)
        return {
            "timestamp": data.get("timestamp", datetime.now().isoformat()),
            "msg": data.get("msg", "Unknown Alert"),
            "src_addr": data.get("src_addr", "0.0.0.0"),
            "src_port": str(data.get("src_port", 0)),
            "dst_addr": data.get("dst_addr", "0.0.0.0"),
            "dst_port": str(data.get("dst_port", 0)),
            "proto": data.get("proto", "TCP"),
            "sid": str(data.get("sid", 0)),
            "priority": data.get("priority", 3),
            "class": data.get("class", "unknown"),
            "action": data.get("action", "alert")
        }
    except json.JSONDecodeError:
        return None


def categorize_alert(msg: str) -> str:
    """Categorize alert based on message content"""
    msg_lower = msg.lower()

    if "scan" in msg_lower or "nmap" in msg_lower:
        return "Scanning"
    elif "flood" in msg_lower or "dos" in msg_lower or "slowloris" in msg_lower:
        return "DoS Attack"
    elif "ssh" in msg_lower or "brute" in msg_lower:
        return "Brute Force"
    elif "icmp" in msg_lower or "ping" in msg_lower:
        return "ICMP Activity"
    elif "land" in msg_lower or "malformed" in msg_lower or "xmas" in msg_lower or "null" in msg_lower:
        return "Suspicious Packet"
    else:
        return "Other"


def get_severity_class(priority: int) -> str:
    """Get CSS class based on priority"""
    if priority == 1:
        return "critical"
    elif priority == 2:
        return "warning"
    else:
        return "info"


async def read_snort_logs():
    """Read and parse Snort log files"""
    global alerts_store, alert_stats, source_ips

    log_files = [
        Path(SNORT_LOG_PATH) / "alert_fast.txt",
        Path(SNORT_LOG_PATH) / "alert_json.txt",
    ]

    for log_file in log_files:
        if not log_file.exists():
            continue

        try:
            with open(log_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    # Try JSON format first, then fast format
                    alert = parse_alert_json(line)
                    if not alert:
                        alert = parse_alert_fast(line)

                    if alert:
                        # Add category and severity
                        alert["category"] = categorize_alert(alert["msg"])
                        alert["severity_class"] = get_severity_class(alert["priority"])

                        # Check for duplicates (based on timestamp and message)
                        is_duplicate = any(
                            a["timestamp"] == alert["timestamp"] and a["msg"] == alert["msg"]
                            for a in alerts_store[-100:]
                        )

                        if not is_duplicate:
                            alerts_store.append(alert)
                            alert_stats[alert["category"]] += 1
                            source_ips[alert["src_addr"]] += 1

                            # Broadcast to WebSocket clients
                            await manager.broadcast({
                                "type": "new_alert",
                                "alert": alert
                            })

            # Trim alerts store
            if len(alerts_store) > MAX_ALERTS:
                alerts_store = alerts_store[-MAX_ALERTS:]

        except Exception as e:
            print(f"Error reading log file {log_file}: {e}")


async def log_watcher():
    """Background task to watch for new log entries"""
    last_sizes = {}

    while True:
        await read_snort_logs()
        await asyncio.sleep(2)  # Poll every 2 seconds


@app.on_event("startup")
async def startup_event():
    """Start background tasks on application startup"""
    asyncio.create_task(log_watcher())


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Main dashboard page"""
    return templates.TemplateResponse("index.html", {
        "request": request,
        "title": "Snort IDS Dashboard"
    })


@app.get("/api/alerts")
async def get_alerts(limit: int = 100, offset: int = 0):
    """Get paginated alerts"""
    sorted_alerts = sorted(
        alerts_store,
        key=lambda x: x.get("timestamp", ""),
        reverse=True
    )
    return {
        "alerts": sorted_alerts[offset:offset + limit],
        "total": len(alerts_store),
        "limit": limit,
        "offset": offset
    }


@app.get("/api/stats")
async def get_stats():
    """Get alert statistics"""
    return {
        "by_category": dict(alert_stats),
        "by_source": dict(sorted(
            source_ips.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]),
        "total_alerts": len(alerts_store),
        "unique_sources": len(source_ips)
    }


@app.get("/api/timeline")
async def get_timeline():
    """Get alert timeline data"""
    timeline = defaultdict(int)

    for alert in alerts_store:
        # Group by minute
        timestamp = alert.get("timestamp", "")
        if timestamp:
            # Extract hour:minute
            time_match = re.search(r"(\d{2}:\d{2})", timestamp)
            if time_match:
                timeline[time_match.group(1)] += 1

    return {
        "timeline": dict(sorted(timeline.items()))
    }


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time alerts"""
    await manager.connect(websocket)
    try:
        # Send current stats on connection
        await websocket.send_json({
            "type": "init",
            "stats": {
                "by_category": dict(alert_stats),
                "total_alerts": len(alerts_store)
            },
            "recent_alerts": alerts_store[-20:]
        })

        while True:
            # Keep connection alive
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"type": "pong"})

    except WebSocketDisconnect:
        manager.disconnect(websocket)


@app.get("/api/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "log_path": SNORT_LOG_PATH,
        "alerts_count": len(alerts_store),
        "connections": len(manager.active_connections)
    }


# Demo data generation (for testing without Snort)
@app.post("/api/demo/generate")
async def generate_demo_alerts():
    """Generate demo alerts for testing"""
    import random

    demo_alerts = [
        {"msg": "TCP SYN Port Scan Detected", "category": "Scanning", "priority": 2},
        {"msg": "Possible TCP SYN Flood Attack", "category": "DoS Attack", "priority": 1},
        {"msg": "SSH Brute Force Attack - Multiple Connection Attempts", "category": "Brute Force", "priority": 1},
        {"msg": "ICMP Echo Request (Ping)", "category": "ICMP Activity", "priority": 3},
        {"msg": "LAND Attack Detected - Source equals Destination", "category": "Suspicious Packet", "priority": 1},
        {"msg": "TCP XMAS Scan Detected", "category": "Scanning", "priority": 2},
        {"msg": "HTTP Flood Attack Detected", "category": "DoS Attack", "priority": 1},
        {"msg": "ICMP Ping Sweep Detected", "category": "Scanning", "priority": 2},
    ]

    for _ in range(10):
        demo = random.choice(demo_alerts)
        alert = {
            "timestamp": datetime.now().strftime("%m/%d-%H:%M:%S.%f"),
            "msg": demo["msg"],
            "src_addr": f"172.20.0.{random.randint(1, 254)}",
            "src_port": str(random.randint(1024, 65535)),
            "dst_addr": f"172.20.0.{random.choice([20, 30])}",
            "dst_port": str(random.choice([22, 80, 443])),
            "proto": random.choice(["TCP", "UDP", "ICMP"]),
            "sid": str(random.randint(1000001, 1000039)),
            "priority": demo["priority"],
            "category": demo["category"],
            "severity_class": get_severity_class(demo["priority"])
        }

        alerts_store.append(alert)
        alert_stats[alert["category"]] += 1
        source_ips[alert["src_addr"]] += 1

        await manager.broadcast({
            "type": "new_alert",
            "alert": alert
        })

    return {"message": "Generated 10 demo alerts"}
