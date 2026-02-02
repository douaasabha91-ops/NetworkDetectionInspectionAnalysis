"""
Snort Log Parser Service
Parses various Snort output formats
"""

import json
import re
from typing import Dict, Optional, List
from datetime import datetime
from pathlib import Path


class SnortLogParser:
    """Parser for Snort alert logs"""

    def __init__(self, log_path: str):
        self.log_path = Path(log_path)
        self.last_position = {}

    def parse_alert_json(self, line: str) -> Optional[Dict]:
        """Parse JSON format alert"""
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
                "gid": str(data.get("gid", 1)),
                "rev": str(data.get("rev", 1)),
                "priority": data.get("priority", 3),
                "class": data.get("class", "unknown"),
                "action": data.get("action", "alert"),
                "pkt_len": data.get("pkt_len", 0)
            }
        except json.JSONDecodeError:
            return None

    def parse_alert_fast(self, line: str) -> Optional[Dict]:
        """Parse alert_fast format"""
        # Format: MM/DD-HH:MM:SS.microseconds  [**] [gid:sid:rev] msg [**] ...
        try:
            timestamp_match = re.match(r"(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)", line)
            if not timestamp_match:
                return None

            timestamp_str = timestamp_match.group(1)

            # Extract GID:SID:REV
            sid_match = re.search(r"\[(\d+):(\d+):(\d+)\]", line)
            gid = sid_match.group(1) if sid_match else "1"
            sid = sid_match.group(2) if sid_match else "0"
            rev = sid_match.group(3) if sid_match else "1"

            # Extract message
            msg_match = re.search(r"\[\*\*\]\s*\[[\d:]+\]\s*(.+?)\s*\[\*\*\]", line)
            msg = msg_match.group(1) if msg_match else "Unknown"

            # Extract classification
            class_match = re.search(r"\[Classification:\s*(.+?)\]", line)
            classification = class_match.group(1) if class_match else "unknown"

            # Extract priority
            priority_match = re.search(r"\[Priority:\s*(\d+)\]", line)
            priority = int(priority_match.group(1)) if priority_match else 3

            # Extract IPs
            ip_match = re.search(
                r"(\d+\.\d+\.\d+\.\d+):?(\d*)\s*->\s*(\d+\.\d+\.\d+\.\d+):?(\d*)",
                line
            )

            src_addr = ip_match.group(1) if ip_match else "0.0.0.0"
            src_port = ip_match.group(2) if ip_match and ip_match.group(2) else "0"
            dst_addr = ip_match.group(3) if ip_match else "0.0.0.0"
            dst_port = ip_match.group(4) if ip_match and ip_match.group(4) else "0"

            # Extract protocol
            proto_match = re.search(r"\{(\w+)\}", line)
            proto = proto_match.group(1) if proto_match else "TCP"

            return {
                "timestamp": timestamp_str,
                "msg": msg,
                "src_addr": src_addr,
                "src_port": src_port,
                "dst_addr": dst_addr,
                "dst_port": dst_port,
                "proto": proto,
                "sid": sid,
                "gid": gid,
                "rev": rev,
                "priority": priority,
                "class": classification,
                "action": "alert"
            }

        except Exception as e:
            print(f"Error parsing alert_fast: {e}")
            return None

    def parse_unified2(self, data: bytes) -> Optional[Dict]:
        """Parse unified2 binary format (simplified)"""
        # Unified2 parsing is complex and typically requires a library
        # This is a placeholder for full implementation
        return None

    def get_new_alerts(self, file_name: str) -> List[Dict]:
        """Get new alerts from a log file since last read"""
        alerts = []
        file_path = self.log_path / file_name

        if not file_path.exists():
            return alerts

        current_size = file_path.stat().st_size
        last_pos = self.last_position.get(file_name, 0)

        if current_size < last_pos:
            # File was rotated
            last_pos = 0

        if current_size == last_pos:
            return alerts

        try:
            with open(file_path, "r") as f:
                f.seek(last_pos)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    # Try JSON first, then fast format
                    alert = self.parse_alert_json(line)
                    if not alert:
                        alert = self.parse_alert_fast(line)

                    if alert:
                        alerts.append(alert)

                self.last_position[file_name] = f.tell()

        except Exception as e:
            print(f"Error reading {file_path}: {e}")

        return alerts

    def categorize_alert(self, alert: Dict) -> str:
        """Categorize alert based on message and SID"""
        msg = alert.get("msg", "").lower()
        sid = int(alert.get("sid", 0))

        # Categorize by SID range
        if 1000001 <= sid <= 1000007:
            return "ICMP Activity"
        elif 1000010 <= sid <= 1000017:
            return "DoS Attack"
        elif 1000020 <= sid <= 1000025:
            return "Brute Force"
        elif 1000030 <= sid <= 1000039:
            return "Scanning"

        # Categorize by message content
        if "scan" in msg or "nmap" in msg:
            return "Scanning"
        elif "flood" in msg or "dos" in msg or "slowloris" in msg:
            return "DoS Attack"
        elif "ssh" in msg or "brute" in msg:
            return "Brute Force"
        elif "icmp" in msg or "ping" in msg:
            return "ICMP Activity"
        elif "land" in msg or "xmas" in msg or "null" in msg:
            return "Suspicious Packet"

        return "Other"

    def get_severity_level(self, priority: int) -> str:
        """Get severity level based on priority"""
        if priority == 1:
            return "critical"
        elif priority == 2:
            return "high"
        elif priority == 3:
            return "medium"
        else:
            return "low"
