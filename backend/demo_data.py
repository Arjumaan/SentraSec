"""
Demo Data Generator
Generates simulated security events and threats for demonstration
"""
import random
import uuid
from datetime import datetime, timedelta
from typing import List, Dict
import json


class DemoDataGenerator:
    """
    Generates realistic security event data for demonstration
    """
    
    def __init__(self):
        self.internal_ips = [f"192.168.1.{i}" for i in range(1, 255)]
        self.external_ips = [f"185.220.101.{i}" for i in range(1, 50)]
        self.usernames = ["admin", "john.doe", "jane.smith", "dev.user", "service_account", "backup_admin"]
        self.hostnames = [f"workstation-{i}" for i in range(1, 20)] + \
                        [f"server-{i}" for i in range(1, 10)] + \
                        ["dc-01", "mail-server", "file-server", "web-server"]
        self.protocols = ["TCP", "UDP", "ICMP"]
        self.common_ports = [22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 8080]
        self.suspicious_ports = [4444, 5555, 6666, 1337, 31337, 12345, 54321]
        
        # Threat scenarios
        self.threat_scenarios = [
            self._generate_port_scan,
            self._generate_brute_force,
            self._generate_c2_beaconing,
            self._generate_lateral_movement,
            self._generate_data_exfiltration,
            self._generate_malware_activity,
            self._generate_privilege_escalation
        ]
    
    def generate_normal_event(self) -> Dict:
        """Generate a normal security event"""
        event_types = [
            ("network", "connection", self._gen_network_event),
            ("endpoint", "process_start", self._gen_process_event),
            ("identity", "login_success", self._gen_login_event),
            ("network", "dns_query", self._gen_dns_event)
        ]
        
        source_type, event_type, generator = random.choice(event_types)
        event = generator()
        event["event_id"] = str(uuid.uuid4())[:16]
        event["timestamp"] = datetime.utcnow().isoformat()
        event["source_type"] = source_type
        event["event_type"] = event_type
        
        return event
    
    def generate_threat_event(self) -> Dict:
        """Generate a threatening security event"""
        scenario = random.choice(self.threat_scenarios)
        return scenario()
    
    def generate_event_batch(self, count: int, threat_ratio: float = 0.1) -> List[Dict]:
        """Generate a batch of events with some threats"""
        events = []
        threat_count = int(count * threat_ratio)
        
        for i in range(count):
            if i < threat_count:
                events.append(self.generate_threat_event())
            else:
                events.append(self.generate_normal_event())
        
        random.shuffle(events)
        return events
    
    def _gen_network_event(self) -> Dict:
        """Generate normal network event"""
        return {
            "source_ip": random.choice(self.internal_ips),
            "destination_ip": random.choice(self.internal_ips + self.external_ips[:10]),
            "source_port": random.randint(49152, 65535),
            "destination_port": random.choice(self.common_ports),
            "protocol": random.choice(["TCP", "UDP"]),
            "metadata": {
                "bytes_in": random.randint(100, 10000),
                "bytes_out": random.randint(100, 10000),
                "packets": random.randint(5, 100),
                "duration": random.randint(1, 300)
            }
        }
    
    def _gen_process_event(self) -> Dict:
        """Generate normal process event"""
        processes = ["chrome.exe", "outlook.exe", "explorer.exe", "notepad.exe", "code.exe"]
        return {
            "hostname": random.choice(self.hostnames),
            "user_id": random.choice(self.usernames),
            "process_name": random.choice(processes),
            "metadata": {
                "pid": random.randint(1000, 65535),
                "parent_pid": random.randint(100, 999),
                "command_line": f"C:\\Program Files\\{random.choice(processes)}"
            }
        }
    
    def _gen_login_event(self) -> Dict:
        """Generate normal login event"""
        return {
            "source_ip": random.choice(self.internal_ips),
            "user_id": random.choice(self.usernames),
            "hostname": random.choice(self.hostnames),
            "metadata": {
                "success": True,
                "auth_method": random.choice(["password", "kerberos", "certificate"]),
                "mfa_used": random.choice([True, False])
            }
        }
    
    def _gen_dns_event(self) -> Dict:
        """Generate normal DNS event"""
        domains = ["google.com", "microsoft.com", "office365.com", "github.com"]
        return {
            "source_ip": random.choice(self.internal_ips),
            "destination_ip": "8.8.8.8",
            "destination_port": 53,
            "protocol": "UDP",
            "metadata": {
                "query": random.choice(domains),
                "query_type": "A"
            }
        }
    
    def _generate_port_scan(self) -> Dict:
        """Generate port scan threat"""
        source = random.choice(self.external_ips)
        target = random.choice(self.internal_ips)
        
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "network",
            "event_type": "port_scan",
            "source_ip": source,
            "destination_ip": target,
            "destination_port": random.choice(self.suspicious_ports),
            "protocol": "TCP",
            "metadata": {
                "scan_type": random.choice(["syn", "connect", "fin"]),
                "ports_scanned": random.randint(100, 1000),
                "duration": random.randint(10, 60)
            }
        }
    
    def _generate_brute_force(self) -> Dict:
        """Generate brute force attack event"""
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "identity",
            "event_type": "failed_login",
            "source_ip": random.choice(self.external_ips),
            "user_id": random.choice(self.usernames),
            "hostname": random.choice(self.hostnames),
            "metadata": {
                "success": False,
                "failure_reason": "invalid_credentials",
                "attempt_count": random.randint(10, 100),
                "auth_method": "password"
            }
        }
    
    def _generate_c2_beaconing(self) -> Dict:
        """Generate C2 beaconing event"""
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "network",
            "event_type": "outbound_connection",
            "source_ip": random.choice(self.internal_ips),
            "destination_ip": random.choice(self.external_ips),
            "destination_port": random.choice([80, 443, 8080, 8443]),
            "protocol": "TCP",
            "hostname": random.choice(self.hostnames),
            "metadata": {
                "periodic": True,
                "interval_seconds": random.randint(60, 300),
                "bytes_out": random.randint(100, 500),
                "user_agent": "Mozilla/5.0"
            }
        }
    
    def _generate_lateral_movement(self) -> Dict:
        """Generate lateral movement event"""
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "identity",
            "event_type": "remote_login",
            "source_ip": random.choice(self.internal_ips),
            "destination_ip": random.choice(self.internal_ips),
            "user_id": random.choice(["admin", "service_account"]),
            "hostname": random.choice(self.hostnames),
            "metadata": {
                "login_type": random.choice(["rdp", "ssh", "psexec", "wmi"]),
                "unusual_time": True,
                "first_seen_combination": True
            }
        }
    
    def _generate_data_exfiltration(self) -> Dict:
        """Generate data exfiltration event"""
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "network",
            "event_type": "large_transfer",
            "source_ip": random.choice(self.internal_ips),
            "destination_ip": random.choice(self.external_ips),
            "destination_port": 443,
            "protocol": "TCP",
            "hostname": random.choice(self.hostnames),
            "metadata": {
                "bytes_out": random.randint(100000000, 1000000000),
                "duration": random.randint(300, 3600),
                "destination_unknown": True
            }
        }
    
    def _generate_malware_activity(self) -> Dict:
        """Generate malware activity event"""
        suspicious_processes = ["mimikatz.exe", "procdump.exe", "nc.exe", "powershell.exe"]
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "endpoint",
            "event_type": "suspicious_process",
            "hostname": random.choice(self.hostnames),
            "user_id": random.choice(self.usernames),
            "process_name": random.choice(suspicious_processes),
            "metadata": {
                "pid": random.randint(1000, 65535),
                "parent_process": "cmd.exe",
                "command_line": f"C:\\Temp\\{random.choice(suspicious_processes)} -args",
                "suspicious_path": True
            }
        }
    
    def _generate_privilege_escalation(self) -> Dict:
        """Generate privilege escalation event"""
        return {
            "event_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow().isoformat(),
            "source_type": "endpoint",
            "event_type": "privilege_change",
            "hostname": random.choice(self.hostnames),
            "user_id": random.choice(["dev.user", "jane.smith"]),
            "metadata": {
                "old_privilege": "user",
                "new_privilege": "administrator",
                "method": random.choice(["token_manipulation", "uac_bypass", "exploit"]),
                "unexpected": True
            }
        }


# Sample data for initial dashboard
def generate_sample_threats(count: int = 20) -> List[Dict]:
    """Generate sample threats for dashboard demo"""
    generator = DemoDataGenerator()
    threats = []
    
    severities = ["info", "low", "medium", "high", "critical"]
    categories = ["network", "endpoint", "identity", "apt"]
    statuses = ["active", "investigating", "contained", "resolved"]
    threat_types = [
        "port_scan", "brute_force", "c2_beaconing", "lateral_movement",
        "data_exfiltration", "malware_activity", "privilege_escalation",
        "behavioral_anomaly", "suspicious_login", "dns_tunneling"
    ]
    
    for i in range(count):
        # Spread timestamps over last 24 hours
        hours_ago = random.randint(0, 23)
        minutes_ago = random.randint(0, 59)
        timestamp = datetime.utcnow() - timedelta(hours=hours_ago, minutes=minutes_ago)
        
        threats.append({
            "threat_id": str(uuid.uuid4())[:16],
            "timestamp": timestamp.isoformat(),
            "threat_type": random.choice(threat_types),
            "category": random.choice(categories),
            "severity": random.choice(severities),
            "confidence_score": round(random.uniform(0.5, 1.0), 2),
            "risk_score": round(random.uniform(0.3, 1.0), 2),
            "status": random.choice(statuses),
            "source_ip": f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
            "destination_ip": f"192.168.1.{random.randint(1, 254)}",
            "detection_method": random.choice(["signature", "supervised_ml", "anomaly_detection", "ueba"]),
            "explanation": {
                "summary": f"Detected {random.choice(threat_types)} activity",
                "reasons": ["Unusual traffic pattern", "Known malicious indicator"]
            }
        })
    
    return sorted(threats, key=lambda x: x["timestamp"], reverse=True)


def generate_sample_alerts(threats: List[Dict]) -> List[Dict]:
    """Generate sample alerts from threats"""
    alerts = []
    
    for threat in threats[:15]:  # Create alerts for most recent threats
        alerts.append({
            "alert_id": str(uuid.uuid4())[:16],
            "threat_id": threat["threat_id"],
            "timestamp": threat["timestamp"],
            "title": f"{threat['threat_type'].replace('_', ' ').title()} Detected",
            "description": f"Severity: {threat['severity']} | Confidence: {threat['confidence_score']}",
            "severity": threat["severity"],
            "status": random.choice(["new", "acknowledged", "in_progress"]),
            "assigned_to": random.choice([None, "analyst1", "analyst2", "soc_lead"])
        })
    
    return alerts


if __name__ == "__main__":
    generator = DemoDataGenerator()
    
    print("Generating sample events...")
    events = generator.generate_event_batch(100, threat_ratio=0.2)
    
    print(f"Generated {len(events)} events")
    print(f"Threat events: {len([e for e in events if 'suspicious' in e.get('event_type', '') or 'failed' in e.get('event_type', '')])}")
    
    # Save sample data
    with open("data/sample/events.json", "w") as f:
        json.dump(events, f, indent=2, default=str)
    
    threats = generate_sample_threats(20)
    with open("data/sample/threats.json", "w") as f:
        json.dump(threats, f, indent=2)
    
    alerts = generate_sample_alerts(threats)
    with open("data/sample/alerts.json", "w") as f:
        json.dump(alerts, f, indent=2)
    
    print("Sample data saved to data/sample/")
