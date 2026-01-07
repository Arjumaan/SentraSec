"""
Data Collection and Ingestion Module
Handles ingestion from multiple security data sources
"""
import asyncio
import json
import uuid
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
import hashlib
import re


@dataclass
class SecurityEvent:
    """Standardized security event structure"""
    event_id: str
    timestamp: datetime
    source_type: str
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    user_id: Optional[str] = None
    hostname: Optional[str] = None
    process_name: Optional[str] = None
    raw_data: Optional[Dict] = None
    metadata: Optional[Dict] = None
    
    def to_dict(self) -> Dict:
        return asdict(self)


class DataCollector:
    """Central data collection hub for security telemetry"""
    
    def __init__(self):
        self.collectors = {}
        self.event_queue = asyncio.Queue()
        self.is_running = False
        self.stats = {"total_events": 0, "events_per_source": {}, "errors": 0}
    
    def register_collector(self, name: str, collector):
        self.collectors[name] = collector
        self.stats["events_per_source"][name] = 0
    
    async def start(self):
        self.is_running = True
        tasks = [asyncio.create_task(c.collect(self.event_queue)) for c in self.collectors.values()]
        await asyncio.gather(*tasks)
    
    async def stop(self):
        self.is_running = False
        for collector in self.collectors.values():
            await collector.stop()
    
    async def get_event(self) -> SecurityEvent:
        return await self.event_queue.get()


class NetworkTelemetryCollector:
    """Collects network-level security telemetry"""
    
    def __init__(self):
        self.is_running = False
        
    async def collect(self, queue: asyncio.Queue):
        self.is_running = True
        while self.is_running:
            await asyncio.sleep(1)
    
    async def stop(self):
        self.is_running = False
    
    def parse_netflow(self, raw_data: Dict) -> SecurityEvent:
        return SecurityEvent(
            event_id=self._generate_event_id(raw_data),
            timestamp=datetime.utcnow(),
            source_type="network",
            event_type="netflow",
            source_ip=raw_data.get("src_ip"),
            destination_ip=raw_data.get("dst_ip"),
            source_port=raw_data.get("src_port"),
            destination_port=raw_data.get("dst_port"),
            protocol=raw_data.get("protocol"),
            raw_data=raw_data
        )
    
    def _generate_event_id(self, data: Dict) -> str:
        content = json.dumps(data, sort_keys=True) + str(datetime.utcnow().timestamp())
        return hashlib.sha256(content.encode()).hexdigest()[:32]


class EndpointTelemetryCollector:
    """Collects endpoint/host security telemetry"""
    
    def __init__(self):
        self.is_running = False
    
    async def collect(self, queue: asyncio.Queue):
        self.is_running = True
        while self.is_running:
            await asyncio.sleep(1)
    
    async def stop(self):
        self.is_running = False


class IdentityTelemetryCollector:
    """Collects authentication and identity telemetry"""
    
    def __init__(self):
        self.is_running = False
    
    async def collect(self, queue: asyncio.Queue):
        self.is_running = True
        while self.is_running:
            await asyncio.sleep(1)
    
    async def stop(self):
        self.is_running = False


class ThreatIntelCollector:
    """Collects external threat intelligence feeds"""
    
    def __init__(self):
        self.is_running = False
        self.indicators = {
            "malicious_ips": set(),
            "malicious_domains": set(),
            "malicious_hashes": set()
        }
    
    async def collect(self, queue: asyncio.Queue):
        self.is_running = True
        while self.is_running:
            await self.update_threat_intel()
            await asyncio.sleep(3600)
    
    async def stop(self):
        self.is_running = False
    
    async def update_threat_intel(self):
        # Demo indicators
        self.indicators["malicious_ips"].update([
            "185.220.101.1", "185.220.101.2", "185.220.101.3"
        ])
    
    def check_indicator(self, indicator_type: str, value: str) -> bool:
        if indicator_type == "ip":
            return value in self.indicators["malicious_ips"]
        return False


class EventNormalizer:
    """Normalizes events from different sources"""
    
    def __init__(self):
        self.seen_events = set()
    
    def normalize(self, event: SecurityEvent) -> SecurityEvent:
        if event.event_id in self.seen_events:
            return None
        self.seen_events.add(event.event_id)
        if len(self.seen_events) > 10000:
            self.seen_events = set(list(self.seen_events)[-5000:])
        return event
