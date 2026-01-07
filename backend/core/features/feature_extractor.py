"""
Feature Engineering Module
Transforms raw security events into ML-ready features
"""
import numpy as np
from typing import Dict, List, Any, Optional
from collections import defaultdict
from datetime import datetime, timedelta
import math


class FeatureExtractor:
    """
    Extracts features from security events for ML models
    Covers network, behavioral, and temporal features
    """
    
    def __init__(self, window_size: int = 300):
        self.window_size = window_size  # 5 minutes default
        self.baselines = {}
        self.event_history = defaultdict(list)
    
    def extract_all_features(self, event: Dict, context: Dict = None) -> Dict:
        """Extract all feature types from an event"""
        features = {}
        features.update(self.extract_network_features(event))
        features.update(self.extract_behavioral_features(event, context))
        features.update(self.extract_temporal_features(event))
        features.update(self.extract_identity_features(event))
        return features
    
    def extract_network_features(self, event: Dict) -> Dict:
        """Extract network-level features"""
        features = {
            "has_source_ip": 1 if event.get("source_ip") else 0,
            "has_destination_ip": 1 if event.get("destination_ip") else 0,
            "source_port": event.get("source_port", 0),
            "destination_port": event.get("destination_port", 0),
            "is_privileged_port": 1 if event.get("destination_port", 0) < 1024 else 0,
            "is_common_port": self._is_common_port(event.get("destination_port", 0)),
            "protocol_tcp": 1 if event.get("protocol", "").upper() == "TCP" else 0,
            "protocol_udp": 1 if event.get("protocol", "").upper() == "UDP" else 0,
            "bytes_in": event.get("metadata", {}).get("bytes_in", 0),
            "bytes_out": event.get("metadata", {}).get("bytes_out", 0),
            "packet_count": event.get("metadata", {}).get("packets", 0),
        }
        
        # Calculate byte ratio
        bytes_in = features["bytes_in"]
        bytes_out = features["bytes_out"]
        if bytes_in + bytes_out > 0:
            features["byte_ratio"] = bytes_out / (bytes_in + bytes_out)
        else:
            features["byte_ratio"] = 0.5
        
        return features
    
    def extract_behavioral_features(self, event: Dict, context: Dict = None) -> Dict:
        """Extract behavioral features based on entity activity"""
        entity_id = event.get("user_id") or event.get("source_ip") or "unknown"
        features = {
            "entity_event_count_1h": 0,
            "entity_unique_destinations": 0,
            "deviation_from_baseline": 0.0,
            "new_behavior": 0,
            "rare_event_type": 0,
        }
        
        # Get event history for entity
        history = self.event_history.get(entity_id, [])
        now = datetime.utcnow()
        one_hour_ago = now - timedelta(hours=1)
        
        # Count events in last hour
        recent_events = [e for e in history if e.get("timestamp", now) > one_hour_ago]
        features["entity_event_count_1h"] = len(recent_events)
        
        # Unique destinations
        destinations = set(e.get("destination_ip") for e in recent_events if e.get("destination_ip"))
        features["entity_unique_destinations"] = len(destinations)
        
        # Check baseline deviation
        if entity_id in self.baselines:
            baseline = self.baselines[entity_id]
            current_rate = len(recent_events)
            baseline_rate = baseline.get("avg_hourly_events", 1)
            if baseline_rate > 0:
                features["deviation_from_baseline"] = abs(current_rate - baseline_rate) / baseline_rate
        
        return features
    
    def extract_temporal_features(self, event: Dict) -> Dict:
        """Extract time-based features"""
        timestamp = event.get("timestamp", datetime.utcnow())
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        
        features = {
            "hour_of_day": timestamp.hour,
            "day_of_week": timestamp.weekday(),
            "is_weekend": 1 if timestamp.weekday() >= 5 else 0,
            "is_business_hours": 1 if 9 <= timestamp.hour <= 17 else 0,
            "is_night": 1 if timestamp.hour < 6 or timestamp.hour > 22 else 0,
        }
        
        # Normalize hour to sine/cosine for cyclical nature
        hour_rad = (timestamp.hour / 24) * 2 * math.pi
        features["hour_sin"] = math.sin(hour_rad)
        features["hour_cos"] = math.cos(hour_rad)
        
        return features
    
    def extract_identity_features(self, event: Dict) -> Dict:
        """Extract identity/authentication features"""
        metadata = event.get("metadata", {})
        
        features = {
            "login_success": 1 if metadata.get("success") else 0,
            "login_failed": 1 if metadata.get("success") is False else 0,
            "mfa_used": 1 if metadata.get("mfa_used") else 0,
            "new_location": 0,
            "new_device": 0,
        }
        
        return features
    
    def update_baseline(self, entity_id: str, events: List[Dict]):
        """Update baseline behavior for an entity"""
        if not events:
            return
        
        self.baselines[entity_id] = {
            "avg_hourly_events": len(events) / 24,
            "common_destinations": self._get_common_values(events, "destination_ip"),
            "common_ports": self._get_common_values(events, "destination_port"),
            "active_hours": self._get_active_hours(events),
            "updated_at": datetime.utcnow()
        }
    
    def add_to_history(self, entity_id: str, event: Dict):
        """Add event to entity history"""
        self.event_history[entity_id].append(event)
        # Keep only last 1000 events per entity
        if len(self.event_history[entity_id]) > 1000:
            self.event_history[entity_id] = self.event_history[entity_id][-500:]
    
    def _is_common_port(self, port: int) -> int:
        common_ports = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 5432, 8080}
        return 1 if port in common_ports else 0
    
    def _get_common_values(self, events: List[Dict], field: str, top_n: int = 10) -> List:
        counts = defaultdict(int)
        for e in events:
            val = e.get(field)
            if val:
                counts[val] += 1
        sorted_vals = sorted(counts.items(), key=lambda x: x[1], reverse=True)
        return [v[0] for v in sorted_vals[:top_n]]
    
    def _get_active_hours(self, events: List[Dict]) -> List[int]:
        hour_counts = defaultdict(int)
        for e in events:
            ts = e.get("timestamp")
            if isinstance(ts, datetime):
                hour_counts[ts.hour] += 1
        avg = sum(hour_counts.values()) / 24 if hour_counts else 0
        return [h for h, c in hour_counts.items() if c > avg * 0.5]


class SlidingWindowAggregator:
    """
    Aggregates events in sliding windows for trend detection
    """
    
    def __init__(self, window_sizes: List[int] = None):
        self.window_sizes = window_sizes or [60, 300, 900, 3600]  # 1m, 5m, 15m, 1h
        self.event_buffers = {ws: [] for ws in self.window_sizes}
    
    def add_event(self, event: Dict):
        """Add event to all window buffers"""
        timestamp = event.get("timestamp", datetime.utcnow())
        for ws in self.window_sizes:
            self.event_buffers[ws].append({"event": event, "timestamp": timestamp})
            self._cleanup_buffer(ws)
    
    def get_window_stats(self, window_size: int) -> Dict:
        """Get statistics for a specific window"""
        self._cleanup_buffer(window_size)
        events = self.event_buffers.get(window_size, [])
        
        if not events:
            return {"count": 0, "rate": 0}
        
        return {
            "count": len(events),
            "rate": len(events) / (window_size / 60),  # events per minute
            "unique_sources": len(set(e["event"].get("source_ip") for e in events)),
            "unique_destinations": len(set(e["event"].get("destination_ip") for e in events))
        }
    
    def _cleanup_buffer(self, window_size: int):
        """Remove old events from buffer"""
        cutoff = datetime.utcnow() - timedelta(seconds=window_size)
        self.event_buffers[window_size] = [
            e for e in self.event_buffers[window_size]
            if e["timestamp"] > cutoff
        ]
