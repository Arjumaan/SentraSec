"""
WebSocket Handler for Real-time Updates
"""
from fastapi import WebSocket, WebSocketDisconnect
from typing import List, Dict, Set
import asyncio
import json
from datetime import datetime


class ConnectionManager:
    """
    Manages WebSocket connections for real-time updates
    """
    
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {
            "alerts": [],
            "threats": [],
            "events": [],
            "dashboard": []
        }
        self.client_subscriptions: Dict[WebSocket, Set[str]] = {}
    
    async def connect(self, websocket: WebSocket, channel: str = "dashboard"):
        """Accept new WebSocket connection"""
        await websocket.accept()
        
        if channel not in self.active_connections:
            self.active_connections[channel] = []
        
        self.active_connections[channel].append(websocket)
        
        if websocket not in self.client_subscriptions:
            self.client_subscriptions[websocket] = set()
        self.client_subscriptions[websocket].add(channel)
        
        # Send welcome message
        await websocket.send_json({
            "type": "connection",
            "status": "connected",
            "channel": channel,
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def disconnect(self, websocket: WebSocket):
        """Handle WebSocket disconnection"""
        for channel in self.active_connections:
            if websocket in self.active_connections[channel]:
                self.active_connections[channel].remove(websocket)
        
        if websocket in self.client_subscriptions:
            del self.client_subscriptions[websocket]
    
    async def subscribe(self, websocket: WebSocket, channel: str):
        """Subscribe client to a channel"""
        if channel not in self.active_connections:
            self.active_connections[channel] = []
        
        if websocket not in self.active_connections[channel]:
            self.active_connections[channel].append(websocket)
        
        if websocket not in self.client_subscriptions:
            self.client_subscriptions[websocket] = set()
        self.client_subscriptions[websocket].add(channel)
    
    async def unsubscribe(self, websocket: WebSocket, channel: str):
        """Unsubscribe client from a channel"""
        if channel in self.active_connections:
            if websocket in self.active_connections[channel]:
                self.active_connections[channel].remove(websocket)
        
        if websocket in self.client_subscriptions:
            self.client_subscriptions[websocket].discard(channel)
    
    async def broadcast(self, channel: str, message: Dict):
        """Broadcast message to all clients in a channel"""
        if channel not in self.active_connections:
            return
        
        message["timestamp"] = datetime.utcnow().isoformat()
        disconnected = []
        
        for connection in self.active_connections[channel]:
            try:
                await connection.send_json(message)
            except:
                disconnected.append(connection)
        
        # Clean up disconnected clients
        for conn in disconnected:
            self.disconnect(conn)
    
    async def send_personal(self, websocket: WebSocket, message: Dict):
        """Send message to specific client"""
        message["timestamp"] = datetime.utcnow().isoformat()
        try:
            await websocket.send_json(message)
        except:
            self.disconnect(websocket)
    
    def get_connection_count(self, channel: str = None) -> int:
        """Get number of active connections"""
        if channel:
            return len(self.active_connections.get(channel, []))
        return sum(len(conns) for conns in self.active_connections.values())


# Global connection manager
manager = ConnectionManager()


async def alert_handler(alert):
    """Handler for new alerts - broadcasts to WebSocket clients"""
    await manager.broadcast("alerts", {
        "type": "new_alert",
        "alert": {
            "alert_id": alert.alert_id,
            "title": alert.title,
            "severity": alert.severity.value,
            "status": alert.status.value,
            "timestamp": alert.timestamp.isoformat()
        }
    })
    
    # Also broadcast to dashboard
    await manager.broadcast("dashboard", {
        "type": "alert_update",
        "alert_count_change": 1,
        "severity": alert.severity.value
    })


async def threat_handler(threat: Dict):
    """Handler for new threats - broadcasts to WebSocket clients"""
    await manager.broadcast("threats", {
        "type": "new_threat",
        "threat": {
            "threat_id": threat.get("threat_id"),
            "threat_type": threat.get("threat_type"),
            "severity": threat.get("severity"),
            "confidence": threat.get("confidence"),
            "source_ip": threat.get("source_ip")
        }
    })


async def event_handler(event: Dict):
    """Handler for new events - broadcasts to WebSocket clients"""
    await manager.broadcast("events", {
        "type": "new_event",
        "event": {
            "event_id": event.get("event_id"),
            "event_type": event.get("event_type"),
            "source_type": event.get("source_type"),
            "source_ip": event.get("source_ip")
        }
    })


async def websocket_endpoint(websocket: WebSocket, channel: str = "dashboard"):
    """Main WebSocket endpoint handler"""
    await manager.connect(websocket, channel)
    
    try:
        while True:
            # Receive messages from client
            data = await websocket.receive_text()
            
            try:
                message = json.loads(data)
                action = message.get("action")
                
                if action == "subscribe":
                    new_channel = message.get("channel")
                    if new_channel:
                        await manager.subscribe(websocket, new_channel)
                        await manager.send_personal(websocket, {
                            "type": "subscribed",
                            "channel": new_channel
                        })
                
                elif action == "unsubscribe":
                    old_channel = message.get("channel")
                    if old_channel:
                        await manager.unsubscribe(websocket, old_channel)
                        await manager.send_personal(websocket, {
                            "type": "unsubscribed",
                            "channel": old_channel
                        })
                
                elif action == "ping":
                    await manager.send_personal(websocket, {
                        "type": "pong"
                    })
                
            except json.JSONDecodeError:
                await manager.send_personal(websocket, {
                    "type": "error",
                    "message": "Invalid JSON"
                })
                
    except WebSocketDisconnect:
        manager.disconnect(websocket)
