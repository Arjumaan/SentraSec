"""
Alerting and Response Module
Handles alert generation, routing, and automated responses
"""
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import asyncio
import uuid


class AlertSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


@dataclass
class Alert:
    """Security alert structure"""
    alert_id: str
    threat_id: str
    timestamp: datetime
    title: str
    description: str
    severity: AlertSeverity
    status: AlertStatus = AlertStatus.NEW
    source: str = ""
    affected_assets: List[str] = field(default_factory=list)
    recommended_actions: List[Dict] = field(default_factory=list)
    metadata: Dict = field(default_factory=dict)
    assigned_to: Optional[str] = None
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[datetime] = None


class AlertManager:
    """
    Manages alert lifecycle and routing
    """
    
    def __init__(self):
        self.alerts: Dict[str, Alert] = {}
        self.alert_handlers: List[Callable] = []
        self.suppression_rules: List[Dict] = []
        self.dedup_window = 300  # 5 minutes
        self.recent_alerts: Dict[str, datetime] = {}
    
    def create_alert(self, risk_assessment, detection_result: Dict) -> Optional[Alert]:
        """Create alert from risk assessment"""
        # Check suppression rules
        if self._should_suppress(detection_result):
            return None
        
        # Check for duplicates
        dedup_key = self._get_dedup_key(detection_result)
        if self._is_duplicate(dedup_key):
            return None
        
        # Create alert
        alert = Alert(
            alert_id=str(uuid.uuid4())[:16],
            threat_id=risk_assessment.threat_id,
            timestamp=datetime.utcnow(),
            title=self._generate_title(detection_result),
            description=self._generate_description(risk_assessment, detection_result),
            severity=AlertSeverity(risk_assessment.severity),
            source=detection_result.get("detection_method", "unknown"),
            affected_assets=risk_assessment.affected_assets,
            recommended_actions=risk_assessment.recommended_actions,
            metadata={
                "risk_score": risk_assessment.risk_score,
                "confidence": risk_assessment.confidence_score,
                "explanation": risk_assessment.explanation
            }
        )
        
        # Store alert
        self.alerts[alert.alert_id] = alert
        self.recent_alerts[dedup_key] = datetime.utcnow()
        
        # Notify handlers
        for handler in self.alert_handlers:
            asyncio.create_task(handler(alert))
        
        return alert
    
    def acknowledge_alert(self, alert_id: str, user_id: str) -> bool:
        """Acknowledge an alert"""
        alert = self.alerts.get(alert_id)
        if alert:
            alert.status = AlertStatus.ACKNOWLEDGED
            alert.acknowledged_by = user_id
            alert.acknowledged_at = datetime.utcnow()
            return True
        return False
    
    def update_status(self, alert_id: str, status: AlertStatus, user_id: str = None) -> bool:
        """Update alert status"""
        alert = self.alerts.get(alert_id)
        if alert:
            alert.status = status
            if user_id:
                alert.metadata["last_updated_by"] = user_id
            alert.metadata["last_updated_at"] = datetime.utcnow().isoformat()
            return True
        return False
    
    def assign_alert(self, alert_id: str, user_id: str) -> bool:
        """Assign alert to analyst"""
        alert = self.alerts.get(alert_id)
        if alert:
            alert.assigned_to = user_id
            return True
        return False
    
    def get_alerts(self, status: AlertStatus = None, severity: AlertSeverity = None,
                   limit: int = 100) -> List[Alert]:
        """Get alerts with optional filters"""
        alerts = list(self.alerts.values())
        
        if status:
            alerts = [a for a in alerts if a.status == status]
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        
        # Sort by timestamp descending
        alerts.sort(key=lambda x: x.timestamp, reverse=True)
        
        return alerts[:limit]
    
    def add_handler(self, handler: Callable):
        """Add alert handler callback"""
        self.alert_handlers.append(handler)
    
    def add_suppression_rule(self, rule: Dict):
        """Add alert suppression rule"""
        self.suppression_rules.append(rule)
    
    def _should_suppress(self, detection: Dict) -> bool:
        """Check if alert should be suppressed"""
        for rule in self.suppression_rules:
            if self._matches_rule(detection, rule):
                return True
        return False
    
    def _matches_rule(self, detection: Dict, rule: Dict) -> bool:
        """Check if detection matches suppression rule"""
        for key, value in rule.get("conditions", {}).items():
            if detection.get(key) != value:
                return False
        return True
    
    def _get_dedup_key(self, detection: Dict) -> str:
        """Generate deduplication key"""
        parts = [
            detection.get("threat_type", ""),
            detection.get("source_ip", ""),
            detection.get("destination_ip", ""),
            detection.get("user_id", "")
        ]
        return ":".join(filter(None, parts))
    
    def _is_duplicate(self, dedup_key: str) -> bool:
        """Check if alert is duplicate within window"""
        if not dedup_key:
            return False
        last_seen = self.recent_alerts.get(dedup_key)
        if last_seen:
            elapsed = (datetime.utcnow() - last_seen).total_seconds()
            return elapsed < self.dedup_window
        return False
    
    def _generate_title(self, detection: Dict) -> str:
        """Generate alert title"""
        threat_type = detection.get("threat_type", "Unknown Threat")
        source = detection.get("source_ip", "Unknown Source")
        return f"{threat_type.replace('_', ' ').title()} detected from {source}"
    
    def _generate_description(self, risk_assessment, detection: Dict) -> str:
        """Generate alert description"""
        parts = [
            f"Threat Type: {detection.get('threat_type', 'Unknown')}",
            f"Risk Score: {risk_assessment.risk_score:.2f}",
            f"Confidence: {risk_assessment.confidence_score:.2f}",
            f"Detection Method: {detection.get('detection_method', 'Unknown')}",
        ]
        
        if risk_assessment.explanation.get("key_factors"):
            parts.append(f"Key Factors: {', '.join(risk_assessment.explanation['key_factors'][:3])}")
        
        return " | ".join(parts)


class ResponseEngine:
    """
    Handles automated response actions
    """
    
    def __init__(self, auto_response_enabled: bool = False):
        self.auto_response_enabled = auto_response_enabled
        self.action_handlers: Dict[str, Callable] = {}
        self.action_log: List[Dict] = []
        self.gated_actions = {"block_ip", "disable_account", "quarantine", "firewall_rule"}
    
    def register_action(self, action_type: str, handler: Callable):
        """Register action handler"""
        self.action_handlers[action_type] = handler
    
    async def execute_action(self, action: Dict, alert: Alert, 
                            user_approval: bool = False) -> Dict:
        """Execute response action"""
        action_type = action.get("action")
        
        # Check if action requires approval
        if action_type in self.gated_actions and not user_approval:
            if not self.auto_response_enabled:
                return {
                    "status": "pending_approval",
                    "action": action_type,
                    "message": "Action requires user approval"
                }
        
        # Get handler
        handler = self.action_handlers.get(action_type)
        if not handler:
            return {
                "status": "error",
                "action": action_type,
                "message": f"No handler for action: {action_type}"
            }
        
        # Execute action
        try:
            result = await handler(alert, action)
            self._log_action(action_type, alert.alert_id, "success", result)
            return {
                "status": "success",
                "action": action_type,
                "result": result
            }
        except Exception as e:
            self._log_action(action_type, alert.alert_id, "error", str(e))
            return {
                "status": "error",
                "action": action_type,
                "message": str(e)
            }
    
    async def execute_recommended_actions(self, alert: Alert, 
                                         auto_only: bool = True) -> List[Dict]:
        """Execute all recommended actions for an alert"""
        results = []
        
        for action in alert.recommended_actions:
            if auto_only and not action.get("automated"):
                continue
            
            result = await self.execute_action(action, alert)
            results.append(result)
        
        return results
    
    def get_action_log(self, alert_id: str = None, limit: int = 100) -> List[Dict]:
        """Get action execution log"""
        logs = self.action_log
        if alert_id:
            logs = [l for l in logs if l.get("alert_id") == alert_id]
        return logs[-limit:]
    
    def _log_action(self, action_type: str, alert_id: str, 
                   status: str, details: any):
        """Log action execution"""
        self.action_log.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action": action_type,
            "alert_id": alert_id,
            "status": status,
            "details": details
        })


# Default action handlers
async def handle_alert_notification(alert: Alert, action: Dict) -> Dict:
    """Send alert notification"""
    return {"notified": True, "channels": ["dashboard", "email"]}


async def handle_create_ticket(alert: Alert, action: Dict) -> Dict:
    """Create incident ticket"""
    ticket_id = f"INC-{alert.alert_id[:8].upper()}"
    return {"ticket_id": ticket_id, "status": "created"}


async def handle_block_ip(alert: Alert, action: Dict) -> Dict:
    """Block IP address"""
    ip = None
    for asset in alert.affected_assets:
        if asset.startswith("ip:"):
            ip = asset[3:]
            break
    if ip:
        return {"ip": ip, "status": "blocked", "expiry": "24h"}
    return {"status": "no_ip_found"}


async def handle_quarantine(alert: Alert, action: Dict) -> Dict:
    """Quarantine endpoint"""
    return {"status": "quarantine_initiated"}
