"""
API Routes for Threat Detection System
"""
from fastapi import APIRouter, HTTPException, Query, Depends
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from pydantic import BaseModel, Field
import uuid

router = APIRouter()


# ============== Pydantic Models ==============

class EventCreate(BaseModel):
    source_type: str
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    user_id: Optional[str] = None
    hostname: Optional[str] = None
    raw_data: Optional[Dict] = None


class ThreatResponse(BaseModel):
    threat_id: str
    timestamp: datetime
    threat_type: str
    category: str
    severity: str
    confidence_score: float
    risk_score: float
    status: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    explanation: Optional[Dict]


class AlertResponse(BaseModel):
    alert_id: str
    threat_id: str
    timestamp: datetime
    title: str
    description: str
    severity: str
    status: str
    assigned_to: Optional[str]


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None


class DashboardStats(BaseModel):
    total_events_24h: int
    total_threats_24h: int
    active_alerts: int
    critical_alerts: int
    threat_by_category: Dict[str, int]
    threat_by_severity: Dict[str, int]
    detection_rate: float
    false_positive_rate: float


class AssetCreate(BaseModel):
    name: str
    asset_type: str
    ip_address: Optional[str]
    hostname: Optional[str]
    criticality: str = "medium"
    department: Optional[str]


class TimelineEvent(BaseModel):
    id: str
    timestamp: datetime
    type: str  # event, threat, alert, action
    title: str
    severity: Optional[str]
    details: Dict


# ============== In-Memory Storage (Demo) ==============

_events = []
_threats = []
_alerts = []
_assets = []
_timeline = []


# ============== Event Routes ==============

@router.post("/events", tags=["Events"])
async def ingest_event(event: EventCreate):
    """Ingest a new security event"""
    event_dict = event.dict()
    event_dict["event_id"] = str(uuid.uuid4())[:16]
    event_dict["timestamp"] = datetime.utcnow()
    event_dict["processed"] = False
    _events.append(event_dict)
    
    # Add to timeline
    _timeline.append({
        "id": event_dict["event_id"],
        "timestamp": event_dict["timestamp"],
        "type": "event",
        "title": f"{event.event_type} from {event.source_ip or 'unknown'}",
        "severity": None,
        "details": event_dict
    })
    
    return {"status": "ingested", "event_id": event_dict["event_id"]}


@router.get("/events", tags=["Events"])
async def get_events(
    source_type: Optional[str] = None,
    event_type: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
    offset: int = 0
):
    """Get security events with optional filters"""
    events = _events
    
    if source_type:
        events = [e for e in events if e.get("source_type") == source_type]
    if event_type:
        events = [e for e in events if e.get("event_type") == event_type]
    
    events = sorted(events, key=lambda x: x.get("timestamp", datetime.min), reverse=True)
    return {"events": events[offset:offset+limit], "total": len(events)}


@router.get("/events/{event_id}", tags=["Events"])
async def get_event(event_id: str):
    """Get specific event by ID"""
    for event in _events:
        if event.get("event_id") == event_id:
            return event
    raise HTTPException(status_code=404, detail="Event not found")


# ============== Threat Routes ==============

@router.get("/threats", response_model=List[ThreatResponse], tags=["Threats"])
async def get_threats(
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, le=500),
    offset: int = 0
):
    """Get detected threats with optional filters"""
    threats = _threats
    
    if category:
        threats = [t for t in threats if t.get("category") == category]
    if severity:
        threats = [t for t in threats if t.get("severity") == severity]
    if status:
        threats = [t for t in threats if t.get("status") == status]
    
    threats = sorted(threats, key=lambda x: x.get("timestamp", datetime.min), reverse=True)
    return threats[offset:offset+limit]


@router.get("/threats/{threat_id}", tags=["Threats"])
async def get_threat(threat_id: str):
    """Get specific threat by ID"""
    for threat in _threats:
        if threat.get("threat_id") == threat_id:
            return threat
    raise HTTPException(status_code=404, detail="Threat not found")


@router.patch("/threats/{threat_id}/status", tags=["Threats"])
async def update_threat_status(threat_id: str, status: str):
    """Update threat status"""
    for threat in _threats:
        if threat.get("threat_id") == threat_id:
            threat["status"] = status
            threat["updated_at"] = datetime.utcnow()
            return {"status": "updated", "threat_id": threat_id}
    raise HTTPException(status_code=404, detail="Threat not found")


# ============== Alert Routes ==============

@router.get("/alerts", response_model=List[AlertResponse], tags=["Alerts"])
async def get_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, le=500),
    offset: int = 0
):
    """Get alerts with optional filters"""
    alerts = _alerts
    
    if severity:
        alerts = [a for a in alerts if a.get("severity") == severity]
    if status:
        alerts = [a for a in alerts if a.get("status") == status]
    
    alerts = sorted(alerts, key=lambda x: x.get("timestamp", datetime.min), reverse=True)
    return alerts[offset:offset+limit]


@router.get("/alerts/{alert_id}", tags=["Alerts"])
async def get_alert(alert_id: str):
    """Get specific alert by ID"""
    for alert in _alerts:
        if alert.get("alert_id") == alert_id:
            return alert
    raise HTTPException(status_code=404, detail="Alert not found")


@router.patch("/alerts/{alert_id}", tags=["Alerts"])
async def update_alert(alert_id: str, update: AlertUpdate):
    """Update alert status or assignment"""
    for alert in _alerts:
        if alert.get("alert_id") == alert_id:
            if update.status:
                alert["status"] = update.status
            if update.assigned_to:
                alert["assigned_to"] = update.assigned_to
            return {"status": "updated", "alert_id": alert_id}
    raise HTTPException(status_code=404, detail="Alert not found")


@router.post("/alerts/{alert_id}/acknowledge", tags=["Alerts"])
async def acknowledge_alert(alert_id: str, user_id: str = "analyst"):
    """Acknowledge an alert"""
    for alert in _alerts:
        if alert.get("alert_id") == alert_id:
            alert["status"] = "acknowledged"
            alert["acknowledged_by"] = user_id
            alert["acknowledged_at"] = datetime.utcnow()
            return {"status": "acknowledged", "alert_id": alert_id}
    raise HTTPException(status_code=404, detail="Alert not found")


# ============== Dashboard Routes ==============

@router.get("/dashboard/stats", response_model=DashboardStats, tags=["Dashboard"])
async def get_dashboard_stats():
    """Get dashboard statistics"""
    now = datetime.utcnow()
    day_ago = now - timedelta(days=1)
    
    events_24h = [e for e in _events if e.get("timestamp", datetime.min) > day_ago]
    threats_24h = [t for t in _threats if t.get("timestamp", datetime.min) > day_ago]
    active_alerts = [a for a in _alerts if a.get("status") in ["new", "acknowledged", "in_progress"]]
    critical_alerts = [a for a in active_alerts if a.get("severity") == "critical"]
    
    # Category breakdown
    category_counts = {}
    for t in threats_24h:
        cat = t.get("category", "unknown")
        category_counts[cat] = category_counts.get(cat, 0) + 1
    
    # Severity breakdown
    severity_counts = {}
    for t in threats_24h:
        sev = t.get("severity", "unknown")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    return DashboardStats(
        total_events_24h=len(events_24h),
        total_threats_24h=len(threats_24h),
        active_alerts=len(active_alerts),
        critical_alerts=len(critical_alerts),
        threat_by_category=category_counts,
        threat_by_severity=severity_counts,
        detection_rate=0.95,
        false_positive_rate=0.05
    )


@router.get("/dashboard/timeline", tags=["Dashboard"])
async def get_timeline(
    hours: int = Query(default=24, le=168),
    limit: int = Query(default=100, le=500)
):
    """Get threat timeline"""
    cutoff = datetime.utcnow() - timedelta(hours=hours)
    timeline = [t for t in _timeline if t.get("timestamp", datetime.min) > cutoff]
    timeline = sorted(timeline, key=lambda x: x.get("timestamp", datetime.min), reverse=True)
    return {"timeline": timeline[:limit], "total": len(timeline)}


@router.get("/dashboard/risk-heatmap", tags=["Dashboard"])
async def get_risk_heatmap():
    """Get risk heatmap data for assets"""
    heatmap = []
    for asset in _assets:
        risk = sum(1 for t in _threats 
                  if asset.get("ip_address") in [t.get("source_ip"), t.get("destination_ip")])
        heatmap.append({
            "asset_id": asset.get("asset_id"),
            "name": asset.get("name"),
            "risk_level": min(risk * 0.2, 1.0),
            "threat_count": risk
        })
    return {"heatmap": heatmap}


# ============== Asset Routes ==============

@router.get("/assets", tags=["Assets"])
async def get_assets(
    asset_type: Optional[str] = None,
    criticality: Optional[str] = None,
    limit: int = Query(default=100, le=1000)
):
    """Get registered assets"""
    assets = _assets
    
    if asset_type:
        assets = [a for a in assets if a.get("asset_type") == asset_type]
    if criticality:
        assets = [a for a in assets if a.get("criticality") == criticality]
    
    return {"assets": assets[:limit], "total": len(assets)}


@router.post("/assets", tags=["Assets"])
async def create_asset(asset: AssetCreate):
    """Register a new asset"""
    asset_dict = asset.dict()
    asset_dict["asset_id"] = str(uuid.uuid4())[:16]
    asset_dict["created_at"] = datetime.utcnow()
    asset_dict["status"] = "active"
    _assets.append(asset_dict)
    return {"status": "created", "asset_id": asset_dict["asset_id"]}


@router.get("/assets/{asset_id}", tags=["Assets"])
async def get_asset(asset_id: str):
    """Get specific asset by ID"""
    for asset in _assets:
        if asset.get("asset_id") == asset_id:
            return asset
    raise HTTPException(status_code=404, detail="Asset not found")
