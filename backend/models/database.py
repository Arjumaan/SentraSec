"""
Database Models and Connection Management
"""
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean, Text, JSON, ForeignKey, Enum
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
import enum

Base = declarative_base()


class SeverityLevel(enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatStatus(enum.Enum):
    ACTIVE = "active"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertStatus(enum.Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


# ============== Core Models ==============

class SecurityEvent(Base):
    """Raw security events from various sources"""
    __tablename__ = "security_events"
    
    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(64), unique=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source_type = Column(String(50), index=True)  # network, endpoint, identity, etc.
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    source_port = Column(Integer)
    destination_port = Column(Integer)
    protocol = Column(String(20))
    event_type = Column(String(100), index=True)
    raw_data = Column(JSON)
    normalized_data = Column(JSON)
    features = Column(JSON)
    processed = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class Threat(Base):
    """Detected threats"""
    __tablename__ = "threats"
    
    id = Column(Integer, primary_key=True, index=True)
    threat_id = Column(String(64), unique=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    threat_type = Column(String(100), index=True)
    category = Column(String(50), index=True)  # network, endpoint, identity, apt
    severity = Column(String(20), index=True)
    confidence_score = Column(Float)
    risk_score = Column(Float)
    status = Column(String(30), default="active", index=True)
    
    # Detection details
    detection_method = Column(String(50))  # signature, supervised_ml, unsupervised_ml, etc.
    model_used = Column(String(100))
    
    # Explanation
    explanation = Column(Text)
    feature_importance = Column(JSON)
    similar_incidents = Column(JSON)
    
    # Target information
    affected_assets = Column(JSON)
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    user_id = Column(String(100))
    
    # Response
    recommended_actions = Column(JSON)
    actions_taken = Column(JSON)
    
    # Timestamps
    detected_at = Column(DateTime, default=datetime.utcnow)
    acknowledged_at = Column(DateTime)
    resolved_at = Column(DateTime)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    alerts = relationship("Alert", back_populates="threat")
    events = relationship("ThreatEvent", back_populates="threat")


class ThreatEvent(Base):
    """Links threats to related security events"""
    __tablename__ = "threat_events"
    
    id = Column(Integer, primary_key=True, index=True)
    threat_id = Column(Integer, ForeignKey("threats.id"))
    event_id = Column(Integer, ForeignKey("security_events.id"))
    relevance_score = Column(Float)
    
    threat = relationship("Threat", back_populates="events")


class Alert(Base):
    """Alerts generated from threats"""
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), unique=True, index=True)
    threat_id = Column(Integer, ForeignKey("threats.id"))
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    title = Column(String(255))
    description = Column(Text)
    severity = Column(String(20), index=True)
    status = Column(String(30), default="new", index=True)
    
    # Assignment
    assigned_to = Column(String(100))
    acknowledged_by = Column(String(100))
    
    # Timestamps
    acknowledged_at = Column(DateTime)
    closed_at = Column(DateTime)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    threat = relationship("Threat", back_populates="alerts")


class Asset(Base):
    """Network assets and endpoints"""
    __tablename__ = "assets"
    
    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(String(64), unique=True, index=True)
    name = Column(String(255))
    asset_type = Column(String(50))  # server, workstation, network_device, etc.
    ip_address = Column(String(45))
    mac_address = Column(String(17))
    hostname = Column(String(255))
    os_type = Column(String(100))
    criticality = Column(String(20), default="medium")  # low, medium, high, critical
    department = Column(String(100))
    location = Column(String(255))
    status = Column(String(20), default="active")
    last_seen = Column(DateTime)
    metadata = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class UserEntity(Base):
    """User and entity information for UEBA"""
    __tablename__ = "user_entities"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(String(100), unique=True, index=True)
    username = Column(String(100))
    email = Column(String(255))
    department = Column(String(100))
    role = Column(String(100))
    risk_score = Column(Float, default=0.0)
    baseline_behavior = Column(JSON)
    last_activity = Column(DateTime)
    status = Column(String(20), default="active")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ThreatIntelligence(Base):
    """Threat intelligence indicators"""
    __tablename__ = "threat_intelligence"
    
    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(50), index=True)  # ip, domain, hash, url
    indicator_value = Column(String(500), index=True)
    threat_type = Column(String(100))
    confidence = Column(Float)
    source = Column(String(100))
    description = Column(Text)
    first_seen = Column(DateTime)
    last_seen = Column(DateTime)
    is_active = Column(Boolean, default=True)
    metadata = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class DetectionRule(Base):
    """Signature-based detection rules"""
    __tablename__ = "detection_rules"
    
    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(64), unique=True, index=True)
    name = Column(String(255))
    description = Column(Text)
    category = Column(String(50))
    severity = Column(String(20))
    rule_logic = Column(JSON)  # Conditions and patterns
    is_enabled = Column(Boolean, default=True)
    hit_count = Column(Integer, default=0)
    last_triggered = Column(DateTime)
    created_by = Column(String(100))
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class MLModel(Base):
    """ML model registry"""
    __tablename__ = "ml_models"
    
    id = Column(Integer, primary_key=True, index=True)
    model_id = Column(String(64), unique=True, index=True)
    name = Column(String(255))
    model_type = Column(String(50))  # supervised, unsupervised, sequence
    algorithm = Column(String(100))  # random_forest, isolation_forest, autoencoder, etc.
    version = Column(String(20))
    file_path = Column(String(500))
    metrics = Column(JSON)  # accuracy, precision, recall, etc.
    feature_columns = Column(JSON)
    is_active = Column(Boolean, default=True)
    trained_at = Column(DateTime)
    training_data_size = Column(Integer)
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    """System audit logs"""
    __tablename__ = "audit_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    user_id = Column(String(100))
    action = Column(String(100))
    resource_type = Column(String(50))
    resource_id = Column(String(100))
    details = Column(JSON)
    ip_address = Column(String(45))
    user_agent = Column(String(500))


# Database connection
async def get_database_session():
    """Get async database session"""
    from config import get_settings
    settings = get_settings()
    
    engine = create_async_engine(settings.DATABASE_URL, echo=settings.DEBUG)
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    
    async with async_session() as session:
        yield session


async def init_database():
    """Initialize database tables"""
    from config import get_settings
    settings = get_settings()
    
    engine = create_async_engine(settings.DATABASE_URL, echo=settings.DEBUG)
    
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
