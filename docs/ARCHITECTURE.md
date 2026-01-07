# AI-Driven Threat Detection System - Architecture Documentation

## System Overview

This document provides detailed architectural documentation for the AI-Driven Threat Detection System.

## Architecture Layers

### 1. Data Ingestion Layer

**Purpose**: Collect security telemetry from multiple sources

**Components**:
- `DataCollector` - Central hub for all data collection
- `NetworkTelemetryCollector` - NetFlow, firewall logs, IDS/IPS
- `EndpointTelemetryCollector` - Process logs, file events, registry
- `IdentityTelemetryCollector` - Authentication, sessions, access logs
- `ThreatIntelCollector` - External threat feeds, IOCs

**Data Flow**:
```
Sources → Collectors → Event Queue → Normalizer → Feature Extractor
```

### 2. Feature Engineering Layer

**Purpose**: Transform raw events into ML-ready features

**Feature Categories**:

| Category | Features |
|----------|----------|
| Network | Packet rate, connection entropy, byte ratios, port distribution |
| Behavioral | Activity baselines, deviation scores, access patterns |
| Temporal | Hour of day, day of week, sliding windows, burst detection |
| Identity | Login patterns, session duration, geo-location changes |

**Key Classes**:
- `FeatureExtractor` - Extracts all feature types
- `SlidingWindowAggregator` - Time-window calculations

### 3. Detection Engine Layer

**Purpose**: Identify threats using multiple detection methods

**Detection Methods**:

#### Signature-Based
- Rule matching for known patterns
- Fast, high-precision, explainable
- Limited to known threats

#### Supervised ML
- Trained on labeled attack data
- Random Forest, XGBoost, Neural Networks
- High accuracy for known threat types

#### Unsupervised ML (Most Critical)
- Isolation Forest - Outlier detection
- Autoencoders - Reconstruction error
- UEBA - User/entity behavior analysis
- Detects unknown/zero-day threats

### 4. Risk Scoring Layer

**Purpose**: Prioritize threats with explainable scores

**Score Components**:
- Threat indicators (40%)
- Asset criticality (30%)
- Context factors (20%)
- Detection confidence (10%)

**Output**:
- Risk score (0-1)
- Severity level (info/low/medium/high/critical)
- Priority ranking (1-5)
- Blast radius estimation

### 5. Alerting & Response Layer

**Purpose**: Notify analysts and enable response

**Features**:
- Real-time alert generation
- Deduplication and suppression
- Severity-based routing
- Automated response actions (gated)

**Response Actions**:
- Alert notification
- IP blocking
- Account disabling
- Endpoint quarantine
- Incident ticket creation

### 6. Presentation Layer (SOC Dashboard)

**Purpose**: Visualize threats and enable analyst workflow

**Dashboard Components**:
- Real-time statistics
- Threat timeline
- Risk heatmap
- Incident management
- Investigation tools

## Technology Stack

### Backend
- **Framework**: FastAPI
- **Database**: SQLite (dev) / PostgreSQL (prod)
- **ML Libraries**: scikit-learn, TensorFlow, XGBoost
- **Real-time**: WebSockets

### Frontend
- **Framework**: React 18
- **Build Tool**: Vite
- **Charting**: Recharts
- **Icons**: Lucide React
- **Styling**: Custom CSS (cybersecurity theme)

## Data Models

### SecurityEvent
Core event structure capturing all telemetry types.

### Threat
Detected threat with detection details and explanation.

### Alert
Actionable notification with recommended responses.

### Asset
Network assets with criticality ratings.

### UserEntity
User/entity profiles for UEBA.

## API Endpoints

### Events
- `POST /api/v1/events` - Ingest event
- `GET /api/v1/events` - List events

### Threats
- `GET /api/v1/threats` - List threats
- `GET /api/v1/threats/{id}` - Get threat details
- `PATCH /api/v1/threats/{id}/status` - Update status

### Alerts
- `GET /api/v1/alerts` - List alerts
- `POST /api/v1/alerts/{id}/acknowledge` - Acknowledge

### Dashboard
- `GET /api/v1/dashboard/stats` - Statistics
- `GET /api/v1/dashboard/timeline` - Timeline data
- `GET /api/v1/dashboard/risk-heatmap` - Heatmap data

### WebSocket
- `WS /ws/{channel}` - Real-time updates

## Security Considerations

1. **Encrypted pipelines** - TLS for all communications
2. **Role-based access** - Analyst vs Admin permissions
3. **Audit logging** - All actions tracked
4. **Model integrity** - Prevent model tampering
5. **Secure secrets** - Environment-based configuration

## Deployment

### Development
```bash
# Backend
cd backend
pip install -r requirements.txt
python main.py

# Frontend
cd frontend
npm install
npm run dev
```

### Production
- Use gunicorn with uvicorn workers
- PostgreSQL for persistence
- Redis for caching/queuing
- Nginx as reverse proxy
- Docker containers recommended

## Metrics & Monitoring

### Detection Metrics
- Precision / Recall
- False Positive Rate
- ROC-AUC Score

### Operational Metrics
- Mean Time to Detect (MTTD)
- Mean Time to Respond (MTTR)
- Events per second
- Detection latency

## Future Enhancements

1. Natural language threat queries
2. Automated incident reports
3. Cross-organization threat sharing
4. Federated learning
5. Adversarial ML defense
6. AI-assisted SOC analyst
