# SentraSec - AI Data Defense Platform
> **Behavioral Intelligence for Modern Defense**

**SentraSec** is an AI-driven threat detection and response platform that uses behavioral intelligence and explainable AI to detect known, unknown, and advanced cyber threats in real time.

![Architecture](https://via.placeholder.com/800x400?text=SentraSec+Architecture+Diagram)

## 🛡️ Core Features

### 1. 🧠 AI-Powered Detection
- **Multi-Vector Analysis**: Monitors Network (NetFlow), Endpoint (Process/File), and Identity (Auth) telemetry.
- **Unsupervised Learning**: Detects zero-day anomalies using Isolation Forests and Autoencoders.
- **Adversarial Defense**: Resilient against evasion attacks using robust feature scaling.

### 2. 🕸️ Deception Technology (Honeytokens)
- Plants fake credentials ("honeytokens") and decoy files.
- **Instant Alerts**: Any interaction with a decoy triggers a 100% confidence critical alert.

### 3. ⛓️ Blockchain Audit Trails
- **Immutable Logging**: All critical actions and alerts are hashed and chained into a local blockchain ledger.
- **Tamper-Proof**: Guarantees forensic integrity of security logs.

### 4. 🗣️ Natural Language Threat Hunting
- **GenAI Interface**: Query your security data using plain English (e.g., "Show me failed logins from China").
- **Intent Parsing**: Automatically translates questions into structured detection queries.

### 5. ⚡ Automated Response
- **Micro-Segmentation**: Capable of isolating compromised hosts via automated firewall rules (`iptables`/`netsh`).
- **Real-Time Blocking**: Automatically blocks malicious IPs and quarantines resources.

### 6. 🔒 Military-Grade Security
- **AES-256-GCM Encryption**: All sensitive data is encrypted at rest.
- **Zero-Trust**: Full JWT authentication with strict role-based access control.

## 🚀 Getting Started

### Prerequisites
- Python 3.9+
- Node.js 16+

### Quick Start
1. **Install Dependencies**:
   ```bash
   install_dependencies.bat
   ```

2. **Configure Security**:
   - Rename `.env.example` to `.env`
   - Set a strong `SECRET_KEY` (Generated automatically in setup).

3. **Launch SentraSec**:
   ```bash
   run_system.bat
   ```
   - **Dashboard**: `http://localhost:3000`
   - **API Server**: `http://localhost:8000`

## 📚 Documentation
- [Architecture Overview](docs/ARCHITECTURE.md)
- [API Documentation](http://localhost:8000/docs)

## 📄 License
MIT License - Copyright (c) 2026 SentraSec
