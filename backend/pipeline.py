"""
Threat Detection Pipeline
Orchestrates the detection workflow from ingestion to alerting
"""
import asyncio
from typing import Dict, Optional
from datetime import datetime
import uuid

# Core modules
from core.features.feature_extractor import FeatureExtractor
from core.detection.detection_engine import SignatureDetector, SupervisedDetector
from core.detection.anomaly_detector import IsolationForestDetector, UEBADetector
from core.scoring.risk_scorer import RiskScorer, ExplainabilityEngine
from core.response.alert_manager import AlertManager, ResponseEngine


class ThreatDetectionPipeline:
    """
    Main detection pipeline that orchestrates all components
    """
    
    def __init__(self):
        # Initialize components
        self.feature_extractor = FeatureExtractor()
        self.signature_detector = SignatureDetector()
        self.supervised_detector = SupervisedDetector()
        self.anomaly_detector = IsolationForestDetector()
        self.ueba_detector = UEBADetector()
        self.risk_scorer = RiskScorer()
        self.explainer = ExplainabilityEngine()
        self.alert_manager = AlertManager()
        self.response_engine = ResponseEngine()
        
        # Statistics
        self.stats = {
            "events_processed": 0,
            "threats_detected": 0,
            "alerts_created": 0,
            "false_positives": 0
        }
        
        # Detected threats storage
        self.threats = []
    
    async def process_event(self, event: Dict) -> Optional[Dict]:
        """
        Process a single security event through the detection pipeline
        """
        self.stats["events_processed"] += 1
        
        # 1. Extract features
        features = self.feature_extractor.extract_all_features(event)
        
        # 2. Run detection models
        detection_results = []
        
        # Signature detection (fast, first pass)
        sig_result = self.signature_detector.detect(event)
        if sig_result and sig_result.threat_detected:
            detection_results.append(sig_result)
        
        # Supervised ML detection
        sup_result = self.supervised_detector.predict(features)
        if sup_result.threat_detected:
            detection_results.append(sup_result)
        
        # Anomaly detection
        anomaly_result = self.anomaly_detector.predict(features)
        if anomaly_result.is_anomaly:
            detection_results.append(anomaly_result)
        
        # UEBA detection
        entity_id = event.get("user_id") or event.get("source_ip")
        if entity_id:
            ueba_result = self.ueba_detector.analyze(entity_id, features)
            if ueba_result.is_anomaly:
                detection_results.append(ueba_result)
        
        # 3. If no threats detected, return
        if not detection_results:
            return None
        
        # 4. Combine results and create threat
        threat = self._create_threat(event, features, detection_results)
        self.threats.append(threat)
        self.stats["threats_detected"] += 1
        
        # 5. Calculate risk score
        risk_assessment = self.risk_scorer.calculate_risk(threat, {
            "hour_of_day": features.get("hour_of_day", 12),
            "is_weekend": features.get("is_weekend", False)
        })
        
        # 6. Create alert if high enough severity
        if risk_assessment.risk_score >= 0.3:
            alert = self.alert_manager.create_alert(risk_assessment, threat)
            if alert:
                self.stats["alerts_created"] += 1
                
                # 7. Execute automated responses
                await self.response_engine.execute_recommended_actions(alert, auto_only=True)
        
        return threat
    
    def _create_threat(self, event: Dict, features: Dict, 
                       detection_results: list) -> Dict:
        """Create threat record from detection results"""
        # Use highest confidence result
        best_result = max(detection_results, 
                         key=lambda x: getattr(x, 'confidence', 0) or getattr(x, 'anomaly_score', 0))
        
        # Determine threat type and severity
        if hasattr(best_result, 'threat_type'):
            threat_type = best_result.threat_type
            severity = best_result.severity
            confidence = best_result.confidence
            detection_method = best_result.detection_method
        else:
            threat_type = "behavioral_anomaly"
            severity = "medium" if best_result.anomaly_score > 0.8 else "low"
            confidence = best_result.anomaly_score
            detection_method = best_result.detection_method
        
        # Determine category
        category = self._determine_category(event, threat_type)
        
        return {
            "threat_id": str(uuid.uuid4())[:16],
            "timestamp": datetime.utcnow(),
            "threat_type": threat_type,
            "category": category,
            "severity": severity,
            "confidence": confidence,
            "status": "active",
            "detection_method": detection_method,
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get("destination_ip"),
            "user_id": event.get("user_id"),
            "hostname": event.get("hostname"),
            "explanation": self._aggregate_explanations(detection_results),
            "feature_importance": features,
            "raw_detections": len(detection_results)
        }
    
    def _determine_category(self, event: Dict, threat_type: str) -> str:
        """Determine threat category"""
        source_type = event.get("source_type", "")
        
        if source_type == "network":
            return "network"
        elif source_type == "endpoint":
            return "endpoint"
        elif source_type == "identity":
            return "identity"
        elif "apt" in threat_type.lower() or "zero_day" in threat_type.lower():
            return "apt"
        
        # Infer from threat type
        network_threats = ["port_scan", "ddos", "c2_beaconing"]
        identity_threats = ["brute_force", "credential_stuffing", "lateral_movement"]
        endpoint_threats = ["malware", "privilege_escalation"]
        
        for t in network_threats:
            if t in threat_type.lower():
                return "network"
        for t in identity_threats:
            if t in threat_type.lower():
                return "identity"
        for t in endpoint_threats:
            if t in threat_type.lower():
                return "endpoint"
        
        return "unknown"
    
    def _aggregate_explanations(self, detection_results: list) -> Dict:
        """Aggregate explanations from all detectors"""
        explanations = {
            "summary": [],
            "details": []
        }
        
        for result in detection_results:
            if hasattr(result, 'explanation'):
                exp = result.explanation
                if isinstance(exp, dict):
                    if 'reasons' in exp:
                        explanations["summary"].extend(exp['reasons'])
                    explanations["details"].append(exp)
        
        return explanations
    
    def get_stats(self) -> Dict:
        """Get pipeline statistics"""
        return self.stats
    
    def get_recent_threats(self, limit: int = 50) -> list:
        """Get recent threats"""
        return sorted(self.threats, key=lambda x: x.get("timestamp", datetime.min), reverse=True)[:limit]


# Global pipeline instance
pipeline = ThreatDetectionPipeline()
