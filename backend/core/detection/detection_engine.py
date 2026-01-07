"""
AI/ML Detection Engine
Core brain of the threat detection system
"""
import numpy as np
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from datetime import datetime
import json
import os


@dataclass
class DetectionResult:
    """Result from a detection model"""
    threat_detected: bool
    threat_type: str
    confidence: float
    severity: str
    detection_method: str
    model_name: str
    explanation: Dict
    feature_importance: Dict
    raw_scores: Dict


class SignatureDetector:
    """
    Signature-based detection using predefined rules
    Fast and explainable, but limited to known threats
    """
    
    def __init__(self):
        self.rules = self._load_default_rules()
        self.hit_count = {}
    
    def _load_default_rules(self) -> List[Dict]:
        """Load default detection rules"""
        return [
            {
                "id": "NET001",
                "name": "Port Scan Detection",
                "category": "network",
                "severity": "medium",
                "conditions": {"unique_destinations_gt": 50, "time_window": 60}
            },
            {
                "id": "NET002",
                "name": "Known Malicious IP",
                "category": "network",
                "severity": "high",
                "conditions": {"ip_in_blocklist": True}
            },
            {
                "id": "NET003",
                "name": "C2 Beaconing Pattern",
                "category": "network",
                "severity": "critical",
                "conditions": {"periodic_connections": True, "interval_variance_lt": 0.1}
            },
            {
                "id": "AUTH001",
                "name": "Brute Force Attack",
                "category": "identity",
                "severity": "high",
                "conditions": {"failed_logins_gt": 10, "time_window": 300}
            },
            {
                "id": "AUTH002",
                "name": "Credential Stuffing",
                "category": "identity",
                "severity": "high",
                "conditions": {"unique_usernames_gt": 20, "same_source": True}
            },
            {
                "id": "END001",
                "name": "Suspicious Process",
                "category": "endpoint",
                "severity": "high",
                "conditions": {"process_in_watchlist": True}
            },
            {
                "id": "END002",
                "name": "Privilege Escalation",
                "category": "endpoint",
                "severity": "critical",
                "conditions": {"privilege_change": True, "unexpected": True}
            }
        ]
    
    def detect(self, event: Dict, context: Dict = None) -> Optional[DetectionResult]:
        """Check event against all rules"""
        for rule in self.rules:
            if self._check_rule(rule, event, context):
                self.hit_count[rule["id"]] = self.hit_count.get(rule["id"], 0) + 1
                return DetectionResult(
                    threat_detected=True,
                    threat_type=rule["name"],
                    confidence=1.0,
                    severity=rule["severity"],
                    detection_method="signature",
                    model_name=f"rule_{rule['id']}",
                    explanation={"rule": rule, "matched_conditions": rule["conditions"]},
                    feature_importance={},
                    raw_scores={"rule_match": 1.0}
                )
        return None
    
    def _check_rule(self, rule: Dict, event: Dict, context: Dict) -> bool:
        """Check if event matches rule conditions"""
        conditions = rule.get("conditions", {})
        
        # Check various condition types
        if "ip_in_blocklist" in conditions:
            if context and event.get("source_ip") in context.get("blocklist", []):
                return True
        
        if "process_in_watchlist" in conditions:
            watchlist = ["mimikatz", "psexec", "procdump", "nc.exe"]
            process = event.get("process_name", "").lower()
            if any(w in process for w in watchlist):
                return True
        
        return False


class SupervisedDetector:
    """
    Supervised ML detection for known attack classification
    Uses Random Forest, XGBoost, or Neural Networks
    """
    
    def __init__(self, model_path: str = None):
        self.model = None
        self.feature_columns = []
        self.label_encoder = {}
        self.model_loaded = False
        
        if model_path and os.path.exists(model_path):
            self._load_model(model_path)
    
    def _load_model(self, path: str):
        """Load trained model from disk"""
        # In production, load actual sklearn/xgboost model
        self.model_loaded = True
    
    def predict(self, features: Dict) -> DetectionResult:
        """Predict threat using supervised model"""
        # Convert features to array
        feature_vector = self._features_to_vector(features)
        
        if not self.model_loaded:
            # Demo mode - use heuristic scoring
            score = self._heuristic_score(features)
            threat_type = self._classify_threat(features, score)
        else:
            # Real prediction
            score = 0.5  # Would be model.predict_proba()
            threat_type = "unknown"
        
        is_threat = score > 0.7
        
        return DetectionResult(
            threat_detected=is_threat,
            threat_type=threat_type if is_threat else "none",
            confidence=score if is_threat else 1 - score,
            severity=self._score_to_severity(score),
            detection_method="supervised_ml",
            model_name="random_forest_v1",
            explanation=self._generate_explanation(features, score),
            feature_importance=self._get_feature_importance(features),
            raw_scores={"prediction_score": score}
        )
    
    def _features_to_vector(self, features: Dict) -> np.ndarray:
        """Convert feature dict to numpy array"""
        return np.array([features.get(col, 0) for col in self.feature_columns])
    
    def _heuristic_score(self, features: Dict) -> float:
        """Calculate heuristic threat score"""
        score = 0.0
        
        # Network indicators
        if features.get("is_privileged_port") and not features.get("is_common_port"):
            score += 0.2
        if features.get("byte_ratio", 0.5) < 0.1 or features.get("byte_ratio", 0.5) > 0.9:
            score += 0.15
        
        # Behavioral indicators
        if features.get("deviation_from_baseline", 0) > 2.0:
            score += 0.3
        if features.get("entity_unique_destinations", 0) > 50:
            score += 0.25
        
        # Temporal indicators
        if features.get("is_night"):
            score += 0.1
        if features.get("is_weekend"):
            score += 0.05
        
        # Identity indicators
        if features.get("login_failed"):
            score += 0.15
        
        return min(score, 1.0)
    
    def _classify_threat(self, features: Dict, score: float) -> str:
        """Classify threat type based on features"""
        if features.get("login_failed"):
            return "brute_force_attempt"
        if features.get("entity_unique_destinations", 0) > 50:
            return "port_scan"
        if features.get("deviation_from_baseline", 0) > 2.0:
            return "behavioral_anomaly"
        return "suspicious_activity"
    
    def _score_to_severity(self, score: float) -> str:
        """Convert score to severity level"""
        if score >= 0.9:
            return "critical"
        elif score >= 0.75:
            return "high"
        elif score >= 0.5:
            return "medium"
        elif score >= 0.3:
            return "low"
        return "info"
    
    def _generate_explanation(self, features: Dict, score: float) -> Dict:
        """Generate human-readable explanation"""
        explanations = []
        
        if features.get("deviation_from_baseline", 0) > 1.5:
            explanations.append(f"Activity deviates {features['deviation_from_baseline']:.1f}x from baseline")
        if features.get("is_night"):
            explanations.append("Activity during unusual hours (night)")
        if features.get("login_failed"):
            explanations.append("Failed authentication attempt detected")
        
        return {"reasons": explanations, "score": score}
    
    def _get_feature_importance(self, features: Dict) -> Dict:
        """Get feature importance for this prediction"""
        # In production, use SHAP or model-specific feature importance
        importance = {}
        for key, value in features.items():
            if isinstance(value, (int, float)) and value != 0:
                importance[key] = abs(value) * 0.1
        return dict(sorted(importance.items(), key=lambda x: x[1], reverse=True)[:5])
