"""
Unsupervised Anomaly Detection
Core of AI-driven defense for unknown threats
"""
import numpy as np
from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime


@dataclass
class AnomalyResult:
    """Result from anomaly detection"""
    is_anomaly: bool
    anomaly_score: float
    threshold: float
    detection_method: str
    model_name: str
    explanation: Dict
    contributing_features: List[Dict]


class IsolationForestDetector:
    """
    Isolation Forest for anomaly detection
    Excellent for detecting outliers without labeled data
    """
    
    def __init__(self, contamination: float = 0.1, n_estimators: int = 100):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.model = None
        self.feature_columns = []
        self.is_fitted = False
    
    def fit(self, data: np.ndarray, feature_columns: List[str] = None):
        """Train the isolation forest model"""
        self.feature_columns = feature_columns or []
        # In production: self.model = IsolationForest(contamination=self.contamination, n_estimators=self.n_estimators)
        # self.model.fit(data)
        self.is_fitted = True
    
    def predict(self, features: Dict) -> AnomalyResult:
        """Detect if features represent an anomaly"""
        feature_vector = self._features_to_vector(features)
        
        # Calculate anomaly score using statistical method
        score = self._calculate_anomaly_score(features)
        threshold = 0.7
        is_anomaly = score > threshold
        
        return AnomalyResult(
            is_anomaly=is_anomaly,
            anomaly_score=score,
            threshold=threshold,
            detection_method="isolation_forest",
            model_name="isolation_forest_v1",
            explanation=self._generate_explanation(features, score),
            contributing_features=self._get_contributing_features(features, score)
        )
    
    def _features_to_vector(self, features: Dict) -> np.ndarray:
        return np.array([features.get(col, 0) for col in self.feature_columns])
    
    def _calculate_anomaly_score(self, features: Dict) -> float:
        """Calculate anomaly score based on feature deviations"""
        score = 0.0
        
        # High deviation from baseline
        baseline_dev = features.get("deviation_from_baseline", 0)
        if baseline_dev > 3.0:
            score += 0.4
        elif baseline_dev > 2.0:
            score += 0.25
        elif baseline_dev > 1.5:
            score += 0.15
        
        # Unusual connection patterns
        unique_dests = features.get("entity_unique_destinations", 0)
        if unique_dests > 100:
            score += 0.3
        elif unique_dests > 50:
            score += 0.2
        
        # Unusual timing
        if features.get("is_night") and features.get("entity_event_count_1h", 0) > 100:
            score += 0.2
        
        # Unusual byte ratios
        byte_ratio = features.get("byte_ratio", 0.5)
        if byte_ratio < 0.05 or byte_ratio > 0.95:
            score += 0.15
        
        return min(score, 1.0)
    
    def _generate_explanation(self, features: Dict, score: float) -> Dict:
        """Generate explanation for anomaly detection"""
        reasons = []
        
        if features.get("deviation_from_baseline", 0) > 2.0:
            reasons.append("Significant deviation from established behavioral baseline")
        if features.get("entity_unique_destinations", 0) > 50:
            reasons.append("Unusually high number of destination connections")
        if features.get("is_night") and features.get("entity_event_count_1h", 0) > 50:
            reasons.append("High activity during off-hours")
        
        return {
            "summary": f"Anomaly score: {score:.2f}",
            "reasons": reasons,
            "recommendation": "Investigate entity behavior for potential compromise"
        }
    
    def _get_contributing_features(self, features: Dict, score: float) -> List[Dict]:
        """Get features that contributed most to anomaly score"""
        contributions = []
        
        if features.get("deviation_from_baseline", 0) > 1.5:
            contributions.append({
                "feature": "deviation_from_baseline",
                "value": features["deviation_from_baseline"],
                "contribution": 0.3
            })
        
        if features.get("entity_unique_destinations", 0) > 30:
            contributions.append({
                "feature": "entity_unique_destinations",
                "value": features["entity_unique_destinations"],
                "contribution": 0.25
            })
        
        return sorted(contributions, key=lambda x: x["contribution"], reverse=True)


class AutoencoderDetector:
    """
    Autoencoder-based anomaly detection
    Learns to reconstruct normal behavior, flags high reconstruction error
    """
    
    def __init__(self, encoding_dim: int = 8, threshold_percentile: float = 95):
        self.encoding_dim = encoding_dim
        self.threshold_percentile = threshold_percentile
        self.model = None
        self.threshold = None
        self.feature_columns = []
        self.is_fitted = False
    
    def fit(self, data: np.ndarray, feature_columns: List[str] = None):
        """Train the autoencoder on normal data"""
        self.feature_columns = feature_columns or []
        self.is_fitted = True
    
    def predict(self, features: Dict) -> AnomalyResult:
        """Detect anomaly based on reconstruction error"""
        reconstruction_error = self._calculate_reconstruction_error(features)
        threshold = 0.6
        is_anomaly = reconstruction_error > threshold
        
        return AnomalyResult(
            is_anomaly=is_anomaly,
            anomaly_score=reconstruction_error,
            threshold=threshold,
            detection_method="autoencoder",
            model_name="autoencoder_v1",
            explanation=self._generate_explanation(features, reconstruction_error),
            contributing_features=self._get_contributing_features(features)
        )
    
    def _calculate_reconstruction_error(self, features: Dict) -> float:
        """Calculate reconstruction error"""
        # Simulate reconstruction error based on feature unusualness
        error = 0.0
        
        for key, value in features.items():
            if isinstance(value, (int, float)):
                # Higher values in certain features indicate potential anomaly
                if key == "deviation_from_baseline":
                    error += min(value * 0.15, 0.3)
                elif key == "entity_unique_destinations":
                    error += min(value * 0.002, 0.25)
                elif key == "login_failed":
                    error += value * 0.1
        
        return min(error, 1.0)
    
    def _generate_explanation(self, features: Dict, error: float) -> Dict:
        return {
            "summary": f"Reconstruction error: {error:.3f}",
            "interpretation": "High reconstruction error indicates behavior that differs significantly from learned normal patterns",
            "recommendation": "Review entity activity for signs of compromise or policy violation"
        }
    
    def _get_contributing_features(self, features: Dict) -> List[Dict]:
        contributions = []
        for key, value in features.items():
            if isinstance(value, (int, float)) and abs(value) > 0.5:
                contributions.append({
                    "feature": key,
                    "value": value,
                    "contribution": abs(value) * 0.1
                })
        return sorted(contributions, key=lambda x: x["contribution"], reverse=True)[:5]


class UEBADetector:
    """
    User and Entity Behavior Analytics
    Builds baseline behavior and detects deviations
    """
    
    def __init__(self):
        self.entity_baselines = {}
        self.risk_scores = {}
    
    def update_baseline(self, entity_id: str, behavior_data: Dict):
        """Update baseline behavior for an entity"""
        if entity_id not in self.entity_baselines:
            self.entity_baselines[entity_id] = {
                "normal_hours": [9, 10, 11, 12, 13, 14, 15, 16, 17],
                "avg_daily_events": 100,
                "common_destinations": [],
                "common_actions": [],
                "risk_score": 0.0,
                "created_at": datetime.utcnow()
            }
        
        # Update with new data
        baseline = self.entity_baselines[entity_id]
        baseline["updated_at"] = datetime.utcnow()
    
    def analyze(self, entity_id: str, current_behavior: Dict) -> AnomalyResult:
        """Analyze current behavior against baseline"""
        baseline = self.entity_baselines.get(entity_id)
        
        if not baseline:
            # New entity - create baseline, flag as potentially interesting
            self.update_baseline(entity_id, {})
            return AnomalyResult(
                is_anomaly=False,
                anomaly_score=0.3,
                threshold=0.7,
                detection_method="ueba",
                model_name="ueba_v1",
                explanation={"summary": "New entity - building baseline"},
                contributing_features=[]
            )
        
        # Calculate deviation score
        deviation_score = self._calculate_deviation(baseline, current_behavior)
        is_anomaly = deviation_score > 0.7
        
        # Update risk score
        self.risk_scores[entity_id] = deviation_score
        
        return AnomalyResult(
            is_anomaly=is_anomaly,
            anomaly_score=deviation_score,
            threshold=0.7,
            detection_method="ueba",
            model_name="ueba_v1",
            explanation=self._generate_explanation(baseline, current_behavior, deviation_score),
            contributing_features=self._get_deviations(baseline, current_behavior)
        )
    
    def _calculate_deviation(self, baseline: Dict, current: Dict) -> float:
        """Calculate deviation from baseline"""
        score = 0.0
        
        # Time deviation
        current_hour = current.get("hour_of_day", 12)
        if current_hour not in baseline.get("normal_hours", []):
            score += 0.2
        
        # Activity level deviation
        current_events = current.get("event_count", 0)
        avg_events = baseline.get("avg_daily_events", 100)
        if avg_events > 0:
            ratio = current_events / avg_events
            if ratio > 3.0 or ratio < 0.1:
                score += 0.3
        
        return min(score, 1.0)
    
    def _generate_explanation(self, baseline: Dict, current: Dict, score: float) -> Dict:
        return {
            "summary": f"Behavioral deviation score: {score:.2f}",
            "baseline_period": str(baseline.get("created_at", "unknown")),
            "recommendation": "Review recent entity activity for signs of account compromise"
        }
    
    def _get_deviations(self, baseline: Dict, current: Dict) -> List[Dict]:
        deviations = []
        current_hour = current.get("hour_of_day", 12)
        if current_hour not in baseline.get("normal_hours", []):
            deviations.append({
                "feature": "hour_of_day",
                "baseline": baseline.get("normal_hours", []),
                "current": current_hour,
                "severity": "medium"
            })
        return deviations
    
    def get_risk_score(self, entity_id: str) -> float:
        """Get current risk score for entity"""
        return self.risk_scores.get(entity_id, 0.0)
