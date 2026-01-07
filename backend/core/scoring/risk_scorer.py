"""
Risk Scoring and Explainability Module
Provides confidence scores, severity levels, and explanations
"""
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime
import json


@dataclass
class RiskAssessment:
    """Complete risk assessment for a detected threat"""
    threat_id: str
    risk_score: float
    confidence_score: float
    severity: str
    priority: int
    blast_radius: Dict
    affected_assets: List[str]
    explanation: Dict
    recommended_actions: List[Dict]
    similar_incidents: List[Dict]


class RiskScorer:
    """
    Calculates comprehensive risk scores for detected threats
    Combines multiple factors for accurate prioritization
    """
    
    def __init__(self):
        self.asset_criticality = {}
        self.historical_incidents = []
        
        # Severity weights
        self.severity_weights = {
            "info": 1,
            "low": 2,
            "medium": 3,
            "high": 4,
            "critical": 5
        }
    
    def calculate_risk(self, detection_result: Dict, context: Dict = None) -> RiskAssessment:
        """Calculate comprehensive risk score"""
        context = context or {}
        
        # Base confidence from detection
        confidence = detection_result.get("confidence", 0.5)
        base_severity = detection_result.get("severity", "medium")
        
        # Calculate component scores
        threat_score = self._calculate_threat_score(detection_result)
        asset_score = self._calculate_asset_score(context)
        context_score = self._calculate_context_score(context)
        
        # Combined risk score (weighted average)
        risk_score = (
            threat_score * 0.4 +
            asset_score * 0.3 +
            context_score * 0.2 +
            confidence * 0.1
        )
        
        # Determine final severity
        severity = self._score_to_severity(risk_score)
        
        # Calculate priority
        priority = self._calculate_priority(risk_score, severity, context)
        
        # Estimate blast radius
        blast_radius = self._estimate_blast_radius(detection_result, context)
        
        # Get affected assets
        affected_assets = self._get_affected_assets(detection_result, context)
        
        # Generate explanation
        explanation = self._generate_explanation(
            detection_result, risk_score, threat_score, asset_score, context_score
        )
        
        # Get recommended actions
        recommended_actions = self._get_recommended_actions(severity, detection_result)
        
        # Find similar incidents
        similar_incidents = self._find_similar_incidents(detection_result)
        
        return RiskAssessment(
            threat_id=detection_result.get("threat_id", "unknown"),
            risk_score=round(risk_score, 3),
            confidence_score=round(confidence, 3),
            severity=severity,
            priority=priority,
            blast_radius=blast_radius,
            affected_assets=affected_assets,
            explanation=explanation,
            recommended_actions=recommended_actions,
            similar_incidents=similar_incidents
        )
    
    def _calculate_threat_score(self, detection: Dict) -> float:
        """Calculate score based on threat characteristics"""
        score = 0.0
        
        # Detection method reliability
        method = detection.get("detection_method", "")
        if method == "signature":
            score += 0.3  # High certainty
        elif method == "supervised_ml":
            score += 0.25
        elif method in ["isolation_forest", "autoencoder", "ueba"]:
            score += 0.2  # May need investigation
        
        # Confidence level
        confidence = detection.get("confidence", 0.5)
        score += confidence * 0.3
        
        # Known threat type severity
        threat_type = detection.get("threat_type", "")
        high_severity_threats = ["privilege_escalation", "lateral_movement", "c2_beaconing", "data_exfiltration"]
        if threat_type in high_severity_threats:
            score += 0.3
        
        return min(score, 1.0)
    
    def _calculate_asset_score(self, context: Dict) -> float:
        """Calculate score based on affected asset criticality"""
        asset_id = context.get("asset_id")
        if not asset_id:
            return 0.5  # Unknown asset - moderate score
        
        criticality = self.asset_criticality.get(asset_id, {}).get("criticality", "medium")
        criticality_scores = {
            "low": 0.2,
            "medium": 0.5,
            "high": 0.75,
            "critical": 1.0
        }
        return criticality_scores.get(criticality, 0.5)
    
    def _calculate_context_score(self, context: Dict) -> float:
        """Calculate score based on contextual factors"""
        score = 0.5
        
        # Time of day factor
        hour = context.get("hour_of_day", 12)
        if hour < 6 or hour > 22:
            score += 0.15  # Off-hours activity is more suspicious
        
        # Weekend factor
        if context.get("is_weekend"):
            score += 0.1
        
        # Multiple related events
        related_events = context.get("related_event_count", 0)
        if related_events > 10:
            score += 0.2
        elif related_events > 5:
            score += 0.1
        
        return min(score, 1.0)
    
    def _score_to_severity(self, score: float) -> str:
        """Convert risk score to severity level"""
        if score >= 0.85:
            return "critical"
        elif score >= 0.7:
            return "high"
        elif score >= 0.5:
            return "medium"
        elif score >= 0.3:
            return "low"
        return "info"
    
    def _calculate_priority(self, risk_score: float, severity: str, context: Dict) -> int:
        """Calculate priority (1-5, 1 being highest)"""
        severity_priority = {
            "critical": 1,
            "high": 2,
            "medium": 3,
            "low": 4,
            "info": 5
        }
        base_priority = severity_priority.get(severity, 3)
        
        # Adjust based on context
        if context.get("vip_asset"):
            base_priority = max(1, base_priority - 1)
        if context.get("active_incident"):
            base_priority = max(1, base_priority - 1)
        
        return base_priority
    
    def _estimate_blast_radius(self, detection: Dict, context: Dict) -> Dict:
        """Estimate potential impact scope"""
        return {
            "direct_assets": context.get("affected_assets", []),
            "potential_lateral_targets": [],
            "data_at_risk": context.get("data_classification", "unknown"),
            "estimated_users_affected": context.get("user_count", 0),
            "network_segments": context.get("network_segments", [])
        }
    
    def _get_affected_assets(self, detection: Dict, context: Dict) -> List[str]:
        """Get list of affected assets"""
        assets = []
        if detection.get("source_ip"):
            assets.append(f"ip:{detection['source_ip']}")
        if detection.get("destination_ip"):
            assets.append(f"ip:{detection['destination_ip']}")
        if detection.get("hostname"):
            assets.append(f"host:{detection['hostname']}")
        if detection.get("user_id"):
            assets.append(f"user:{detection['user_id']}")
        return assets
    
    def _generate_explanation(self, detection: Dict, risk_score: float, 
                             threat_score: float, asset_score: float, 
                             context_score: float) -> Dict:
        """Generate human-readable explanation"""
        return {
            "summary": f"Risk score of {risk_score:.2f} calculated from threat indicators, asset criticality, and contextual factors.",
            "score_breakdown": {
                "threat_indicators": f"{threat_score:.2f} (40% weight)",
                "asset_criticality": f"{asset_score:.2f} (30% weight)",
                "context_factors": f"{context_score:.2f} (20% weight)",
                "detection_confidence": f"{detection.get('confidence', 0.5):.2f} (10% weight)"
            },
            "key_factors": detection.get("explanation", {}).get("reasons", []),
            "feature_importance": detection.get("feature_importance", {})
        }
    
    def _get_recommended_actions(self, severity: str, detection: Dict) -> List[Dict]:
        """Get recommended response actions based on severity"""
        actions = []
        
        # Always recommend investigation
        actions.append({
            "action": "investigate",
            "description": "Review related events and entity behavior",
            "priority": 1,
            "automated": False
        })
        
        if severity in ["critical", "high"]:
            actions.append({
                "action": "isolate_asset",
                "description": "Isolate affected asset from network",
                "priority": 2,
                "automated": False
            })
            actions.append({
                "action": "block_source",
                "description": "Block source IP at firewall",
                "priority": 3,
                "automated": False
            })
        
        if severity == "critical":
            actions.append({
                "action": "escalate",
                "description": "Escalate to incident response team",
                "priority": 1,
                "automated": True
            })
        
        actions.append({
            "action": "create_ticket",
            "description": "Create incident tracking ticket",
            "priority": 5,
            "automated": True
        })
        
        return actions
    
    def _find_similar_incidents(self, detection: Dict) -> List[Dict]:
        """Find similar past incidents"""
        # In production, query historical incident database
        return []
    
    def register_asset(self, asset_id: str, criticality: str, metadata: Dict = None):
        """Register asset with criticality level"""
        self.asset_criticality[asset_id] = {
            "criticality": criticality,
            "metadata": metadata or {},
            "registered_at": datetime.utcnow()
        }


class ExplainabilityEngine:
    """
    Provides detailed explanations for AI decisions
    Critical for SOC analyst trust and validation
    """
    
    def __init__(self):
        self.explanation_templates = self._load_templates()
    
    def _load_templates(self) -> Dict:
        """Load explanation templates"""
        return {
            "port_scan": "Detected {count} connection attempts to {unique_ports} unique ports from {source_ip} within {time_window}. This pattern is consistent with reconnaissance activity.",
            "brute_force": "Detected {failed_attempts} failed login attempts for user {username} from {source_ip} within {time_window}. This exceeds the normal threshold of {threshold} attempts.",
            "behavioral_anomaly": "Entity {entity_id} exhibited behavior that deviates {deviation}x from established baseline. Key anomalies: {anomalies}.",
            "c2_beaconing": "Detected periodic connections to {destination} with interval of {interval}s (variance: {variance}%). This pattern matches known C2 beaconing behavior.",
            "lateral_movement": "Detected access attempts from {source} to {target_count} internal systems within {time_window}. This pattern suggests lateral movement attempt."
        }
    
    def explain_detection(self, detection_type: str, context: Dict) -> str:
        """Generate natural language explanation"""
        template = self.explanation_templates.get(detection_type)
        if template:
            try:
                return template.format(**context)
            except KeyError:
                pass
        return f"Detected {detection_type} with confidence {context.get('confidence', 'unknown')}"
    
    def explain_features(self, feature_importance: Dict) -> List[Dict]:
        """Explain feature contributions"""
        explanations = []
        
        feature_descriptions = {
            "deviation_from_baseline": "Activity level differs significantly from normal behavior",
            "entity_unique_destinations": "Unusually high number of destination connections",
            "is_night": "Activity occurring during off-hours",
            "login_failed": "Failed authentication attempt",
            "byte_ratio": "Unusual data transfer ratio (potential exfiltration or tunneling)"
        }
        
        for feature, importance in feature_importance.items():
            desc = feature_descriptions.get(feature, f"Feature: {feature}")
            explanations.append({
                "feature": feature,
                "importance": importance,
                "description": desc
            })
        
        return sorted(explanations, key=lambda x: x["importance"], reverse=True)
    
    def generate_summary(self, risk_assessment: RiskAssessment) -> str:
        """Generate executive summary of threat"""
        summary_parts = [
            f"Severity: {risk_assessment.severity.upper()}",
            f"Risk Score: {risk_assessment.risk_score:.2f}",
            f"Confidence: {risk_assessment.confidence_score:.2f}",
            f"Affected Assets: {len(risk_assessment.affected_assets)}",
            f"Priority: P{risk_assessment.priority}"
        ]
        return " | ".join(summary_parts)
