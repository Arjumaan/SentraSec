"""
Adversarial ML Defense Module
Defends against Evasion Attacks (Adversarial Examples)
"""
import numpy as np
from typing import Dict, List, Any

class AdversarialDefender:
    """
    Sanitizes inputs and detects adversarial noise
    """
    def __init__(self):
        # Thresholds for feature manipulation detection
        self.max_feature_change_rate = 3.0 # Standard deviations
        
    def sanitize_input(self, features: Dict) -> Dict:
        """
        Squeeze features to remove adversarial perturbations (Feature Squeezing)
        """
        sanitized = features.copy()
        
        # Method 1: Bit Depth Reduction (Rounding)
        # Adversarial examples often rely on high-precision noise
        for key, value in sanitized.items():
            if isinstance(value, float):
                sanitized[key] = round(value, 4)
                
        return sanitized

    def detect_adversarial_pattern(self, features: Dict, history: List[Dict]) -> bool:
        """
        Detects if a sequence of queries is probing the decision boundary
        (Model Extraction / Evasion Attempt)
        """
        if not history:
            return False
            
        # Check if features are changing very slightly (Gradient Estimation attack)
        last_features = history[-1]
        
        changes = []
        for key in features:
            if key in last_features and isinstance(features[key], (int, float)):
                diff = abs(features[key] - last_features[key])
                changes.append(diff)
                
        if not changes:
            return False
            
        avg_change = sum(changes) / len(changes)
        
        # If input is very similar to last one (< 0.01 change) but slightly different
        # It suggests an attacker is "walking" the decision boundary
        if 0 < avg_change < 0.01:
            return True
            
        return False

    def generate_adversarial_example(self, features: Dict, epsilon: float = 0.1) -> Dict:
        """
        Simulate an adversarial attack (FGSM-like) for testing/training robustness.
        Adds noise to numerical features in direction that might flip decision.
        """
        adv_features = features.copy()
        for key, value in adv_features.items():
            if isinstance(value, (int, float)):
                # Simulating gradient sign (random for demo)
                noise = epsilon * (1 if np.random.random() > 0.5 else -1)
                adv_features[key] += noise
        return adv_features

# Global instance
adversarial_guard = AdversarialDefender()
