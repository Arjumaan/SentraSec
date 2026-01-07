"""
Deception Technology Module (Honeytokens)
Manages decoy credentials, files, and network services.
"""
import uuid
import json
from typing import Dict, List, Optional
from datetime import datetime

class HoneyTokenManager:
    """
    Manages the lifecycle and detection of honeytokens (decoys)
    """
    def __init__(self):
        # In-memory storage for demo (use DB in production)
        self.active_decoys = {
            "api_keys": {},
            "files": {},
            "db_entries": {},
            "users": {}
        }
        self.initialize_default_decoys()

    def initialize_default_decoys(self):
        """Plant initial decoys"""
        # 1. Fake Admin API Key
        self.create_honey_token(
            token_type="api_key",
            value="sk_live_admin_8374928374_DONOTUSE",
            description="Fake Admin API Key leaked in comments"
        )
        
        # 2. Fake Database Credentials
        self.create_honey_token(
            token_type="db_entry",
            value="db_admin_backup:P@ssw0rd123!",
            description="Leaked DB credentials in config"
        )
        
        # 3. Honey User
        self.create_honey_token(
            token_type="user",
            value="admin_temp",
            description="Temporary admin account that should be inactive"
        )
        
        # 4. Canary File
        self.create_honey_token(
            token_type="file",
            value="/var/www/html/backup_2024.zip",
            description="Sensitive backup file in webroot"
        )

    def create_honey_token(self, token_type: str, value: str, description: str) -> Dict:
        """Register a new honeytoken"""
        token_id = str(uuid.uuid4())[:8]
        decoy = {
            "id": token_id,
            "type": token_type,
            "value": value,
            "description": description,
            "created_at": datetime.utcnow().isoformat(),
            "trigger_count": 0
        }
        
        if token_type == "api_key":
            self.active_decoys["api_keys"][value] = decoy
        elif token_type == "file":
            self.active_decoys["files"][value] = decoy
        elif token_type == "db_entry":
            self.active_decoys["db_entries"][value] = decoy
        elif token_type == "user":
            self.active_decoys["users"][value] = decoy
            
        return decoy

    def check_event(self, event: Dict) -> Optional[Dict]:
        """
        Check if an event triggered a honeytoken.
        Returns the decoy details if triggered, None otherwise.
        """
        # Check API Key usage
        auth_header = event.get("raw_data", {}).get("headers", {}).get("Authorization", "")
        if "Bearer" in auth_header:
            token = auth_header.split(" ")[1]
            if token in self.active_decoys["api_keys"]:
                return self._trigger(self.active_decoys["api_keys"][token], event)

        # Check File Access
        if event.get("event_type") == "file_access":
            path = event.get("raw_data", {}).get("file_path")
            if path in self.active_decoys["files"]:
                return self._trigger(self.active_decoys["files"][path], event)

        # Check User Login (Honey User)
        if event.get("event_type") == "login_attempt":
            username = event.get("user_id")
            if username in self.active_decoys["users"]:
                return self._trigger(self.active_decoys["users"][username], event)

        # Check DB Access (could be query content)
        if event.get("event_type") == "db_query":
            query = event.get("raw_data", {}).get("query", "")
            for secret, decoy in self.active_decoys["db_entries"].items():
                if secret in query:
                    return self._trigger(decoy, event)

        return None

    def _trigger(self, decoy: Dict, event: Dict) -> Dict:
        """Record trigger and return alert data"""
        decoy["trigger_count"] += 1
        return {
            "threat_type": "honeytoken_triggered",
            "confidence": 1.0, # 100% confidence
            "severity": "critical",
            "decoy_info": decoy,
            "source": event.get("source_ip") or event.get("user_id"),
            "explanation": f"Honeytoken '{decoy['description']}' was accessed. This is a confirmed intrusion."
        }
        
    def get_decoys(self) -> Dict:
        return self.active_decoys

# Global instance
deception_engine = HoneyTokenManager()
