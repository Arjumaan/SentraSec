"""
Natural Language Threat Hunting Engine (GenAI Interface)
Translates English questions into structured Query DSL
"""
import re
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta

class QueryIntent:
    SEARCH_EVENTS = "search_events"
    SEARCH_THREATS = "search_threats"
    GET_STATS = "get_stats"
    UNKNOWN = "unknown"

class NLQueryEngine:
    """
    Parses natural language into structured threat hunting queries.
    Simulates GenAI capabilities using advanced pattern matching.
    """
    
    def __init__(self):
        self.intent_patterns = {
            QueryIntent.SEARCH_EVENTS: [
                r"show (me )?events", r"find events", r"list events", r"search logs",
                r"who logged in", r"traffic from"
            ],
            QueryIntent.SEARCH_THREATS: [
                r"show (me )?threats", r"list attacks", r"find incidents", r"active threats",
                r"what happened"
            ],
            QueryIntent.GET_STATS: [
                r"how many", r"count of", r"statistics", r"summary"
            ]
        }
        
        self.entity_extractors = {
            "source_ip": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            "user_id": r"user (\w+)|for (\w+)",
            "country": r"from (China|Russia|Ukraine|US|USA|Germany|unknown)",
            "severity": r"(critical|high|medium|low) severity",
            "threat_type": r"(brute force|port scan|malware|ransomware)"
        }
        
    def parse_query(self, query: str) -> Dict[str, Any]:
        """
        Convert NL string to structured query object
        Example: "Show me critical threats from China in the last 24 hours"
        """
        query = query.lower()
        intent = self._detect_intent(query)
        filters = self._extract_entities(query)
        time_range = self._extract_time(query)
        
        # Merge time into filters
        if time_range:
            filters.update(time_range)
            
        return {
            "intent": intent,
            "structured_query": filters,
            "original_query": query,
            "explanation": self._generate_explanation(intent, filters)
        }

    def _detect_intent(self, query: str) -> str:
        for intent, patterns in self.intent_patterns.items():
            for pattern in patterns:
                if re.search(pattern, query):
                    return intent
        return QueryIntent.UNKNOWN

    def _extract_entities(self, query: str) -> Dict[str, Any]:
        filters = {}
        
        # IP Address
        ip_match = re.search(self.entity_extractors["source_ip"], query)
        if ip_match:
            filters["source_ip"] = ip_match.group(0)
            
        # User
        user_match = re.search(self.entity_extractors["user_id"], query)
        if user_match:
            filters["user_id"] = user_match.group(1) or user_match.group(2)
            
        # Country (Simulated GeoIP)
        country_match = re.search(self.entity_extractors["country"], query)
        if country_match:
            # In a real system, would map Country -> IP Ranges
            filters["country"] = country_match.group(1)
            
        # Severity
        sev_match = re.search(self.entity_extractors["severity"], query)
        if sev_match:
            filters["severity"] = sev_match.group(1)
            
        # Threat Type
        type_match = re.search(self.entity_extractors["threat_type"], query)
        if type_match:
            filters["threat_type"] = type_match.group(1).replace(" ", "_")
            
        return filters

    def _extract_time(self, query: str) -> Optional[Dict]:
        now = datetime.utcnow()
        if "last 24 hours" in query or "today" in query:
             return {"start_time": (now - timedelta(hours=24)).isoformat()}
        if "last hour" in query:
             return {"start_time": (now - timedelta(hours=1)).isoformat()}
        if "last 7 days" in query or "week" in query:
             return {"start_time": (now - timedelta(days=7)).isoformat()}
        return None

    def _generate_explanation(self, intent: str, filters: Dict) -> str:
        if intent == QueryIntent.UNKNOWN:
            return "I couldn't understand the specific intent. searching all data."
            
        parts = [f"Searching for {intent.replace('_', ' ')}"]
        if filters:
            parts.append("where:")
            for k, v in filters.items():
                parts.append(f"{k} is '{v}'")
                
        return " ".join(parts)

# Global Instance
nl_engine = NLQueryEngine()
