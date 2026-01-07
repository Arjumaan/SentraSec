"""
Advanced Security Features API Routes
Exposes Honeytokens, GenAI Search, Blockchain Logs, and Isolation
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Dict, List, Optional

from core.security.auth import get_current_user, get_current_admin, TokenData
from core.deception.honeytoken_manager import deception_engine
from core.security.blockchain_logger import immutable_logger
from core.response.isolation import isolation_mgr
from api.routes.query_engine import nl_engine

router = APIRouter(prefix="/advanced", tags=["Advanced Defense"])

# --- Deception Technology ---
@router.get("/decoys", response_model=Dict)
async def get_decoys(current_user: TokenData = Depends(get_current_admin)):
    """List all active honeytokens (Admin only)"""
    return deception_engine.get_decoys()

@router.post("/decoys/create")
async def create_decoy(token_type: str, value: str, description: str, current_user: TokenData = Depends(get_current_admin)):
    """Plant a new honeytoken"""
    return deception_engine.create_honey_token(token_type, value, description)

# --- GenAI Threat Hunting ---
@router.post("/hunt")
async def threat_hunt(query: str, current_user: TokenData = Depends(get_current_user)):
    """
    Explore data using natural language.
    Example: 'Show critical threats from China'
    """
    parsed = nl_engine.parse_query(query)
    
    # In a real system, we would take parsed['structured_query'] 
    # and execute it against the database here.
    # For demo, we return the parsed intent.
    return {
        "analysis": parsed,
        "status": "query_parsed",
        "mock_results": [
            {"id": "th-1", "type": "simulated_result", "match_score": 0.98}
        ]
    }

# --- Blockchain Audit ---
@router.get("/audit-log")
async def get_audit_trail(current_user: TokenData = Depends(get_current_admin)):
    """Retrieve the immutable blockchain ledger"""
    is_valid = immutable_logger.is_chain_valid()
    return {
        "chain_length": len(immutable_logger.chain),
        "is_integrity_verified": is_valid,
        "blocks": [
            {
                "index": b.index,
                "hash": b.hash,
                "prev": b.previous_hash,
                "data": b.data,
                "timestamp": b.timestamp
            } for b in immutable_logger.chain[-10:] # Last 10 blocks
        ]
    }

# --- Micro-Segmentation ---
@router.post("/isolate")
async def isolate_host(ip: str, reason: str, current_user: TokenData = Depends(get_current_admin)):
    """
    Emergency: Isolate a compromised host (Micro-segmentation)
    """
    result = isolation_mgr.isolate_host(ip, reason)
    
    # Log to blockchain
    immutable_logger.log_event(
        "host_isolation", 
        {"ip": ip, "reason": reason, "admin": current_user.username},
        user_id=current_user.username
    )
    
    return result
