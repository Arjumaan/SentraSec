"""
Authentication Routes
"""
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from datetime import timedelta
from typing import Dict

from core.security.auth import Token, create_access_token, get_current_user, TokenData
from core.security.encryption import verify_password, get_password_hash, crypto_engine
from config import get_settings

router = APIRouter()
settings = get_settings()

# Demo user storage (Replace with database in production)
# Storing HASHED passwords only
# admin / admin123
# analyst / analyst123
FAKE_USERS_DB = {
    "admin": {
        "username": "admin",
        "hashed_password": get_password_hash("admin123"), # In real app, this is in DB
        "role": "admin",
        "email": "admin@secure-system.internal"
    },
    "analyst": {
        "username": "analyst", 
        "hashed_password": get_password_hash("analyst123"),
        "role": "analyst",
        "email": "analyst@secure-system.internal"
    }
}

@router.post("/auth/token", response_model=Token, tags=["Authentication"])
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    """
    OAuth2 compatible token login, get an access token for future requests
    """
    user = FAKE_USERS_DB.get(form_data.username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["username"], "role": user["role"]},
        expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@router.get("/auth/me", response_model=TokenData, tags=["Authentication"])
async def read_users_me(current_user: TokenData = Depends(get_current_user)):
    """Get current user profile"""
    return current_user

@router.post("/auth/encrypt-test", tags=["Security Test"])
async def test_encryption(text: str, current_user: TokenData = Depends(get_current_user)):
    """Test the encryption engine (Admin only)"""
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
        
    encrypted = crypto_engine.encrypt(text, associated_data="test-context")
    decrypted = crypto_engine.decrypt(encrypted, associated_data="test-context")
    
    return {
        "original": text,
        "encrypted": encrypted,
        "decrypted": decrypted,
        "match": text == decrypted
    }
