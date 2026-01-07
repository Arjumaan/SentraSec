"""
Core Security Module
Implements AES-256-GCM Encryption and Secure Hashing
"""
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.exceptions import InvalidTag
from typing import Tuple, Optional
import secrets
from passlib.context import CryptContext

# Password Hashing context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class CryptoEngine:
    """
    AES-256-GCM Encryption Engine
    Provides authenticated encryption with associated data (AEAD)
    """
    
    def __init__(self, master_key: str = None):
        # In production, master_key should come from a secure KMS or HSM
        # For this setup, we derive it from the env var or generate one
        key_material = master_key or os.getenv("SECRET_KEY", "fallback-insecure-key-change-immediately")
        
        # Derive a 256-bit key using PBKDF2
        # Salt should ideally be unique per key, but fixed for master key derivation here
        salt = b'ai-threat-detection-system-salt' 
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        self.key = kdf.derive(key_material.encode())
        self.aesgcm = AESGCM(self.key)

    def encrypt(self, plaintext: str, associated_data: str = None) -> str:
        """
        Encrypts data using AES-256-GCM
        """
        if not plaintext:
            return ""
            
        nonce = os.urandom(12) # NIST recommended nonce size for GCM
        data = plaintext.encode('utf-8')
        aad = associated_data.encode('utf-8') if associated_data else None
        
        ciphertext = self.aesgcm.encrypt(nonce, data, aad)
        
        # Format: base64(nonce + ciphertext)
        combined = nonce + ciphertext
        return base64.b64encode(combined).decode('utf-8')

    def decrypt(self, encrypted_data: str, associated_data: str = None) -> str:
        """
        Decrypts data and verifies integrity
        """
        if not encrypted_data:
            return ""
            
        try:
            combined = base64.b64decode(encrypted_data)
            nonce = combined[:12]
            ciphertext = combined[12:]
            aad = associated_data.encode('utf-8') if associated_data else None
            
            plaintext = self.aesgcm.decrypt(nonce, ciphertext, aad)
            return plaintext.decode('utf-8')
            
        except InvalidTag:
            # Integrity check failed - potential tampering detected
            raise SecurityException("Integrity check failed: Data tampering detected")
        except Exception as e:
            raise SecurityException(f"Decryption failed: {str(e)}")

class SecurityException(Exception):
    pass

def get_password_hash(password: str) -> str:
    """Secure password hashing using bcrypt"""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against hash"""
    return pwd_context.verify(plain_password, hashed_password)

# Global crypto instance
crypto_engine = CryptoEngine()
