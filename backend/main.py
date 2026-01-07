"""
AI-Driven Threat Detection System - Main Application
FastAPI backend server
"""
import os
import sys
from pathlib import Path

# Add backend to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import uvicorn

from config import get_settings, ensure_directories
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from api.routes import main_router, auth_router, advanced_routes
from api.websocket import websocket_endpoint

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events"""
    # Startup
    ensure_directories()
    print("🛡️ SentraSec Defense System Starting...")
    print("🔒 Security Modules Loaded (AES-256-GCM + Blockchain)")
    print("🕸️ Deception Engine Active (Honeytokens Planted)")
    print("📊 Initializing detection pipeline...")
    yield
    # Shutdown
    print("👋 Shutting down...")


# Initialize FastAPI app
settings = get_settings()

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

app = FastAPI(
    title="SentraSec",
    version=settings.APP_VERSION,
    description="""
    ## SentraSec
    
    **Behavioral Intelligence for Modern Defense**
    
    SentraSec is an AI-driven threat detection and response platform that uses behavioral intelligence 
    and explainable AI to detect known, unknown, and advanced cyber threats in real time.
    
    ### Security Features
    - 🔒 **AES-256-GCM Encryption** - Military-grade data protection
    - 🔑 **JWT Authentication** - Role-based access control
    - 🛡️ **Security Headers** - HSTS, XSS protection, NoSniff
    - ⛓️ **Blockchain Audit** - Immutable ledger
    
    ### Features
    - 🔍 **Multi-source Data Ingestion** - Network, endpoint, identity telemetry
    - 🧠 **AI/ML Detection Engine** - Signature, supervised, and unsupervised detection
    - 📊 **Risk Scoring & Explainability** - Transparent threat prioritization
    - ⚡ **Real-time Alerting** - WebSocket-based live updates
    - 🎯 **SOC Dashboard** - Comprehensive security operations center
    """,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Security Middleware
app.add_middleware(SecurityHeadersMiddleware)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["Authorization", "Content-Type", "X-User-Agent"],
)

# Include API routes
app.include_router(auth_router, prefix="/api/v1")
app.include_router(main_router, prefix="/api/v1")
app.include_router(advanced_routes, prefix="/api/v1")


# WebSocket endpoint
@app.websocket("/ws/{channel}")
async def websocket_route(websocket: WebSocket, channel: str = "dashboard"):
    """WebSocket endpoint for real-time updates"""
    await websocket_endpoint(websocket, channel)


# Health check
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "SentraSec",
        "tagline": "Behavioral Intelligence for Modern Defense",
        "version": settings.APP_VERSION
    }


# Root endpoint
@app.get("/")
async def root():
    """Root endpoint with API info"""
    return {
        "name": "SentraSec",
        "tagline": "Behavioral Intelligence for Modern Defense",
        "version": settings.APP_VERSION,
        "docs": "/docs",
        "health": "/health",
        "api": "/api/v1"
    }


if __name__ == "__main__":
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║                 🛡️  SENTRASEC AI DEFENSE  🛡️                  ║
    ╠═══════════════════════════════════════════════════════════════╣
    ║          Behavioral Intelligence for Modern Defense           ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        log_level="info"
    )
