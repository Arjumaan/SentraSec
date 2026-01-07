from .main_routes import router as main_router
from .auth_routes import router as auth_router
from .advanced_routes import router as advanced_routes

__all__ = ["main_router", "auth_router", "advanced_routes"]
