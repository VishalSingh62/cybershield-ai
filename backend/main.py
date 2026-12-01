"""CyberShield AI — Enterprise SOC & Threat Intelligence Backend (FastAPI)."""

from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import alerts, analytics, anomaly, auth, dashboard, network, phishing, threats
from app.core.config import get_settings
from app.core.logging_config import logger
from app.database.seed import init_database
from ml.inference.predictor import inference_engine


settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Path(settings.UPLOAD_DIR).mkdir(parents=True, exist_ok=True)
    logger.info("Starting %s (%s)", settings.APP_NAME, settings.APP_ENV)
    logger.info("ML Model artifacts status: %s", inference_engine.get_loaded_status())
    init_database()
    logger.info("MySQL database cybershield_db verified and ML metrics synced.")
    yield
    logger.info("Shutting down %s", settings.APP_NAME)


app = FastAPI(
    title="CyberShield AI API",
    description=(
        "Enterprise-grade AI-Powered Cyber Threat Detection, Monitoring & Intelligence Platform "
        "featuring Network Intrusion Detection (CICIDS2017/UNSW-NB15), Static Phishing URL Analysis, "
        "Behavioral Anomaly Detection (Isolation Forest), SHAP Explainability, and SOC Alert Management."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception on %s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error occurred. Check backend logs for diagnostics."},
    )


app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(network.router)
app.include_router(phishing.router)
app.include_router(anomaly.router)
app.include_router(threats.router)
app.include_router(alerts.router)
app.include_router(analytics.router)


@app.get("/api/health", tags=["Health"])
def health_check():
    return {
        "status": "operational",
        "service": settings.APP_NAME,
        "models_ready": inference_engine.get_loaded_status(),
    }
