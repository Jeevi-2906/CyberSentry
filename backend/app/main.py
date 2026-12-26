from collections import defaultdict, deque
from contextlib import asynccontextmanager
import time
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from app.config import settings
from app.db_migrate import ensure_db_ready
from app.routes import (
    auth_routes,
    dashboard_routes,
    investigation_routes,
    dna_routes,
    network_routes,
    complaint_routes,
    alert_routes,
    evidence_routes,
    report_routes,
    settings_routes,
    intelligence_routes,
)
from app.services.monitoring_service import start_monitoring_scheduler

_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_db_ready()
    start_monitoring_scheduler()
    yield


app = FastAPI(
    title="CyberSentry API",
    description="Agentic AI for Cyber Patrolling and Digital Intelligence - TN Police Hackathon 2026",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def simple_rate_limiter(request: Request, call_next):
    if settings.app_env != "test":
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        bucket = _rate_buckets[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= settings.rate_limit_per_minute:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Try again shortly."})
        bucket.append(now)
    return await call_next(request)


app.mount("/screenshots", StaticFiles(directory=str(settings.screenshots_dir)), name="screenshots")

app.include_router(auth_routes.router)
app.include_router(dashboard_routes.router)
app.include_router(investigation_routes.router)
app.include_router(dna_routes.router)
app.include_router(network_routes.router)
app.include_router(complaint_routes.router)
app.include_router(alert_routes.router)
app.include_router(evidence_routes.router)
app.include_router(report_routes.router)
app.include_router(settings_routes.router)
app.include_router(intelligence_routes.router)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "CyberSentry", "version": "2.0.0"}
