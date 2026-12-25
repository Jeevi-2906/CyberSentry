from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from app.config import settings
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
)

app = FastAPI(
    title="ScamTrace AI API",
    description="AI-Based Cyber Patrolling and Digital Intelligence Platform - TN Police Hackathon 2026",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "ScamTrace AI"}
