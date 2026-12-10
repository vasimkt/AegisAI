import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.admin_routes import router as admin_router
from app.api.analyst_routes import router as analyst_router
from app.api.auth_routes import router as auth_router
from app.api.monitor_routes import router as monitor_router
from app.api.user_routes import router as user_router
from app.core.config import PROJECT_ROOT, get_settings
from app.db.database import Base, SessionLocal, engine, ensure_database_exists
from app.ml.train_models import train_all_models
from app.services.mptc_watchdog import run_mptc_watchdog_cycle
from app.services.seed import seed_initial_data


def _run_watchdog_once() -> None:
    db = SessionLocal()
    try:
        run_mptc_watchdog_cycle(db, trigger="auto")
    except Exception:
        db.rollback()
    finally:
        db.close()


async def _watchdog_loop(stop_event: asyncio.Event, interval_seconds: int) -> None:
    await asyncio.to_thread(_run_watchdog_once)
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(5, interval_seconds))
        except asyncio.TimeoutError:
            await asyncio.to_thread(_run_watchdog_once)


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_database_exists()
    Base.metadata.create_all(bind=engine)
    train_all_models(force=False)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()

    cfg = get_settings()
    stop_event = asyncio.Event()
    watchdog_task = None
    if cfg.mptc_monitor_enabled:
        watchdog_task = asyncio.create_task(_watchdog_loop(stop_event, cfg.mptc_poll_interval_seconds))

    try:
        yield
    finally:
        stop_event.set()
        if watchdog_task:
            watchdog_task.cancel()
            try:
                await watchdog_task
            except asyncio.CancelledError:
                pass


settings = get_settings()
app = FastAPI(
    title="AegisAI Cyber Defence & MPTC Integrated SOC API",
    version="1.1.0",
    description="Unified AI phishing detection, network intrusion monitoring, behavioral log anomaly detection, MPTC college portal watchdog, and correlation platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=("*" not in settings.cors_origin_list),
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(user_router)
app.include_router(analyst_router)
app.include_router(admin_router)
app.include_router(monitor_router)


FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"
FRONTEND_ASSETS = FRONTEND_DIST / "assets"
if FRONTEND_ASSETS.is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_ASSETS)), name="spa-assets")


@app.get("/api")
def api_root():
    return {
        "name": "AegisAI Platform API",
        "status": "running",
        "docs_url": "/docs",
    }


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/") or full_path == "api":
        raise HTTPException(status_code=404, detail="API endpoint not found.")
    index_file = FRONTEND_DIST / "index.html"
    if index_file.is_file():
        return FileResponse(str(index_file))
    return {"name": "AegisAI Platform API", "status": "running", "docs_url": "/docs"}
