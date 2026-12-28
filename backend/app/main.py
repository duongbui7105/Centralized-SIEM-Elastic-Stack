import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.api.routes import router
from app.services.es_service import es_service
from app.siem.worker import siem_worker

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Khởi động Background SIEM Worker (tự kiểm tra Index & chuẩn hóa dưới nền, không chặn FastAPI)."""
    siem_worker.start()
    try:
        yield
    finally:
        await siem_worker.stop()
        await es_service.close()


app = FastAPI(
    title="Centralized SIEM & Network Security Monitoring API",
    version="2.0.0",
    description="Backend FastAPI & Core SIEM Engine kết nối Elasticsearch 8.17.0.",
    lifespan=lifespan,
)

origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
