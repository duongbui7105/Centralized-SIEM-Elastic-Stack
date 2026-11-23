from typing import Any, Dict, Optional
import httpx
from fastapi import HTTPException
from app.core.config import settings


class ElasticsearchService:
    """Quản lý giao tiếp HTTP tới Elasticsearch trên siem-server."""

    def __init__(self) -> None:
        self.base_url = settings.ES_URL.rstrip("/")
        self.auth = (
            (settings.ES_USER, settings.ES_PASSWORD)
            if settings.ES_USER and settings.ES_PASSWORD
            else None
        )

    async def request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        try:
            async with httpx.AsyncClient(timeout=10.0, auth=self.auth) as client:
                resp = await client.request(method, url, json=json_body, params=params)
                if resp.status_code == 404:
                    raise HTTPException(status_code=404, detail="Không tìm thấy bản ghi hoặc index trên Elasticsearch.")
                if resp.status_code >= 400:
                    raise HTTPException(
                        status_code=502,
                        detail=f"Lỗi truy vấn Elasticsearch (HTTP {resp.status_code}): {resp.text[:300]}",
                    )
                return resp.json()
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Không thể kết nối tới Elasticsearch tại {self.base_url}: {str(exc)}",
            )


es_service = ElasticsearchService()
