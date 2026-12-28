import asyncio
import json
import logging
from typing import Any, Dict, List, Optional
import httpx
from fastapi import HTTPException
from app.core.config import settings

logger = logging.getLogger("siem.es")


class ElasticsearchService:
    """
    Quản lý giao tiếp HTTP bất đồng bộ tới Elasticsearch 8.17.0 trên siem-server.
    Tự động hủy Socket TCP cũ bị "chết ngầm" (stale socket) sau khi treo máy (Idle/Standby)
    và tạo kết nối sạch mới kèm cơ chế Retry 3 lần theo bậc thang (0.4s -> 1.2s).
    """

    def __init__(self) -> None:
        self.base_url = settings.ES_URL.rstrip("/")
        self.auth = (
            (settings.ES_USER, settings.ES_PASSWORD)
            if settings.ES_USER and settings.ES_PASSWORD
            else None
        )
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            transport = httpx.AsyncHTTPTransport(retries=2)
            self._client = httpx.AsyncClient(
                auth=self.auth,
                timeout=httpx.Timeout(connect=5.0, read=12.0, write=12.0, pool=5.0),
                limits=httpx.Limits(
                    max_keepalive_connections=10,
                    max_connections=40,
                    keepalive_expiry=12.0,  # Hủy sớm socket rảnh sau 12s để tránh dùng phải socket chết khi treo máy
                ),
                transport=transport,
                trust_env=False,
            )
        return self._client

    async def close(self) -> None:
        client = self._client
        self._client = None
        if client and not client.is_closed:
            try:
                await client.aclose()
            except Exception:
                pass

    async def request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Gửi request JSON tới Elasticsearch, tự động làm mới Connection Pool nếu socket cũ bị ngắt sau khi treo máy."""
        url = f"{self.base_url}/{path.lstrip('/')}"
        last_exc: Optional[Exception] = None

        for attempt in range(2):
            try:
                client = self._get_client()
                resp = await client.request(method, url, json=json_body, params=params)
                if resp.status_code == 404:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Không tìm thấy tài nguyên trên Elasticsearch: {path}",
                    )
                if resp.status_code >= 400:
                    raise HTTPException(
                        status_code=502,
                        detail=f"Lỗi truy vấn Elasticsearch (HTTP {resp.status_code}): {resp.text[:400]}",
                    )
                return resp.json()
            except httpx.RequestError as exc:
                last_exc = exc
                # Đóng bỏ hoàn toàn Pool cũ (có thể chứa socket TCP bị đứt khi máy nghỉ) để lần lặp sau mở socket mới tinh
                await self.close()
                if attempt == 0:
                    delay = 0.5
                    logger.warning(
                        "Socket ES bị ngắt/trễ sau khi nghỉ (%s tại %s), làm mới kết nối và thử lại sau %.1fs...",
                        type(exc).__name__,
                        path,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue

        err_type = type(last_exc).__name__ if last_exc else "RequestError"
        err_msg = str(last_exc) if (last_exc and str(last_exc)) else "Máy ảo chưa phản hồi kịp sau khi nghỉ (Timeout)"
        raise HTTPException(
            status_code=503,
            detail=f"Không thể kết nối tới Elasticsearch tại {self.base_url} ({err_type}: {err_msg})",
        )

    async def exists(self, path: str) -> bool:
        """Kiểm tra sự tồn tại của Index, Template hoặc Document qua HTTP HEAD (có tự làm mới socket)."""
        url = f"{self.base_url}/{path.lstrip('/')}"
        for attempt in range(2):
            try:
                client = self._get_client()
                resp = await client.head(url)
                return resp.status_code == 200
            except httpx.RequestError:
                await self.close()
                if attempt == 0:
                    await asyncio.sleep(0.4)
        return False

    async def bulk(self, operations: List[Dict[str, Any]], refresh: bool = False) -> Dict[str, Any]:
        """Thực thi Elasticsearch _bulk API bằng định dạng NDJSON."""
        if not operations:
            return {"errors": False, "items": []}

        ndjson_lines = [json.dumps(op, ensure_ascii=False) for op in operations]
        payload = "\n".join(ndjson_lines) + "\n"
        url = f"{self.base_url}/_bulk"
        params = {"refresh": "true"} if refresh else None
        last_exc: Optional[Exception] = None

        for attempt in range(2):
            try:
                client = self._get_client()
                resp = await client.post(
                    url,
                    content=payload.encode("utf-8"),
                    headers={"Content-Type": "application/x-ndjson"},
                    params=params,
                )
                if resp.status_code >= 400:
                    logger.error("Elasticsearch _bulk lỗi HTTP %s: %s", resp.status_code, resp.text[:400])
                    raise HTTPException(
                        status_code=502,
                        detail=f"Lỗi ghi _bulk Elasticsearch (HTTP {resp.status_code}): {resp.text[:300]}",
                    )
                return resp.json()
            except httpx.RequestError as exc:
                last_exc = exc
                await self.close()
                if attempt == 0:
                    await asyncio.sleep(0.5)
                    continue

        err_type = type(last_exc).__name__ if last_exc else "RequestError"
        raise HTTPException(
            status_code=503,
            detail=f"Không thể kết nối tới Elasticsearch khi ghi _bulk ({err_type}: {str(last_exc) or 'Timeout'})",
        )


es_service = ElasticsearchService()
