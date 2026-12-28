"""Tiện ích chuẩn hóa bộ lọc khung thời gian toàn cục cho truy vấn Elasticsearch."""

from typing import Any, Dict, Optional, Tuple

TIME_RANGE_MAP: Dict[str, Tuple[Optional[str], str]] = {
    "15m": ("now-15m", "1m"),
    "1h": ("now-1h", "5m"),
    "6h": ("now-6h", "30m"),
    "24h": ("now-24h", "1h"),
    "7d": ("now-7d", "6h"),
    "all": (None, "1h"),
}


def resolve_time_range(time_range: Optional[str]) -> Tuple[Optional[str], str]:
    """Trả về cặp (es_gte_expr, histogram_interval) tương ứng với khung thời gian chọn trên UI."""
    key = (time_range or "all").strip().lower()
    return TIME_RANGE_MAP.get(key, (None, "1h"))


def build_time_filter(field: str, time_range: Optional[str]) -> Optional[Dict[str, Any]]:
    """Tạo clause Elasticsearch range filter cho trường thời gian nếu không phải 'all'."""
    gte_expr, _ = resolve_time_range(time_range)
    if not gte_expr:
        return None
    return {"range": {field: {"gte": gte_expr}}}
