"""Pydantic Schemas cho chức năng Tạo mới và Chỉnh sửa Detection/Correlation Rules."""

from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class RuleUpsertPayload(BaseModel):
    id: Optional[str] = Field(None, description="Mã Rule tùy chọn (bỏ trống sẽ tự sinh RULE-CUSTOM-xxx)")
    name: str = Field(..., min_length=3, max_length=200)
    description: str = Field("", max_length=1000)
    log_source: str = Field("/var/log/auth.log")
    rule_type: str = Field("single", description="single | threshold | sequence")
    severity: str = Field("Medium", description="Critical | High | Medium | Low")
    conditions: Optional[Dict[str, Any]] = None
    sequence_stage_a: Optional[Dict[str, Any]] = None
    sequence_stage_b: Optional[Dict[str, Any]] = None
    group_by_field: str = Field("source_ip")
    threshold_count: int = Field(1, ge=1, le=1000)
    window_seconds: int = Field(60, ge=10, le=86400)
    cooldown_seconds: int = Field(60, ge=10, le=86400)
    enabled: bool = True
