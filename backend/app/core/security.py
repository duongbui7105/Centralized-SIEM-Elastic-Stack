"""Xác thực JWT HS256 & Phân quyền RBAC (admin / analyst) bằng thư viện chuẩn Python."""

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Optional
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from app.core.config import settings

_bearer_scheme = HTTPBearer(auto_error=False)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def create_access_token(username: str, role: str, full_name: str) -> str:
    """Tạo JWT chuẩn HS256 có thời hạn JWT_EXPIRE_MINUTES."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "role": role,
        "full_name": full_name,
        "iat": now,
        "exp": now + int(settings.JWT_EXPIRE_MINUTES) * 60,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(
        settings.JWT_SECRET_KEY.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_access_token(token: str) -> Dict[str, Any]:
    """Giải mã và kiểm tra chữ ký + hạn sử dụng của JWT HS256."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Định dạng token JWT không hợp lệ.")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _b64url_encode(
        hmac.new(
            settings.JWT_SECRET_KEY.encode("utf-8"),
            signing_input,
            hashlib.sha256,
        ).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise ValueError("Chữ ký JWT không hợp lệ.")

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Không thể giải mã nội dung JWT.") from exc

    if header.get("alg") != "HS256":
        raise ValueError("Thuật toán JWT không được hỗ trợ.")

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or int(exp) < int(time.time()):
        raise ValueError("Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.")

    if not payload.get("sub") or not payload.get("role"):
        raise ValueError("Token JWT thiếu thông tin định danh.")

    return payload


def authenticate_user(username: str, password: str) -> Optional[Dict[str, str]]:
    """Kiểm tra thông tin đăng nhập constant-time cho tài khoản SOC lab."""
    clean_user = (username or "").strip()
    clean_pass = password or ""
    accounts = [
        (settings.SOC_ADMIN_USERNAME, settings.SOC_ADMIN_PASSWORD, "admin", "SOC Administrator"),
        (settings.SOC_ANALYST_USERNAME, settings.SOC_ANALYST_PASSWORD, "analyst", "SOC Analyst"),
    ]
    for acc_user, acc_pass, role, full_name in accounts:
        user_ok = hmac.compare_digest(clean_user, acc_user)
        pass_ok = hmac.compare_digest(clean_pass, acc_pass)
        if user_ok and pass_ok:
            return {"username": acc_user, "role": role, "full_name": full_name}
    return None


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> Dict[str, str]:
    """Dependency bắt buộc xác thực JWT cho các endpoint thao tác/riêng tư."""
    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=401,
            detail="Vui lòng đăng nhập SOC để thực hiện thao tác này (thiếu Bearer Token).",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(credentials.credentials)
    except ValueError as exc:
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    return {
        "username": str(payload["sub"]),
        "role": str(payload["role"]),
        "full_name": str(payload.get("full_name") or payload["sub"]),
    }


async def require_admin(current_user: Dict[str, str] = Depends(get_current_user)) -> Dict[str, str]:
    """Dependency yêu cầu quyền admin (quản lý Detection Rules, bootstrap hệ thống)."""
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=403,
            detail="Chức năng này yêu cầu quyền Quản trị viên (admin).",
        )
    return current_user
