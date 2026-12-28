"""Thu thập chỉ số tài nguyên thực tế (CPU / RAM / JVM Heap / Disk) cho Backend Host và siem-server."""

import ctypes
import os
import platform
import shutil
import time
from typing import Any, Dict, Optional, Tuple
from app.services.es_service import es_service

_START_TIME = time.monotonic()
_prev_cpu_times: Optional[Tuple[int, int, int]] = None


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_uint32),
        ("dwHighDateTime", ctypes.c_uint32),
    ]


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


def _filetime_to_int(ft: _FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def _read_windows_cpu_times() -> Optional[Tuple[int, int, int]]:
    if platform.system().lower() != "windows":
        return None
    try:
        idle = _FILETIME()
        kernel = _FILETIME()
        user = _FILETIME()
        ok = ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle),
            ctypes.byref(kernel),
            ctypes.byref(user),
        )
        if not ok:
            return None
        return (_filetime_to_int(idle), _filetime_to_int(kernel), _filetime_to_int(user))
    except Exception:
        return None


def _get_windows_cpu_percent() -> Optional[float]:
    global _prev_cpu_times
    if platform.system().lower() != "windows":
        return None

    first = _prev_cpu_times
    if first is None:
        first = _read_windows_cpu_times()
        if first is None:
            return None
        time.sleep(0.12)

    second = _read_windows_cpu_times()
    if second is None:
        return None
    _prev_cpu_times = second

    idle_delta = second[0] - first[0]
    kernel_delta = second[1] - first[1]
    user_delta = second[2] - first[2]
    total_delta = kernel_delta + user_delta
    if total_delta <= 0:
        return 0.0
    busy = max(0, total_delta - idle_delta)
    return round(min(100.0, (busy / total_delta) * 100.0), 1)


def _get_windows_memory() -> Dict[str, Optional[float]]:
    if platform.system().lower() != "windows":
        return {"ram_total_gb": None, "ram_used_gb": None, "ram_percent": None}
    try:
        stat = _MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        ok = ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
        if not ok:
            return {"ram_total_gb": None, "ram_used_gb": None, "ram_percent": None}
        total_bytes = stat.ullTotalPhys
        avail_bytes = stat.ullAvailPhys
        used_bytes = max(0, total_bytes - avail_bytes)
        return {
            "ram_total_gb": round(total_bytes / (1024 ** 3), 2),
            "ram_used_gb": round(used_bytes / (1024 ** 3), 2),
            "ram_percent": round(float(stat.dwMemoryLoad), 1),
        }
    except Exception:
        return {"ram_total_gb": None, "ram_used_gb": None, "ram_percent": None}


def get_local_host_metrics() -> Dict[str, Any]:
    """Lấy chỉ số tài nguyên thực tế của máy Host chạy FastAPI Backend."""
    mem = _get_windows_memory()
    disk_total_gb: Optional[float] = None
    disk_used_gb: Optional[float] = None
    disk_percent: Optional[float] = None
    try:
        du = shutil.disk_usage(".")
        disk_total_gb = round(du.total / (1024 ** 3), 2)
        disk_used_gb = round(du.used / (1024 ** 3), 2)
        disk_percent = round((du.used / du.total) * 100.0, 1) if du.total > 0 else 0.0
    except Exception:
        pass

    return {
        "available": True,
        "platform": f"{platform.system()} {platform.release()}",
        "cpu_cores": os.cpu_count() or 1,
        "cpu_percent": _get_windows_cpu_percent(),
        "ram_total_gb": mem["ram_total_gb"],
        "ram_used_gb": mem["ram_used_gb"],
        "ram_percent": mem["ram_percent"],
        "disk_total_gb": disk_total_gb,
        "disk_used_gb": disk_used_gb,
        "disk_percent": disk_percent,
        "uptime_seconds": int(time.monotonic() - _START_TIME),
    }


async def get_es_node_metrics() -> Dict[str, Any]:
    """Lấy chỉ số OS CPU / RAM / JVM Heap / Disk thực tế từ Elasticsearch Node trên siem-server."""
    try:
        res = await es_service.request("GET", "/_nodes/stats/os,jvm,fs,process")
        nodes = res.get("nodes") or {}
        if not nodes:
            return {"available": False}
        node = next(iter(nodes.values()))
        os_info = node.get("os") or {}
        os_cpu = os_info.get("cpu") or {}
        os_mem = os_info.get("mem") or {}
        jvm_mem = (node.get("jvm") or {}).get("mem") or {}
        fs_total = (node.get("fs") or {}).get("total") or {}

        ram_total_bytes = int(os_mem.get("total_in_bytes") or 0)
        ram_used_bytes = int(os_mem.get("used_in_bytes") or 0)
        jvm_used_bytes = int(jvm_mem.get("heap_used_in_bytes") or 0)
        jvm_max_bytes = int(jvm_mem.get("heap_max_in_bytes") or 0)
        fs_total_bytes = int(fs_total.get("total_in_bytes") or 0)
        fs_free_bytes = int(fs_total.get("available_in_bytes") or fs_total.get("free_in_bytes") or 0)
        fs_used_bytes = max(0, fs_total_bytes - fs_free_bytes)

        return {
            "available": True,
            "node_name": node.get("name"),
            "cpu_percent": os_cpu.get("percent"),
            "ram_total_gb": round(ram_total_bytes / (1024 ** 3), 2) if ram_total_bytes > 0 else None,
            "ram_used_gb": round(ram_used_bytes / (1024 ** 3), 2) if ram_total_bytes > 0 else None,
            "ram_percent": os_mem.get("used_percent"),
            "jvm_heap_used_mb": round(jvm_used_bytes / (1024 ** 2), 1) if jvm_used_bytes > 0 else None,
            "jvm_heap_max_mb": round(jvm_max_bytes / (1024 ** 2), 1) if jvm_max_bytes > 0 else None,
            "jvm_heap_percent": jvm_mem.get("heap_used_percent"),
            "disk_total_gb": round(fs_total_bytes / (1024 ** 3), 2) if fs_total_bytes > 0 else None,
            "disk_used_gb": round(fs_used_bytes / (1024 ** 3), 2) if fs_total_bytes > 0 else None,
            "disk_percent": round((fs_used_bytes / fs_total_bytes) * 100.0, 1) if fs_total_bytes > 0 else None,
        }
    except Exception:
        return {"available": False}
