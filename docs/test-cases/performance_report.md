# BÁO CÁO ĐO ĐẠC HIỆU NĂNG & ĐỘ TRỄ THỰC TẾ (WEEK 5 BENCHMARK)

> **Thời điểm đo (UTC):** `2026-12-28T17:43:54.606755+00:00`  
> **Cụm Elasticsearch:** `http://192.168.56.10:9200` (`docker-cluster`, `yellow`, active shards: `41`, unassigned: `2`)  
> **Nguồn số liệu:** 100% dữ liệu thật truy vấn trực tiếp từ hệ thống Lab, lưu tại `docs/test-cases/benchmark_metrics_latest.json`.

---

## 1. Tổng quan Khối lượng Dữ liệu & Hiệu quả Lọc nhiễu

| Chỉ số | Giá trị thực tế | Ghi chú kỹ thuật |
| :--- | ---: | :--- |
| **Tổng Raw Documents (`filebeat-*`)** | `35,017` | Toàn bộ dữ liệu gốc lưu bất biến |
| **Tổng Normalized Events (`siem-events-*`)** | `30,830` | Dữ liệu sạch đã chuẩn hóa ECS |
| **Chênh lệch lọc nhiễu & tồn chờ xử lý** | `4,187` (`11.96%`) | Tự lọc log `filebeat[` (30s) & Suricata `stats` (8s) |
| **Tổng Security Alerts (`siem-alerts`)** | `152` | Cảnh báo bền vững (đã qua deduplication) |
| **Tổng Detection/Correlation Rules (`siem-rules`)** | `10` | 10 Built-in Rules (`RULE-001` → `RULE-010`) |

### Phân bố Events theo Nguồn Log (`log_group`)

| Nguồn log | Số bản ghi chuẩn hóa |
| :--- | ---: |
| `syslog` | `27,405` |
| `suricata` | `2,232` |
| `auth` | `1,131` |
| `ufw` | `62` |

### Tình trạng Các Indices trong Elasticsearch

| Index | Health | Docs count | Dung lượng |
| :--- | :---: | ---: | ---: |
| `.ds-filebeat-8.17.0-2026.11.16-000001` | `yellow` | `33535` | `13.9mb` |
| `.ds-filebeat-8.17.0-2026.12.18-000002` | `yellow` | `1482` | `1.6mb` |
| `siem-alerts` | `green` | `354` | `265kb` |
| `siem-events-2026.11` | `green` | `14020` | `5mb` |
| `siem-events-2026.12` | `green` | `16810` | `5.8mb` |
| `siem-rules` | `green` | `10` | `119.4kb` |
| `siem-state` | `green` | `1` | `40.8kb` |

---

## 2. Thống kê Cảnh báo (`siem-alerts`)

| Mã Rule | Số Alerts |
| :--- | ---: |
| `RULE-001` | `6` |
| `RULE-002` | `1` |
| `RULE-003` | `1` |
| `RULE-004` | `15` |
| `RULE-005` | `98` |
| `RULE-007` | `9` |
| `RULE-008` | `14` |
| `RULE-009` | `3` |
| `RULE-010` | `5` |

- **Theo cấp độ (`rule_type`):** `{"single": 147, "threshold": 4, "sequence": 1}`
- **Theo mức độ (`severity`):** `{"Medium": 98, "Low": 21, "High": 18, "Critical": 15}`
- **Theo trạng thái (`status`):** `{"New": 152}`

---

## 3. Đo lường Độ trễ Xử lý (`ingestion_lag_ms` & `detection_lag_ms`)

> **Lưu ý học thuật:** Các lô đọc bù lịch sử khi mới khởi động Filebeat/Worker có độ trễ lớn theo tuổi log cũ. Do đó bảng dưới tách rõ **Luồng trực tuyến ổn định (Steady-state)** để đánh giá đúng hiệu năng thời gian thực.

| Chỉ số độ trễ (Luồng trực tuyến) | Mẫu | Min (ms) | Avg (ms) | Median P50 (ms) | P95 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`ingestion_lag_ms`** (`≤ 60.000 ms`) | `15,639` | `0.0` | `5847.9` | `5744.8` | `13309.8` | `53579.0` |
| **`detection_lag_ms`** (`≤ 120.000 ms`) | `60` | `460.0` | `12615.5` | `13335.5` | `18310.4` | `23286.0` |

- *Ghi chú toàn bộ mẫu:* `ingestion_lag_ms` tất cả `30,830` mẫu (min `0.0` ms, max `511694232.0` ms); `detection_lag_ms` tất cả `152` mẫu (min `460.0` ms, max `1277897857.0` ms).

---

## 4. Tốc độ Phản hồi Truy vấn Elasticsearch (Trung bình 5 lần chạy)

| Truy vấn API lõi | Số lần chạy | Min (ms) | Avg (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: |
| **Overview Dashboard Aggs** | `5` | `25.86` | `50.0` | `85.71` |
| **Network Analytics (8 Aggs + 60 docs)** | `5` | `37.73` | `47.78` | `65.59` |
| **Security Events Paginated (20 docs)** | `5` | `11.04` | `18.13` | `30.69` |
| **Security Alerts List (100 docs)** | `5` | `11.16` | `18.81` | `28.83` |

---

## 5. Tài nguyên Hệ thống tại Thời điểm Đo

| Máy chủ | CPU (%) | RAM sử dụng | JVM Heap (ES) | Disk sử dụng |
| :--- | ---: | ---: | ---: | ---: |
| **`siem-server` (`.56.10`)** | `2%` | `2.26 / 3.82 GB (59%)` | `211.7 / 1024.0 MB (20%)` | `10.07 / 53.83 GB (18.7%)` |
| **`Windows Host` (`.56.1`)** | `15.5%` (`20` cores) | `14.65 / 15.63 GB (93.0%)` | `N/A` | `356.92 / 451.37 GB (79.1%)` |

---

## 6. Cách chạy lại phép đo

```powershell
cd "$HOME\SIEM-Project\backend"
.\.venv\Scripts\python.exe scripts\collect_performance_metrics.py
```
