# Hạ tầng Máy ảo Lab (VirtualBox Infrastructure Configuration)

Thư mục này lưu trữ toàn bộ cấu hình hạ tầng của 2 máy ảo Ubuntu Server 24.04.5 LTS trong môi trường Lab (theo phương pháp *Infrastructure as Code*), giúp tái tạo hoặc kiểm chứng cấu hình máy ảo mà không cần đẩy file ổ cứng ảo (`.vdi`/`.ova` nặng hàng chục GB) lên GitHub.

## 1. Thông số Mạng Host-only (`192.168.56.0/24`)

| Máy | Hệ điều hành | Địa chỉ IP Host-only | Tệp cấu hình trong thư mục này |
|---|---|---|---|
| **`siem-server`** | Ubuntu Server 24.04.5 LTS | `192.168.56.10` | `siem-server/docker-compose.yml` |
| **`network-lab`** | Ubuntu Server 24.04.5 LTS | `192.168.56.20` | `network-lab/filebeat.yml` |
| **`Windows Host`** | Windows 10/11 | `192.168.56.1` | Chạy `backend/` (`:8000`) và `frontend/` (`:5173`) |

## 2. Kiểm tra dịch vụ trên các máy ảo
- Trên **`siem-server` (`192.168.56.10`)**:
  ```bash
  docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
  ```
- Trên **`network-lab` (`192.168.56.20`)**:
  ```bash
  systemctl status filebeat
  ```
