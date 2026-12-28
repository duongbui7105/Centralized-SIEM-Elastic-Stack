param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Continue"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $ProjectRoot "backend"
$FrontendDir = Join-Path $ProjectRoot "frontend"
$UvicornExe = Join-Path $BackendDir ".venv\Scripts\uvicorn.exe"

Write-Host "=== KHOI DONG HE THONG CENTRALIZED SIEM (1-CLICK LAUNCHER) ===" -ForegroundColor Cyan

# 1. Check VMs connectivity (warn only, do not block startup)
Write-Host "`n[1/4] Kiem tra ket noi toi 2 may ao Lab..." -ForegroundColor Yellow
$esReady = $false
try {
    $null = Invoke-RestMethod -Uri "http://192.168.56.10:9200/_cluster/health" -TimeoutSec 2
    $esReady = $true
    Write-Host "  [OK] Elasticsearch (192.168.56.10:9200) dang ONLINE." -ForegroundColor Green
} catch {
    Write-Host "  [WARN] Chua ket noi duoc Elasticsearch (192.168.56.10:9200). Hay bat may ao siem-server!" -ForegroundColor Red
}

$labPing = Test-Connection -ComputerName "192.168.56.20" -Count 1 -Quiet -ErrorAction SilentlyContinue
if ($labPing) {
    Write-Host "  [OK] Endpoint network-lab (192.168.56.20) dang ONLINE." -ForegroundColor Green
} else {
    Write-Host "  [WARN] Chua ping duoc network-lab (192.168.56.20). Hay bat may ao neu muon thu thap log moi." -ForegroundColor DarkYellow
}

# 2. Clean up stale processes holding ports 8000 / 5173
Write-Host "`n[2/4] Don tien trinh cu tren cong 8000 va 5173 (neu co)..." -ForegroundColor Yellow
foreach ($port in @(8000, 5173)) {
    $conns = Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue
    if ($conns) {
        $pids = $conns | Select-Object -ExpandProperty OwningProcess -Unique
        foreach ($procId in $pids) {
            if ($procId -gt 0) {
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                Write-Host "  -> Da dung PID $procId tren cong $port" -ForegroundColor DarkGray
            }
        }
    }
}

# 3. Launch Backend and Frontend in dedicated PowerShell windows
Write-Host "`n[3/4] Mo cua so FastAPI Backend (:8000) va React Frontend (:5173)..." -ForegroundColor Yellow
if (Test-Path $UvicornExe) {
    $backendCmd = "Set-Location '$BackendDir'; `$host.UI.RawUI.WindowTitle = 'SIEM Backend (:8000)'; & '$UvicornExe' app.main:app --host 127.0.0.1 --port 8000 --reload"
} else {
    $backendCmd = "Set-Location '$BackendDir'; `$host.UI.RawUI.WindowTitle = 'SIEM Backend (:8000)'; .\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
}
$frontendCmd = "Set-Location '$FrontendDir'; `$host.UI.RawUI.WindowTitle = 'SIEM Frontend (:5173)'; npm run dev"

Start-Process powershell.exe -ArgumentList "-NoExit", "-Command", $backendCmd | Out-Null
Start-Process powershell.exe -ArgumentList "-NoExit", "-Command", $frontendCmd | Out-Null

# 4. Wait for Backend health endpoint and optionally open browser
Write-Host "`n[4/4] Cho Backend API san sang (toi da 20s)..." -ForegroundColor Yellow
$apiUp = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Seconds 1
    try {
        $null = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/system/health" -TimeoutSec 2
        $apiUp = $true
        break
    } catch {
        # keep waiting
    }
}

if ($apiUp) {
    Write-Host "  [OK] FastAPI Backend da san sang tai http://127.0.0.1:8000" -ForegroundColor Green
} else {
    Write-Host "  [WARN] Backend chua phan hoi sau 20s; kiem tra cua so 'SIEM Backend (:8000)'." -ForegroundColor Red
}

Write-Host "`n=== HOAN TAT ===" -ForegroundColor Cyan
Write-Host "  SOC Dashboard : http://127.0.0.1:5173"
Write-Host "  API Swagger   : http://127.0.0.1:8000/docs"
Write-Host "  Dung nhanh    : .\stop_siem.ps1"
if (-not $esReady) {
    Write-Host "  Luu y         : Khi siem-server bat xong, chi can bam 'Lam moi' tren Web." -ForegroundColor Yellow
}

if (-not $NoBrowser) {
    Start-Process "http://127.0.0.1:5173" | Out-Null
}
