Write-Host "=== DUNG NHANH DICH VU SIEM TREN WINDOWS HOST ===" -ForegroundColor Cyan

$stoppedAny = $false
foreach ($port in @(8000, 5173)) {
    $conns = Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue
    if ($conns) {
        $pids = $conns | Select-Object -ExpandProperty OwningProcess -Unique
        foreach ($procId in $pids) {
            if ($procId -gt 0) {
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                Write-Host "  [OK] Da dung tien trinh PID $procId tren cong $port" -ForegroundColor Green
                $stoppedAny = $true
            }
        }
    } else {
        Write-Host "  [-] Cong $port dang trong." -ForegroundColor DarkGray
    }
}

if ($stoppedAny) {
    Write-Host "`nDa dung sach Backend (:8000) va Frontend (:5173)." -ForegroundColor Cyan
} else {
    Write-Host "`nKhong co tien trinh SIEM nao dang chay." -ForegroundColor Cyan
}
Write-Host "Luu y: De tat 2 may ao Ubuntu an toan, hay chay 'sudo shutdown -h now' ben trong VM." -ForegroundColor Yellow
