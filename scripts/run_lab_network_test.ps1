param(
    [string]$TargetIp = "192.168.56.20"
)

# Safety guard: only allow controlled lab subnet 192.168.56.x
if ($TargetIp -notmatch "^192\.168\.56\.\d{1,3}$") {
    Write-Error "Chi cho phep kiem thu tren dai mang Lab noi bo 192.168.56.x. Da tu choi IP: $TargetIp"
    exit 1
}

Write-Host "=== SIEM LAB NETWORK RECON & PORT SCAN TEST ===" -ForegroundColor Cyan
Write-Host "Target: $TargetIp (Controlled Host-Only Lab)" -ForegroundColor Yellow

Write-Host "`n[1/2] Sending 4 ICMP echo requests (Suricata SID 1000001)..." -ForegroundColor Green
ping.exe -n 4 $TargetIp

$ports = @(80, 81, 443, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 9200)
Write-Host "`n[2/2] Probing $($ports.Count) TCP ports (UFW BLOCK / RULE-009 + Suricata SID 1000002/1000004)..." -ForegroundColor Green
foreach ($port in $ports) {
    Write-Host "  -> Probing ${TargetIp}:${port}" -ForegroundColor DarkGray
    curl.exe --connect-timeout 1 "http://${TargetIp}:${port}" 2>$null | Out-Null
}

Write-Host "`n[DONE] Doi 6-8 giay de Filebeat + Worker xu ly, sau do bam 'Lam moi' tren:" -ForegroundColor Cyan
Write-Host "  - Tab 4. Network Analytics (xem UFW BLOCK, Suricata IDS, Top Dest Ports)"
Write-Host "  - Tab 3. Security Alerts   (xem RULE-010 Critical & RULE-009 High gop events)"
