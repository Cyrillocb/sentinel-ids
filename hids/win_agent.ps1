# hids/win_agent.ps1
# Agent HIDS minimal pour la VM Windows : lit le journal Security (échecs de
# connexion, EventID 4625) et pousse des alertes JSON au manager de l'IDS.
# Lancer dans PowerShell (Administrateur) :  .\win_agent.ps1
param(
  [string]$ManagerUrl = "http://192.168.56.10:8000/api/ingest",
  [int]$Threshold = 5,
  [int]$WindowSec = 60
)
$sensorId = "hids-$env:COMPUTERNAME"
Write-Host "[hids-win] agent démarré -> $ManagerUrl"
$fails = @{}
while ($true) {
  $since = (Get-Date).AddSeconds(-$WindowSec)
  try {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$since} -ErrorAction SilentlyContinue
  } catch { $events = @() }
  $byIp = @{}
  foreach ($e in $events) {
    $ip = ($e.Properties[19].Value)
    if ($ip) { if (-not $byIp[$ip]) { $byIp[$ip] = 0 }; $byIp[$ip]++ }
  }
  foreach ($ip in $byIp.Keys) {
    if ($byIp[$ip] -ge $Threshold) {
      $alert = @{
        source="HIDS"; sensor_id=$sensorId; method="signature";
        category="BruteForce-RDP"; severity="high";
        message="Force brute Windows : $($byIp[$ip]) echecs (EventID 4625) depuis $ip";
        src_ip=$ip; signature_id="SID-3005"; confidence=0.9; context=@{failures=$byIp[$ip]}
      } | ConvertTo-Json -Depth 5
      try { Invoke-RestMethod -Uri $ManagerUrl -Method Post -Body $alert -ContentType "application/json" } catch {}
      Write-Host "[HIDS][HIGH] BruteForce-RDP :: $($byIp[$ip]) echecs depuis $ip"
    }
  }
  Start-Sleep -Seconds 5
}
