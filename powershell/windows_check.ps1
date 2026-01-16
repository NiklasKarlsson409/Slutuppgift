$ErrorActionPreference = "Stop"

$Output  = "data/windows_services.csv"
$LogFile = "data/anomalies.log"

New-Item -ItemType Directory -Force -Path "data" | Out-Null

function Write-Log {
    param([string]$Message)
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$ts - $Message" | Out-File -Append -FilePath $LogFile -Encoding utf8
}

$services = Get-Service | Select-Object Name, DisplayName, Status

$services | Export-Csv -NoTypeInformation -Path $Output -Encoding utf8

$risky = @("TlntSvr", "RemoteRegistry", "Spooler")

foreach ($svc in $services) {
    if ($risky -contains $svc.Name) {
        Write-Log "VARNING – Riskabel Windows-tjänst upptäckt: $($svc.Name) ($($svc.DisplayName)) Status=$($svc.Status)"
    }
}

Write-Log "Windows-kontroll klar."