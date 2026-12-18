[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE ("Desktop\TUN-Diagnostics-" + (Get-Date -Format "yyyyMMdd-HHmmss"))),
    [ValidateRange(1,30)][int]$Days = 7,
    [string]$ControllerLogPath,
    [switch]$NoZip
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'

# READ-ONLY DIAGNOSTICS. The script writes only beneath OutputDirectory.
# It never changes adapters, routes, DNS, IP, MTU, firewall, services,
# processes, drivers, or Windows networking configuration.
$root = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $root -Force | Out-Null
$errors = New-Object System.Collections.Generic.List[string]
$manifest = New-Object System.Collections.Generic.List[object]
$start = (Get-Date).AddDays(-$Days)
New-Item -ItemType Directory -Path (Join-Path $root 'events') -Force | Out-Null

function Add-Record {
    param([string]$Name,[string]$Status,[string]$Path,[string]$Detail)
    $script:manifest.Add([pscustomobject]@{
        Time=(Get-Date).ToString('o'); Name=$Name; Status=$Status; Path=$Path; Detail=$Detail
    })
}
function Save-Text {
    param([string]$Name,[scriptblock]$Action)
    $ErrorActionPreference = 'Stop'
    $target = Join-Path $root $Name
    try {
        $parent = Split-Path -Parent $target
        if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        $value = & $Action 2>&1 | Out-String -Width 300
        Set-Content -LiteralPath $target -Value $value -Encoding UTF8
        Add-Record $Name 'SUCCESS' $target 'Command completed; inspect content and timestamps.'
    } catch {
        $msg = "$Name : $($_.Exception.Message)"
        $script:errors.Add($msg)
        Add-Record $Name 'FAILED' $target $msg
    }
}
function Save-Events {
    param([string]$LogName,[string]$FileName)
    $target = Join-Path $root ("events\" + $FileName)
    try {
        $items = @(Get-WinEvent -FilterHashtable @{LogName=$LogName; StartTime=$start} -MaxEvents 5000 -ErrorAction Stop)
        $items | Select-Object TimeCreated,Id,LevelDisplayName,ProviderName,MachineName,ProcessId,ThreadId,Message |
            Export-Csv -LiteralPath $target -NoTypeInformation -Encoding UTF8
        Add-Record "Events:$LogName" 'SUCCESS' $target ("Records=" + $items.Count)
    } catch {
        $status = if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { 'NOT_FOUND' } else { 'PARTIAL' }
        $msg = "$LogName : $($_.Exception.Message)"
        $script:errors.Add($msg)
        Add-Record "Events:$LogName" $status $target $msg
    }
}

$privacy = @'
TUN DIAGNOSTICS - PRIVACY AND SAFETY
This archive may contain usernames, machine names, installed software, process command lines,
network adapter names, MAC/IP addresses, DNS servers, routes, event messages, and application paths.
Review the archive before sharing it. Do not post it publicly.
This collector does not upload or transmit data. It only reads system state and writes files
under the selected output directory. No network settings, adapters, routes, services, processes,
drivers, firewall rules, or system logs are changed. No TUN session is started or stopped.
Run in an elevated PowerShell window for fuller event-log and driver visibility; elevation is
not forced. A failed/empty collection is not evidence that the corresponding fault did not occur.
'@
Set-Content -LiteralPath (Join-Path $root 'README-PRIVACY.txt') -Value $privacy -Encoding UTF8

Save-Text 'system\os-and-computer.txt' {
    Get-ComputerInfo | Select-Object WindowsProductName,WindowsVersion,OsBuildNumber,OsArchitecture,
        CsManufacturer,CsModel,CsSystemType,CsTotalPhysicalMemory,BiosFirmwareType
}
Save-Text 'system\hotfixes.txt' { Get-HotFix | Sort-Object InstalledOn -Descending }
Save-Text 'system\display-adapters.txt' {
    Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,DriverDate,Status,PNPDeviceID
}

Save-Events 'System' 'System-events.csv'
Save-Events 'Application' 'Application-events.csv'
$interestingIds = @(41,6008,1001,4101,1000,1026,7031,7034,219,4201)
foreach ($log in @('System','Application')) {
    try {
        $target = Join-Path $root ("events\" + $log + "-critical-events.csv")
        $items = @(Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$start; Id=$interestingIds} -MaxEvents 3000 -ErrorAction Stop)
        $items | Select-Object TimeCreated,Id,LevelDisplayName,ProviderName,ProcessId,Message |
            Export-Csv -LiteralPath $target -NoTypeInformation -Encoding UTF8
        Add-Record "CriticalEvents:$log" 'SUCCESS' $target ("Records=" + $items.Count)
    } catch {
        $msg = "$log critical events : $($_.Exception.Message)"
        $errors.Add($msg); Add-Record "CriticalEvents:$log" 'PARTIAL' '' $msg
    }
}
Save-Text 'events\reliability-history.txt' {
    Get-CimInstance -ClassName Win32_ReliabilityRecords -ErrorAction Stop |
        Where-Object { $_.TimeGenerated -ge $start } |
        Select-Object TimeGenerated,SourceName,ProductName,EventIdentifier,Message
}

Save-Text 'network\net-adapters.txt' { Get-NetAdapter -IncludeHidden | Format-List * }
Save-Text 'network\ip-configuration.txt' { Get-NetIPConfiguration -All | Format-List * }
Save-Text 'network\ip-interfaces.txt' { Get-NetIPInterface | Format-Table -AutoSize }
Save-Text 'network\dns-servers.txt' { Get-DnsClientServerAddress | Format-Table -AutoSize }
Save-Text 'network\routes.txt' { Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix | Format-Table -AutoSize }
Save-Text 'network\ipconfig-all.txt' { ipconfig.exe /all }
Save-Text 'network\route-print.txt' { route.exe print }
Save-Text 'network\netsh-ipv4-interfaces.txt' { netsh.exe interface ipv4 show interfaces }

Save-Text 'runtime\processes.txt' {
    Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine
}
Save-Text 'runtime\services.txt' {
    Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,PathName
}
Save-Text 'drivers\system-drivers.txt' {
    Get-CimInstance Win32_SystemDriver | Where-Object {
        $_.Name -match 'wintun|bujia|tun|wireguard|clash|tap|ndis' -or
        $_.DisplayName -match 'wintun|bujia|tun|wireguard|clash|tap|ndis'
    } | Select-Object Name,DisplayName,State,StartMode,PathName,ServiceType
}
Save-Text 'drivers\signed-pnp-drivers.txt' {
    Get-CimInstance Win32_PnPSignedDriver | Where-Object {
        $_.DeviceName -match 'wintun|bujia|tun|wireguard|clash|tap|network' -or
        $_.DriverProviderName -match 'wintun|wireguard'
    } | Select-Object DeviceName,Manufacturer,DriverProviderName,DriverVersion,DriverDate,InfName,IsSigned,Signer
}
Save-Text 'drivers\driverquery.txt' { driverquery.exe /v }

# WER: capture metadata only; report payloads can contain dumps and private memory.
$werRoots = @(
    "$env:ProgramData\Microsoft\Windows\WER\ReportArchive",
    "$env:ProgramData\Microsoft\Windows\WER\ReportQueue",
    "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive",
    "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportQueue"
)
Save-Text 'wer\report-file-inventory.txt' {
    foreach ($dir in $werRoots) {
        if (Test-Path $dir) {
            Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $start } |
                Select-Object FullName,Length,CreationTime,LastWriteTime
        }
    }
}

# Optional, bounded copy of known diagnostic artifacts only. Never copy configs, env files,
# credentials, certificates, keys, databases, or arbitrary user directories.
if ($ControllerLogPath) {
    $sourceRoot = (Resolve-Path -LiteralPath $ControllerLogPath -ErrorAction Stop).Path
    $destRoot = Join-Path $root 'controller-artifacts'
    New-Item -ItemType Directory -Path $destRoot -Force | Out-Null
    $allowed = @('.log','.json','.txt','.csv','.evtx')
    $script:copied = 0
    try {
        Get-ChildItem -LiteralPath $sourceRoot -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $allowed -contains $_.Extension.ToLowerInvariant() -and
                $_.Length -le 20MB -and
                $_.Name -notmatch '(?i)(secret|token|credential|password|\.env|private.?key)'
            } | ForEach-Object {
                $relative = $_.FullName.Substring($sourceRoot.Length).TrimStart('\','/')
                $dest = Join-Path $destRoot $relative
                $parent = Split-Path -Parent $dest
                if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
                Copy-Item -LiteralPath $_.FullName -Destination $dest -ErrorAction Stop
                $script:copied++
            }
        Add-Record 'ControllerArtifacts' 'SUCCESS' $destRoot ("Copied=" + $copied)
    } catch {
        $msg = "Controller artifact copy : $($_.Exception.Message)"
        $errors.Add($msg); Add-Record 'ControllerArtifacts' 'PARTIAL' $destRoot $msg
    }
} else {
    Add-Record 'ControllerArtifacts' 'NOT_FOUND' '' 'No -ControllerLogPath supplied; controller files were not searched globally.'
}

$manifest | Export-Csv -LiteralPath (Join-Path $root 'manifest.csv') -NoTypeInformation -Encoding UTF8
if ($errors.Count -gt 0) {
    Set-Content -LiteralPath (Join-Path $root 'collection-errors.txt') -Value $errors -Encoding UTF8
} else {
    Set-Content -LiteralPath (Join-Path $root 'collection-errors.txt') -Value 'No collection errors were reported.' -Encoding UTF8
}

$counts = $manifest | Group-Object Status | Sort-Object Name
$summary = @()
$summary += "TUN diagnostic collection"
$summary += "Started window: $($start.ToString('o'))"
$summary += "Completed: $((Get-Date).ToString('o'))"
$summary += "Output: $root"
$summary += "PowerShell: $($PSVersionTable.PSVersion)"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $identity
$isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$summary += "Elevated: $isElevated"
$summary += ''
$summary += 'Collection status counts (not a statement about whether a fault occurred):'
foreach ($c in $counts) { $summary += ("{0}: {1}" -f $c.Name,$c.Count) }
$summary += ''
$summary += 'Review README-PRIVACY.txt before sharing.'
Set-Content -LiteralPath (Join-Path $root '00-summary.txt') -Value $summary -Encoding UTF8

if (-not $NoZip) {
    $zip = "$root.zip"
    try {
        if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
        Compress-Archive -Path (Join-Path $root '*') -DestinationPath $zip -CompressionLevel Optimal
        Write-Host "ZIP: $zip"
    } catch {
        Write-Warning "ZIP creation failed: $($_.Exception.Message)"
    }
}
Write-Host "Summary: $(Join-Path $root '00-summary.txt')"
Write-Host "Manifest: $(Join-Path $root 'manifest.csv')"
Write-Host "Review privacy notice before sharing: $(Join-Path $root 'README-PRIVACY.txt')"
