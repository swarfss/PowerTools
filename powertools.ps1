$Host.UI.RawUI.BackgroundColor = "Black"; $Host.UI.RawUI.ForegroundColor = "White"; $Host.UI.RawUI.WindowTitle = "PowerTools V1.2"; Clear-Host

try {
    function Invoke-WithSpinner {
        param ([string]$Message, [scriptblock]$Action)
        [Console]::CursorVisible = $false; $frames = @('[|]','[/]','[-]','[\]'); $i = 0; $job = Start-Job -ScriptBlock $Action
        try {
            while ($job.State -eq 'Running') { Write-Host "`r  $($frames[$i % 4]) $Message...   " -NoNewline -ForegroundColor Cyan; Start-Sleep -Milliseconds 80; $i++ }
            Write-Host "`r  [OK] $Message - Done!   " -ForegroundColor Green; return (Receive-Job -Job $job)
        } finally { Remove-Job -Job $job -Force -EA 0; [Console]::CursorVisible = $true }
    }

    function Show-Banner {
        Invoke-WithSpinner -Message "Loading PowerTools V1.2" -Action { Start-Sleep -Milliseconds 800 } | Out-Null; Clear-Host
        Write-Host @'
  ____   _____        _______ ____ _____ ___   ___  _     ____  
 |  _ \ / _ \ \      / / ____|  _ \_   _/ _ \ / _ \| |   / ___| 
 | |_) | | | \ \ /\ / /|  _| | |_) || || | | | | | | |   \___ \ 
 |  __/| |_| |\ V  V / | |___|  _ < | || |_| | |_| | |___ ___) |
 |_|    \___/  \_/\_/  |_____|_| \_\|_| \___/ \___/|_____|____/ 
'@ -ForegroundColor Cyan
        Write-Host @'
                        .---------.
                       |  [====]   |===[>-----
                        '--.   .--'
                           /  /
                         [____]
'@ -ForegroundColor Yellow
        Write-Host " ================================================================`n  V1.0  |  Type 'help' for a list of commands.`n" -ForegroundColor DarkCyan
    }

    function Start-LiveWindow {
        param([string]$Mode)
        $script = @'
param($Mode)
$Host.UI.RawUI.BackgroundColor = "Black"; $Host.UI.RawUI.ForegroundColor = "White"; $Host.UI.RawUI.WindowTitle = "PowerTools - Live $Mode Scanner V2.4"; [Console]::CursorVisible = $false
try {
    $targetW = if ($Mode -eq "Network") { 105 } else { 85 }
    $b = $Host.UI.RawUI.BufferSize; $w = $Host.UI.RawUI.WindowSize
    $b.Width = $targetW; $b.Height = 300; $Host.UI.RawUI.BufferSize = $b
    $w.Width = $targetW; $w.Height = 35; $Host.UI.RawUI.WindowSize = $w
} catch {}
Clear-Host

if ($Mode -eq "Wi-Fi") {
    Write-Host ("=" * 73) -ForegroundColor Cyan
    Write-Host "  PowerTools Live $Mode Scanner   |   Press [SPACE] to stop scanning" -ForegroundColor Cyan
    Write-Host ("=" * 73) -ForegroundColor Cyan
    $statusLine = [Console]::CursorTop; Write-Host "`n"
    Write-Host ("{0,-10} | {1,-26} | {2,-8} | {3,-8} | {4}" -f "TIME", "NETWORK (SSID)", "SIGNAL", "CHANNEL", "SECURITY") -ForegroundColor Yellow
    Write-Host ("-" * 73) -ForegroundColor DarkGray
} else {
    Write-Host ("=" * 96) -ForegroundColor Cyan
    Write-Host "  PowerTools Live $Mode Scanner V2.4   |   Press [SPACE] to stop scanning" -ForegroundColor Cyan
    Write-Host ("=" * 96) -ForegroundColor Cyan
    $statusLine = [Console]::CursorTop; Write-Host "`n"
    Write-Host ("{0,-8} | {1,-14} | {2,-5} | {3,-17} | {4,-16} | {5,-13} | {6}" -f "TIME", "IP ADDRESS", "PING", "MAC ADDRESS", "DEVICE NAME", "TYPE", "PORTS") -ForegroundColor Yellow
    Write-Host ("-" * 96) -ForegroundColor DarkGray
}
$listLine = [Console]::CursorTop

$found = @{}; $pending = @{}; $pingTimes = @{}; $step = 0; $stop = $false
$spin = @('[|]','[/]','[-]','[\]'); $wave = @('[=     ]','[==    ]','[ ===  ]','[  === ]','[   ===]','[    ==]','[     =]','[    ==]','[   ===]','[  === ]','[ ===  ]','[==    ]')
$portsToCheck = @(22, 80, 443, 445, 3389, 8008, 8080, 62078)

if ($Mode -eq "Network") {
    $net = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -match "Wi-Fi|Ethernet" -and $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1
    if (-not $net) { [Console]::SetCursorPosition(0, $statusLine); Write-Host "  [!] No active network connection found." -ForegroundColor Red; [Console]::SetCursorPosition(0, $listLine + 1); Read-Host "Press Enter"; exit }
    $myIP = $net.IPAddress; $base = $myIP.Substring(0, $myIP.LastIndexOf('.') + 1)
    $gw = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -EA 0 | Select-Object -First 1).NextHop
    $tasks = 1..254 | ForEach-Object { @{ IP = "$base$_"; Task = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync("$base$_", 300) } }
} else {
    $wifiBlock = {
        $cs = 'using System;using System.Runtime.InteropServices;public class W{[DllImport("wlanapi.dll")]public static extern uint WlanOpenHandle(uint v,IntPtr r,out uint n,out IntPtr h);[DllImport("wlanapi.dll")]public static extern uint WlanEnumInterfaces(IntPtr h,IntPtr r,out IntPtr l);[DllImport("wlanapi.dll")]public static extern uint WlanScan(IntPtr h,ref Guid g,IntPtr s,IntPtr d,IntPtr r);[DllImport("wlanapi.dll")]public static extern uint WlanCloseHandle(IntPtr h,IntPtr r);public static void S(){uint n;IntPtr h,l;if(WlanOpenHandle(2,IntPtr.Zero,out n,out h)==0){if(WlanEnumInterfaces(h,IntPtr.Zero,out l)==0){int c=Marshal.ReadInt32(l);for(int i=0;i<c;i++){byte[] b=new byte[16];Marshal.Copy(new IntPtr(l.ToInt64()+8+(i*532)),b,0,16);Guid g=new Guid(b);WlanScan(h,ref g,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero);}}WlanCloseHandle(h,IntPtr.Zero);}}}'
        try { Add-Type -TypeDefinition $cs -EA 0; [W]::S(); Start-Sleep -Milliseconds 2200 } catch {}; netsh wlan show networks mode=bssid
    }
    $job = Start-Job -ScriptBlock $wifiBlock
}

while (-not $stop) {
    if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq [ConsoleKey]::Spacebar) { $stop = $true; break }
    [Console]::SetCursorPosition(0, $statusLine); Write-Host "  $($spin[$step % 4]) $($wave[$step % 12]) Scanning $Mode ($($found.Count) found) | [SPACE] to stop        " -NoNewline -ForegroundColor Cyan; $step++

    if ($Mode -eq "Network") {
        if (($tasks | Where-Object { -not $_.Task.IsCompleted }).Count -eq 0) {
            foreach ($t in $tasks) {
                if ($t.Task.Status -eq 'RanToCompletion' -and $t.Task.Result.Status -eq 'Success') { $pingTimes[$t.IP] = "$($t.Task.Result.RoundtripTime)ms" }
            }
            Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "$base*" -and $_.State -in @("Reachable","Stale") -and $_.LinkLayerAddress -ne "00-00-00-00-00-00" } | ForEach-Object {
                $ip = $_.IPAddress
                if (-not $found.ContainsKey($ip) -and -not $pending.ContainsKey($ip)) {
                    $pChecks = @{}
                    foreach ($p in $portsToCheck) { $c = New-Object System.Net.Sockets.TcpClient; $pChecks[$p] = @{ Client = $c; Task = $c.ConnectAsync($ip, $p) } }
                    $pending[$ip] = @{ Mac = $_.LinkLayerAddress; DnsTask = if ($ip -eq $myIP) { $null } else { [System.Net.Dns]::GetHostEntryAsync($ip) }; Ports = $pChecks; Start = Get-Date }
                }
            }
            $tasks = 1..254 | ForEach-Object { @{ IP = "$base$_"; Task = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync("$base$_", 300) } }
        }
        foreach ($ip in @($pending.Keys)) {
            $item = $pending[$ip]
            $dnsDone = ($null -eq $item.DnsTask -or $item.DnsTask.IsCompleted)
            $timedOut = ((Get-Date) - $item.Start).TotalMilliseconds -gt 450
            if ($dnsDone -and $timedOut) {
                $openPorts = @()
                foreach ($p in $portsToCheck) {
                    $pc = $item.Ports[$p]
                    if ($pc.Client.Connected) { $openPorts += $p }
                    $pc.Client.Dispose()
                }
                $portStr = if ($openPorts.Count -gt 0) { $openPorts -join "," } else { "-" }

                $devName = if ($ip -eq $myIP) { "$env:COMPUTERNAME (You)" } elseif ($item.DnsTask.Status -eq 'RanToCompletion') { $item.DnsTask.Result.HostName } else { "Unknown" }

                $oui = ($item.Mac -replace "-", ":").Substring(0,8).ToUpper()
                $isPrivateMac = ($oui[1] -in @('2','6','A','E'))
                $nLower = $devName.ToLower()

                $devType = if ($ip -eq $gw) { "Router/Modem" }
                           elseif ($nLower -match "washer|dryer|fridge|oven|dishwasher|homeconnect|bosch|siemens|miele|whirlpool|electrolux|aeg|smartthings") { "Appliance" }
                           elseif ($nLower -match "espressif|tuya|hue|sonos|nest|ring|shelly|tplink|tapo|xiaomi|aqara|ikea|esp_") { "Smart Home" }
                           elseif ($openPorts -contains 8008 -or $nLower -match "\btv\b|bravia|webos|tizen|roku|chromecast|shield|philips") { "Smart TV" }
                           elseif ($nLower -match "playstation|ps4|ps5|xbox|nintendo|switch") { "Console" }
                           elseif ($ip -eq $myIP -or $openPorts -contains 445 -or $openPorts -contains 3389 -or $nLower -match "desktop|laptop|\bpc\b|macbook|imac|windows") { "PC / Laptop" }
                           elseif ($openPorts -contains 62078 -or $isPrivateMac -or $nLower -match "iphone|ipad|galaxy|pixel|redmi|oneplus|huawei|oppo") { "Phone/Tablet" }
                           elseif ($nLower -match "hp|canon|epson|brother") { "Printer" }
                           else { "Device" }

                $pTime = if ($pingTimes.ContainsKey($ip)) { $pingTimes[$ip] } elseif ($ip -eq $myIP) { "0ms" } else { "<1ms" }
                
                $color = switch ($devType) {
                    "Router/Modem" { "Yellow" }
                    "PC / Laptop"  { "Cyan" }
                    "Phone/Tablet" { "Magenta" }
                    "Smart TV"     { "Blue" }
                    "Console"      { "Red" }
                    "Smart Home"   { "Green" }
                    "Appliance"    { "DarkYellow" }
                    "Printer"      { "DarkCyan" }
                    default        { "Gray" }
                }

                $found[$ip] = $true
                [Console]::SetCursorPosition(0, $listLine)
                Write-Host ("{0,-8} | {1,-14} | {2,-5} | {3,-17} | {4,-16} | {5,-13} | {6}" -f (Get-Date -Format "HH:mm:ss"), $ip, $pTime, $item.Mac, $devName.Substring(0,[Math]::Min(16,$devName.Length)), $devType.Substring(0,[Math]::Min(13,$devType.Length)), $portStr) -ForegroundColor $color
                $listLine = [Console]::CursorTop
                $pending.Remove($ip)
            }
        }
    } elseif ($job.State -ne 'Running') {
        $out = Receive-Job -Job $job; Remove-Job -Job $job -Force -EA 0; $ssid = $null; $auth = ""; $sig = ""; $ch = ""
        foreach ($line in ($out + "SSID 999 : END")) {
            if ($line -match "^\s*SSID\s+\d+\s*:\s*(.*)$") {
                if ($null -ne $ssid) {
                    $name = if ($ssid -eq "") { "(Hidden)" } else { $ssid }; $key = "$name|$ch"
                    if (-not $found.ContainsKey($key)) { $found[$key] = $true; [Console]::SetCursorPosition(0, $listLine); Write-Host ("{0,-10} | {1,-26} | {2,-8} | {3,-8} | {4}" -f (Get-Date -Format "HH:mm:ss"), $name.Substring(0,[Math]::Min(26,$name.Length)), $sig, $ch, $auth) -ForegroundColor Green; $listLine = [Console]::CursorTop }
                }
                $ssid = $matches[1].Trim(); $auth = ""; $sig = ""; $ch = ""
            } elseif ($line -match "^\s*(?:Verificatie|Authentication)\s*:\s*(.*)$") { $auth = $matches[1].Trim() }
              elseif ($line -match "^\s*(?:Signaal|Signal)\s*:\s*(.*)$" -and $sig -eq "") { $sig = $matches[1].Trim() }
              elseif ($line -match "^\s*(?:Kanaal|Channel)\s*:\s*(.*)$" -and $ch -eq "") { $ch = $matches[1].Trim() }
        }
        $job = Start-Job -ScriptBlock $wifiBlock
    }
    Start-Sleep -Milliseconds 65
}
if ($job) { Remove-Job -Job $job -Force -EA 0 }
[Console]::SetCursorPosition(0, $statusLine); Write-Host "  [STOPPED] Scan paused by user. Total found: $($found.Count)                       " -NoNewline -ForegroundColor Yellow
[Console]::SetCursorPosition(0, $listLine + 1); [Console]::CursorVisible = $true; Read-Host "Press Enter to close"
'@
        $temp = Join-Path $env:TEMP "PT_Live.ps1"; [System.IO.File]::WriteAllText($temp, $script, [System.Text.Encoding]::UTF8)
        Start-Process "conhost.exe" -ArgumentList "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$temp`" -Mode $Mode"
        Write-Host "`n  [+] Opened Live $Mode Scanner in a new window.`n" -ForegroundColor Green
    }

    Show-Banner
    while ($true) {
        Write-Host ">" -NoNewline -ForegroundColor Green
        switch ((Read-Host " ").ToLower().Trim()) {
            "wifiscan" { Start-LiveWindow "Wi-Fi" }
            "scan"     { Start-LiveWindow "Network" }
            "clear"    { Clear-Host; Show-Banner }
            "help"     { Write-Host "`nAvailable commands:`n  scan      - Open live network scanner (Color-coded Device Types)`n  wifiscan  - Open live Wi-Fi scanner in a new window`n  clear     - Clear screen`n  exit      - Exit application`n" -ForegroundColor Yellow }
            "exit"     { Write-Host "Goodbye!" -ForegroundColor Cyan; exit }
            ""         { }
            default    { Write-Host "Unknown command. Type 'help' for options.`n" -ForegroundColor Red }
        }
    }
} catch { Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red; Read-Host "`nPress Enter to close" }
