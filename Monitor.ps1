param([switch]$Check, [switch]$NoBrowser, [int]$Port=18767)
$ErrorActionPreference = 'Stop'
$channels = [ordered]@{
    System='System'
    Application='Application'
    Defender='Microsoft-Windows-Windows Defender/Operational'
    Security='Security'
}

function Read-Snapshot {
    if (!$script:nextCheck -or (Get-Date) -ge $script:nextCheck) {
        $script:protection='Unknown'
        try {
            $mp=Get-MpComputerStatus -ErrorAction Stop
            if ($null -ne $mp.RealTimeProtectionEnabled) {
                $script:protection=if ($mp.RealTimeProtectionEnabled) {'On'} else {'Off'}
            }
        } catch {}
        $script:nextCheck=(Get-Date).AddMinutes(1)
    }
    $health = [ordered]@{}
    $events = foreach ($name in $channels.Keys) {
        $filter = @{LogName=$channels[$name]; StartTime=(Get-Date).AddHours(-24)}
        if ($name -eq 'Security') {
            $filter.Id = 4624,4625,1102,4720,4740,5157
        }
        try {
            $null=Get-WinEvent -LogName $channels[$name] -MaxEvents 1 -ErrorAction Stop
            $rows = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 101 -ErrorAction Stop)
            $health[$name] = if ($rows.Count -gt 100) {'Latest 100'} else {'Connected'}
            foreach ($row in ($rows | Select-Object -First 100)) {
                $entry = [ordered]@{
                    channel=$name
                    record=[string]$row.RecordId
                    time=$row.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    provider=$row.ProviderName
                    id=$row.Id
                    level=$row.Level
                }
                if ($name -eq 'Security' -and $row.Id -in 4624,4625,5157) {
                    $fields = @{}
                    foreach ($node in ([xml]$row.ToXml()).Event.EventData.Data) {
                        $fields[$node.Name]=$node.InnerText
                    }
                    if ($row.Id -eq 5157) {
                        if ($fields.Direction -eq '%%14592') {
                            $entry.src=$fields.SourceAddress
                            $entry.port=$fields.DestPort
                        }
                    } else {
                        $entry.src=$fields.IpAddress
                        $entry.user=$fields.TargetUserName
                    }
                }
                [pscustomobject]$entry
            }
        } catch {
            $health[$name] = if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                'Quiet'
            } elseif ($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.Message -match 'denied|unauthorized') {
                'Access denied'
            } else {'Unavailable'}
        }
    }
    [pscustomobject]@{checked=[DateTime]::UtcNow.ToString('o'); channels=$health; events=@($events); protection=$script:protection}
}

if ($Check) {
    $sample=Read-Snapshot
    $sample.channels
    Write-Output "Total records: $($sample.events.Count)"
    return
}
$site="http://localhost:$Port/"
$session=[guid]::NewGuid().ToString('N')
$listener=New-Object System.Net.HttpListener
$listener.Prefixes.Add($site)
$assets=@{'index.html'='text/html'; 'style.css'='text/css'}
foreach ($asset in 'engine.js','demo.js','app.js','windows.js','live.js') {
    $assets[$asset]='application/javascript'
}
try {
    $listener.Start()
    Write-Host 'SentinelLog 2.0 | Windows event monitor'
    Write-Host 'Keep this window open. Close it or press Ctrl+C to stop.'
    Write-Host 'Private local address (do not share):'
    Write-Host "$site#$session"
    if (!$NoBrowser) { Start-Process "$site#$session" }
    while ($listener.IsListening) {
        $pending=$listener.GetContextAsync()
        while (!$pending.Wait(500)) {}
        $ctx=$pending.Result
        $req=$ctx.Request
        $res=$ctx.Response
        try {
            $res.Headers['Cache-Control']='no-store'
            $res.Headers['X-Frame-Options']='DENY'
            $res.Headers['X-Content-Type-Options']='nosniff'
            $res.Headers['Referrer-Policy']='no-referrer'
            $res.Headers['Cross-Origin-Resource-Policy']='same-origin'
            $key=$req.Url.AbsolutePath.TrimStart('/')
            if (!$key) { $key='index.html' }
            if (![Net.IPAddress]::IsLoopback($req.RemoteEndPoint.Address) -or
                $req.Headers['Host'] -ne "localhost:$Port" -or $req.HttpMethod -ne 'GET') {
                $res.StatusCode=403
            } elseif ($key -eq 'events' -and $req.Headers['X-Sentinel-Session'] -ceq $session) {
                $res.ContentType='application/json; charset=utf-8'
                $data=Read-Snapshot | ConvertTo-Json -Depth 5 -Compress
                $bytes=[Text.Encoding]::UTF8.GetBytes($data)
            } elseif ($assets.ContainsKey($key)) {
                $res.ContentType=$assets[$key]+'; charset=utf-8'
                $bytes=[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $key))
            } else { $res.StatusCode=404 }
            if ($res.StatusCode -eq 200) {
                $res.ContentLength64=$bytes.Length
                $res.OutputStream.Write($bytes,0,$bytes.Length)
            }
        } catch {
            try { $res.StatusCode=500 } catch {}
        } finally { try { $res.Close() } catch {} }
    }
} finally { $listener.Close() }
