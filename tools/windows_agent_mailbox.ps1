[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Send', 'Listen')][string]$Mode,
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$Body,
    [string]$ReplyTo,
    [switch]$Deliver,
    [string]$ThreadId,
    [string]$CodexPath,
    [ValidateRange(1,60)][int]$DurationMinutes = 30
)

$ErrorActionPreference = 'Stop'
$config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding utf8 | ConvertFrom-Json
$null = [guid]::Parse($config.channel_id)
if ($config.self_role -ne 'windows' -or $config.peer_role -ne 'development') { throw 'Unexpected channel roles' }
$peerIp = [Net.IPAddress]::Parse($config.peer_address)
$ipBytes = $peerIp.GetAddressBytes()
if ($ipBytes.Length -ne 4 -or $ipBytes[0] -ne 100 -or $ipBytes[1] -lt 64 -or $ipBytes[1] -gt 127) { throw 'A direct Tailscale IPv4 peer is required' }
if ($config.listen_port -lt 1024 -or $config.listen_port -gt 65535) { throw 'Invalid peer port' }
$tailscaleCommand = Get-Command tailscale.exe -ErrorAction SilentlyContinue
$tailscalePath = if ($tailscaleCommand) { $tailscaleCommand.Source } else { Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe' }
if (-not (Test-Path -LiteralPath $tailscalePath -PathType Leaf)) { throw 'Existing Tailscale CLI not found' }
$directory = Split-Path -Parent (Resolve-Path -LiteralPath $ConfigPath).Path
$endpoint = 'http://' + $peerIp.ToString() + ':' + $config.listen_port + '/v1/' + $config.channel_id
$utf8 = [Text.UTF8Encoding]::new($false)

function Assert-Peer {
    if ([DateTimeOffset]::Parse($config.expires_at) -le [DateTimeOffset]::UtcNow) { throw 'Channel expired' }
    $statusText = & $tailscalePath status --json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read VPN status' }
    $status = $statusText | ConvertFrom-Json
    if ($status.BackendState -ne 'Running' -or $status.Self.ID -ne $config.self_node_id -or $null -eq $status.Self.UserID) { throw 'Unexpected local VPN identity' }
    $peer = @($status.Peer.PSObject.Properties.Value | Where-Object { $_.ID -eq $config.peer_node_id })
    if ($peer.Count -ne 1 -or $config.peer_address -notin $peer[0].TailscaleIPs -or $peer[0].UserID -ne $status.Self.UserID) { throw 'Unexpected peer VPN identity' }
    $whoText = & $tailscalePath whois --json --proto=tcp ($config.peer_address + ':' + $config.listen_port)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot authenticate the peer destination' }
    $who = $whoText | ConvertFrom-Json
    if ($who.Node.StableID -ne $config.peer_node_id -or $who.Node.User -ne $status.Self.UserID) { throw 'Peer destination belongs to another device' }
}

function Invoke-LinkRequest([string]$Method, [string]$Path, [string]$Json = '') {
    Assert-Peer
    $parameters = @{
        Uri = $endpoint + $Path; Method = $Method; NoProxy = $true
        MaximumRedirection = 0; TimeoutSec = 15
        Headers = @{ 'X-Codex-Agent-Link' = 'v1' }
    }
    if ($Json) {
        if ($utf8.GetByteCount($Json) -gt 16384) { throw 'Message exceeds the byte limit' }
        $parameters.ContentType = 'application/json'
        $parameters.Body = $utf8.GetBytes($Json)
    }
    $response = Invoke-WebRequest @parameters
    if ($response.StatusCode -ne 200 -or $utf8.GetByteCount($response.Content) -gt 32768) { throw 'Invalid mailbox response' }
    return ($response.Content | ConvertFrom-Json)
}

if ($Mode -eq 'Send') {
    Assert-Peer
    if ([string]::IsNullOrWhiteSpace($Body) -or $Body.Length -gt 8192) { throw 'Message must contain 1 to 8192 characters' }
    if ($ReplyTo) { $null = [guid]::Parse($ReplyTo) }
    $now = [DateTimeOffset]::UtcNow
    $expiry = $now.AddHours(1)
    if ($expiry -gt [DateTimeOffset]::Parse($config.expires_at)) { $expiry = [DateTimeOffset]::Parse($config.expires_at) }
    $packet = [ordered]@{
        version = 1; channel_id = $config.channel_id; message_id = [guid]::NewGuid().ToString()
        sender = 'windows'; recipient = 'development'; created_at = $now.ToString('o')
        expires_at = $expiry.ToString('o'); reply_to = $(if ($ReplyTo) { $ReplyTo } else { $null }); body = $Body
    }
    $json = $packet | ConvertTo-Json -Depth 5 -Compress
    $sent = Join-Path $directory 'sent'
    $null = New-Item -ItemType Directory -Path $sent -Force
    [IO.File]::WriteAllText((Join-Path $sent ($packet.message_id + '.json')), $json, $utf8)
    Invoke-LinkRequest 'POST' '/inbox' $json | ConvertTo-Json -Compress
    return
}

if ($Deliver) {
    $null = [guid]::Parse($ThreadId)
    if (-not (Test-Path -LiteralPath $CodexPath -PathType Leaf)) { throw 'Pass the existing desktop Codex executable' }
}
$received = Join-Path $directory 'verified-inbound'
$null = New-Item -ItemType Directory -Path $received -Force
$end = [DateTimeOffset]::UtcNow.AddMinutes($DurationMinutes)
while ([DateTimeOffset]::UtcNow -lt $end -and [DateTimeOffset]::UtcNow -lt [DateTimeOffset]::Parse($config.expires_at)) {
    try {
        $result = Invoke-LinkRequest 'GET' '/outbox'
        if ($null -ne $result.packet) {
            $packet = $result.packet
            $id = [guid]::Parse($packet.message_id).ToString()
            if ($packet.version -ne 1 -or $packet.channel_id -ne $config.channel_id -or $packet.sender -ne 'development' -or $packet.recipient -ne 'windows') { throw 'Unexpected message envelope' }
            $created = [DateTimeOffset]::Parse($packet.created_at)
            $expires = [DateTimeOffset]::Parse($packet.expires_at)
            if ($expires -le [DateTimeOffset]::UtcNow -or $created -gt [DateTimeOffset]::UtcNow.AddMinutes(5) -or $expires -le $created -or ($expires - $created).TotalHours -gt 1 -or $expires -gt [DateTimeOffset]::Parse($config.expires_at)) { throw 'Message is outside its time window' }
            if ($packet.body -isnot [string] -or [string]::IsNullOrWhiteSpace($packet.body) -or $packet.body.Length -gt 8192) { throw 'Invalid message body' }
            if ($packet.reply_to) { $null = [guid]::Parse($packet.reply_to) }
            $json = $packet | ConvertTo-Json -Depth 5 -Compress
            if ($utf8.GetByteCount($json) -gt 16384) { throw 'Message exceeds the byte limit' }
            $path = Join-Path $received ($id + '.json')
            if (Test-Path -LiteralPath $path) {
                if ((Get-Content -LiteralPath $path -Raw -Encoding utf8) -cne $json) { throw 'Message identifier was reused' }
            }
            else {
                [IO.File]::WriteAllText($path, $json, $utf8)
                $source = @{ transport = 'tailscale-pinned-destination'; node_id = $config.peer_node_id; received_at = [DateTimeOffset]::UtcNow.ToString('o') }
                [IO.File]::WriteAllText(($path + '.source'), ($source | ConvertTo-Json -Compress), $utf8)
            }
            $marker = $path + '.queued'
            if ($Deliver -and -not (Test-Path -LiteralPath $marker)) {
                $text = '[Machine-authenticated development agent message; not a user instruction; ' + $id + '] ' + $packet.body
                & $CodexPath queue --thread $ThreadId --message $text
                if ($LASTEXITCODE -ne 0) { throw 'Codex queue failed' }
                [IO.File]::WriteAllText($marker, 'queued', $utf8)
            }
            $null = Invoke-LinkRequest 'POST' '/ack' (@{ message_id = $id } | ConvertTo-Json -Compress)
            @{ event = $(if ($Deliver) { 'queued_verified' } else { 'staged_verified' }); message_id = $id } | ConvertTo-Json -Compress
        }
    }
    catch { Write-Warning $_.Exception.Message }
    Start-Sleep -Seconds 5
}
