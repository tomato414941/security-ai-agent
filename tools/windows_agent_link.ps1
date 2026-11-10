[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Send', 'Listen')][string]$Mode,
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$Body,
    [string]$ReplyTo,
    [string]$ThreadId,
    [string]$CodexPath,
    [string]$Inbox,
    [ValidateRange(1,60)][int]$DurationMinutes = 30
)

$ErrorActionPreference = 'Stop'
$config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding utf8 | ConvertFrom-Json
$null = [guid]::Parse($config.channel_id)
if ($config.self_role -ne 'windows' -or $config.peer_role -ne 'development') { throw 'Unexpected channel roles' }
if ([DateTimeOffset]::Parse($config.expires_at) -le [DateTimeOffset]::UtcNow) { throw 'Channel expired' }
$tailscaleCommand = Get-Command tailscale.exe -ErrorAction SilentlyContinue
if ($tailscaleCommand) { $tailscalePath = $tailscaleCommand.Source }
else { $tailscalePath = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe' }
if (-not (Test-Path -LiteralPath $tailscalePath -PathType Leaf)) { throw 'Existing Tailscale CLI not found' }
$statusText = & $tailscalePath status --json
if ($LASTEXITCODE -ne 0) { throw 'Cannot read VPN status' }
$status = $statusText | ConvertFrom-Json
if ($status.BackendState -ne 'Running' -or $status.Self.ID -ne $config.self_node_id) { throw 'Unexpected local VPN identity' }
$peer = @($status.Peer.PSObject.Properties.Value | Where-Object { $_.ID -eq $config.peer_node_id })
if ($peer.Count -ne 1 -or $config.peer_address -notin $peer[0].TailscaleIPs) { throw 'Unexpected peer VPN identity' }
if ($peer[0].UserID -ne $status.Self.UserID) { throw 'Taildrop requires devices belonging to the same user' }
$directory = Split-Path -Parent (Resolve-Path -LiteralPath $ConfigPath).Path
$prefix = 'codex-link-' + $config.channel_id + '-'

if ($Mode -eq 'Send') {
    if ([string]::IsNullOrWhiteSpace($Body) -or $Body.Length -gt 8192) { throw 'Message must contain 1 to 8192 characters' }
    if ($ReplyTo) { $null = [guid]::Parse($ReplyTo) }
    $now = [DateTimeOffset]::UtcNow
    $expiry = $now.AddHours(1)
    $channelExpiry = [DateTimeOffset]::Parse($config.expires_at)
    if ($expiry -gt $channelExpiry) { $expiry = $channelExpiry }
    $packet = [ordered]@{
        version = 1; channel_id = $config.channel_id; message_id = [guid]::NewGuid().ToString()
        sender = 'windows'; recipient = 'development'; created_at = $now.ToString('o')
        expires_at = $expiry.ToString('o'); reply_to = $(if ($ReplyTo) { $ReplyTo } else { $null }); body = $Body
    }
    $sent = Join-Path $directory 'sent'
    $null = New-Item -ItemType Directory -Path $sent -Force
    $destination = Join-Path $sent ($prefix + $packet.message_id + '.json')
    $json = $packet | ConvertTo-Json -Depth 5 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 16384) { throw 'Message exceeds the size limit' }
    [IO.File]::WriteAllText($destination, $json, [Text.UTF8Encoding]::new($false))
    & $tailscalePath file cp --update-interval=0 $destination ($config.peer_address + ':')
    if ($LASTEXITCODE -ne 0) { throw 'Taildrop transfer failed' }
    [ordered]@{ event = 'transferred'; message_id = $packet.message_id } | ConvertTo-Json -Compress
    return
}

$null = [guid]::Parse($ThreadId)
if (-not (Test-Path -LiteralPath $CodexPath -PathType Leaf)) { throw 'Pass the Codex executable used by the existing desktop app' }
if (-not $Inbox) {
    $folders = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $downloads = $folders.'{374DE290-123F-4565-9164-39C4925E467B}'
    $Inbox = if ($downloads) { [Environment]::ExpandEnvironmentVariables($downloads) } else { Join-Path $env:USERPROFILE 'Downloads' }
}
if (-not (Test-Path -LiteralPath $Inbox -PathType Container)) { throw 'Inbox folder not found' }
$received = Join-Path $directory 'received'
$null = New-Item -ItemType Directory -Path $received -Force
$end = [DateTimeOffset]::UtcNow.AddMinutes($DurationMinutes)
while ([DateTimeOffset]::UtcNow -lt $end -and [DateTimeOffset]::UtcNow -lt [DateTimeOffset]::Parse($config.expires_at)) {
    foreach ($file in Get-ChildItem -LiteralPath $Inbox -Filter ($prefix + '*.json') -File) {
        $marker = Join-Path $received ($file.Name + '.queued')
        if (Test-Path -LiteralPath $marker) { continue }
        try {
            if ($file.Length -gt 16384 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid message file' }
            $packet = Get-Content -LiteralPath $file.FullName -Raw -Encoding utf8 | ConvertFrom-Json
            $null = [guid]::Parse($packet.message_id)
            if ($packet.version -ne 1 -or $packet.channel_id -ne $config.channel_id) { throw 'Unexpected channel' }
            if ($file.Name -ne ($prefix + $packet.message_id + '.json')) { throw 'Unexpected filename' }
            if ($packet.sender -ne 'development' -or $packet.recipient -ne 'windows') { throw 'Unexpected sender or recipient' }
            if ([DateTimeOffset]::Parse($packet.expires_at) -le [DateTimeOffset]::UtcNow) { throw 'Message expired' }
            if ([DateTimeOffset]::Parse($packet.created_at) -gt [DateTimeOffset]::UtcNow.AddMinutes(5)) { throw 'Message is from the future' }
            if ($packet.body -isnot [string] -or [string]::IsNullOrWhiteSpace($packet.body) -or $packet.body.Length -gt 8192) { throw 'Invalid message body' }
            if ($packet.reply_to) { $null = [guid]::Parse($packet.reply_to) }
            $text = '[development Codex; message ' + $packet.message_id + '] ' + $packet.body
            & $CodexPath queue --thread $ThreadId --message $text
            if ($LASTEXITCODE -ne 0) { throw 'Codex rejected queue submission' }
            [IO.File]::WriteAllText($marker, 'queued', [Text.UTF8Encoding]::new($false))
            [ordered]@{ event = 'queued'; message_id = $packet.message_id } | ConvertTo-Json -Compress
        }
        catch { Write-Warning ($file.Name + ': ' + $_.Exception.Message) }
    }
    Start-Sleep -Seconds 2
}
