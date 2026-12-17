<#
.SYNOPSIS
Multi-executor handoff ledger for FastLinkDirectTool.

.DESCRIPTION
Keeps one authoritative snapshot of "where the work stands" plus an append-only
journal, so two executors (human or AI) can alternate on the same working tree
without either one relying on prose or on memory of a previous chat.

Safety properties this script deliberately has:
  - Read-only by default. 'Get' performs no write and no network change.
  - Never touches the helper's DNS listener, routes, NRPT, proxy or scheduler.
  - 'Verify' only reads installed file metadata, process identity and adapter
    state; it never starts, stops, installs or reconfigures anything.
  - Adapter/NRPT/route reads that fail are recorded as unknown (null), never as
    a false zero/success claim, per AGENTS.md.
  - Exclusive-lease claim: a second executor cannot silently take over.
  - Revision compare-and-swap on every write, so a stale writer cannot clobber.

This file is maintenance tooling. It is NOT part of ProductionSources.ps1 and
is never compiled into or executed by the application.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('Get', 'Verify', 'Claim', 'Update', 'Release', 'Init')]
    [string]$Action = 'Get',

    # Repository root. Defaults to this script's folder.
    [string]$Root = $PSScriptRoot,

    # Identity of the executor performing the action.
    [string]$Owner = $env:COMPUTERNAME + '\' + $env:USERNAME,

    # Advisory status line, e.g. '闲置', '开发中', '等待实网窗口'.
    [string]$Status,

    # What the next executor should pick up first.
    [string]$Next,

    # Blockers that stop progress. Replaces the stored list unless -AddBlocker.
    [string[]]$Blocker,

    [switch]$AddBlocker,

    # Free-text note; recorded in the append-only journal only.
    [string]$Note,

    # Executor taking over on Release.
    [string]$To,

    # Required for every mutating action; guards against stale writers.
    [int]$ExpectRevision = -1,

    # Only for Claim: override an existing lease held by someone else.
    [switch]$Force,

    # Only for Verify: include full detail in the JSON output.
    [switch]$Detailed
)

$ErrorActionPreference = 'Stop'

$HandoffDir = Join-Path $Root 'handoff'
$StatePath = Join-Path $HandoffDir 'state.json'
$JournalPath = Join-Path $HandoffDir 'journal.jsonl'
$LockPath = Join-Path $HandoffDir '.lock'
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Get-UtcStamp { return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Enter-HandoffLock {
    if (-not (Test-Path -LiteralPath $HandoffDir)) {
        $null = New-Item -ItemType Directory -Path $HandoffDir -Force
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while ($true) {
        try {
            return [System.IO.File]::Open($LockPath, 'OpenOrCreate', 'ReadWrite', 'None')
        }
        catch {
            if ([DateTime]::UtcNow -gt $deadline) {
                throw '交接锁被占用：另一个执行者正在写入交接记录，请稍后重试。'
            }
            Start-Sleep -Milliseconds 60
        }
    }
}

function Exit-HandoffLock {
    param($Handle)
    if ($null -ne $Handle) { try { $Handle.Dispose() } catch { } }
}

function Read-HandoffState {
    if (-not (Test-Path -LiteralPath $StatePath)) { return $null }
    $raw = [System.IO.File]::ReadAllText($StatePath, $Utf8)
    if ([string]::IsNullOrWhiteSpace($raw)) { throw ('交接状态文件为空，拒绝覆盖：' + $StatePath) }
    try { return $raw | ConvertFrom-Json }
    catch { throw ('交接状态文件不是合法 JSON，拒绝覆盖：' + $StatePath) }
}

# Atomic same-volume replace: temp file first, then move over the target.
# Never leaves a half-written state.json behind.
# JSON is emitted ASCII-only (non-ASCII escaped as \uXXXX) so the file stays
# correct no matter which encoding a tool assumes when reading it back.
function ConvertTo-HandoffJson {
    param($InputObject, [int]$Depth = 12, [switch]$Compress)
    $json = if ($Compress) {
        $InputObject | ConvertTo-Json -Depth $Depth -Compress
    } else {
        $InputObject | ConvertTo-Json -Depth $Depth
    }
    if ($null -eq $json) { return 'null' }
    $builder = New-Object System.Text.StringBuilder ($json.Length + 64)
    foreach ($ch in $json.ToCharArray()) {
        $code = [int]$ch
        # CR/LF/TAB outside string literals are legal JSON whitespace, so they are
        # emitted verbatim. ConvertTo-Json already escapes anything meaningful
        # inside a literal. Other controls and all non-ASCII are \uXXXX escaped.
        if ($code -lt 32) {
            switch ($code) {
                9 { $null = $builder.Append($ch) }
                10 { $null = $builder.Append($ch) }
                13 { $null = $builder.Append($ch) }
                default { $null = $builder.Append('\u' + $code.ToString('x4')) }
            }
        }
        elseif ($code -lt 127) { $null = $builder.Append($ch) }
        else { $null = $builder.Append('\u' + $code.ToString('x4')) }
    }
    return $builder.ToString()
}

function Write-HandoffState {
    param($State)
    $json = ConvertTo-HandoffJson -InputObject $State -Depth 12
    $temp = $StatePath + '.tmp-' + [guid]::NewGuid().ToString('N')
    try {
        [System.IO.File]::WriteAllText($temp, $json, $Utf8)
        Move-Item -LiteralPath $temp -Destination $StatePath -Force
    }
    finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    }
}

# Append-only. One JSON object per line. Never rewritten or truncated.
function Add-HandoffJournal {
    param([hashtable]$Event)
    $line = ConvertTo-HandoffJson -InputObject $Event -Depth 8 -Compress
    [System.IO.File]::AppendAllText($JournalPath, $line + "`n", $Utf8)
}

function Get-SafeChild { return [System.Collections.Specialized.OrderedDictionary]::new() }

# Read-only live facts. Any failed read becomes $null, never a false negative.
function Get-HandoffFacts {
    $facts = Get-SafeChild
    $facts['CollectedAtUtc'] = Get-UtcStamp

    # --- source tree ---
    try {
        $head = & git -C $Root rev-parse HEAD 2>$null
        $facts['GitHead'] = if ($LASTEXITCODE -eq 0) { "$head".Trim() } else { $null }
    }
    catch { $facts['GitHead'] = $null }
    try {
        $porcelain = @(& git -C $Root status --porcelain=v1 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $facts['GitDirtyCount'] = $porcelain.Count
            $facts['GitDirtyFiles'] = @($porcelain | ForEach-Object { "$_".Substring(3).Trim() } | Sort-Object)
        }
        else { $facts['GitDirtyCount'] = $null; $facts['GitDirtyFiles'] = $null }
    }
    catch { $facts['GitDirtyCount'] = $null; $facts['GitDirtyFiles'] = $null }

    # --- installed application ---
    $exe = Join-Path $env:ProgramFiles 'FastLinkDirectTool\FastLinkDirectTool.exe'
    try {
        if (Test-Path -LiteralPath $exe) {
            $item = Get-Item -LiteralPath $exe
            $facts['InstalledExePresent'] = $true
            $facts['InstalledExeVersion'] = "$($item.VersionInfo.FileVersion)".Trim()
            $facts['InstalledExeLength'] = $item.Length
            $facts['InstalledExeSha256'] = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        }
        else { $facts['InstalledExePresent'] = $false }
    }
    catch {
        $facts['InstalledExePresent'] = $null
    }

    # --- running helper process ---
    try {
        $procs = @(Get-Process -Name 'FastLinkDirectTool' -ErrorAction Stop)
        $facts['HelperProcessIds'] = @($procs | ForEach-Object { $_.Id } | Sort-Object)
        $facts['HelperStartedAt'] = @($procs | ForEach-Object { if ($_.StartTime) { $_.StartTime.ToString('yyyy-MM-ddTHH:mm:sszzz') } else { $null } })
    }
    catch { $facts['HelperProcessIds'] = $null; $facts['HelperStartedAt'] = $null }

    # --- per-user runtime data (presence and timestamps only, never contents) ---
    $data = Join-Path $env:LOCALAPPDATA 'FastLinkDirectTool'
    $facts['DataDirectoryPresent'] = Test-Path -LiteralPath $data
    if ($facts['DataDirectoryPresent']) {
        foreach ($pair in @(@('DualJournal', 'dual-session.json'), @('Config', 'config.json'), @('DualProfile', 'dual-profile.json'))) {
            $path = Join-Path $data $pair[1]
            if (Test-Path -LiteralPath $path) {
                $facts[$pair[0] + 'Present'] = $true
                $facts[$pair[0] + 'ModifiedUtc'] = (Get-Item -LiteralPath $path).LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            }
            else { $facts[$pair[0] + 'Present'] = $false }
        }
    }

    # --- network surface: read-only, nullable on failure ---
    try {
        $facts['NrptOwnedRuleCount'] = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object {
            ($_.Comment -eq 'FastLinkDirectTool' -or $_.Comment -match '^FastLinkDirectTool\.DualNetwork:[0-9a-f-]{36}$') -and
            @($_.NameServers).Count -eq 1 -and @($_.NameServers)[0] -eq '127.0.0.1'
        }).Count
    }
    catch { $facts['NrptOwnedRuleCount'] = $null }
    try {
        $listeners = @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction Stop)
        $facts['DnsTcp53ListenerCount'] = $listeners.Count
    }
    catch { $facts['DnsTcp53ListenerCount'] = $null }
    try {
        # A disabled radio can leave its preferred default route in ActiveStore.
        # Rank only connected IPv4 interfaces. This is a preference, not a packet trace.
        $online = @{}
        foreach ($card in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop)) {
            if ($card.ConnectionState -eq 'Connected') { $online[[int]$card.InterfaceIndex] = $card }
        }
        $ranked = @(foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction Stop)) {
            $card = $online[[int]$r.InterfaceIndex]
            if ($null -eq $card) { continue }
            if ($null -eq $card.InterfaceMetric -or $null -eq $r.RouteMetric) { throw 'metric unavailable' }
            [pscustomobject]@{ Name=$card.InterfaceAlias; Cost=([long]$r.RouteMetric + [long]$card.InterfaceMetric) }
        })
        $minimum = ($ranked | Measure-Object -Property Cost -Minimum).Minimum
        $best = @($ranked | Where-Object Cost -eq $minimum | Select-Object -ExpandProperty Name -Unique)
        $facts['DefaultEgressAdapter'] = if ($best.Count -eq 1) { $best[0] } else { $null }
    }
    catch { $facts['DefaultEgressAdapter'] = $null }
    try {
        $facts['UpAdapterNames'] = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.Name } | Sort-Object)
    }
    catch { $facts['UpAdapterNames'] = $null }

    # --- scheduler ---
    try {
        $tasks = @(Get-ScheduledTask -TaskName 'FastLinkDirectTool', 'FastLinkDiagnosticMonitor' -ErrorAction Stop)
        $facts['ScheduledTasks'] = @($tasks | ForEach-Object { "$($_.TaskName)=$($_.State)" } | Sort-Object)
    }
    catch { $facts['ScheduledTasks'] = $null }

    return $facts
}

# Keys whose change would mean the recorded handoff context no longer holds.
$DriftKeys = @(
    'GitHead', 'GitDirtyCount', 'InstalledExePresent', 'InstalledExeVersion', 'InstalledExeSha256',
    'HelperProcessIds', 'DualJournalPresent', 'NrptOwnedRuleCount', 'DnsTcp53ListenerCount',
    'DefaultEgressAdapter', 'UpAdapterNames', 'ScheduledTasks'
)

function Compare-HandoffFacts {
    param($Recorded, $Current)
    $drift = New-Object System.Collections.ArrayList
    if ($null -eq $Recorded) { return $drift }
    $recordedProps = @($Recorded.PSObject.Properties)
    foreach ($name in $DriftKeys) {
        $property = $recordedProps | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($null -eq $property) { continue }
        $before = $property.Value
        $after = if ($Current.Contains($name)) { $Current[$name] } else { $null }
        # A failed read is 'unknown', not 'changed'.
        if ($null -eq $after -or $null -eq $before) { continue }
        $beforeText = ($before | ConvertTo-Json -Depth 6 -Compress)
        $afterText = ($after | ConvertTo-Json -Depth 6 -Compress)
        if ($beforeText -ne $afterText) {
            $null = $drift.Add([ordered]@{ Field = $name; Recorded = $before; Current = $after })
        }
    }
    return $drift
}

function New-HandoffState {
    param([string]$By)
    $now = Get-UtcStamp
    return [ordered]@{
        Schema        = 1
        Revision      = 1
        Owner         = $By
        ClaimedAtUtc  = $now
        UpdatedAtUtc  = $now
        Status        = if ($Status) { $Status } else { '开发中' }
        Next          = $Next
        Blockers      = @()
        Facts         = (Get-HandoffFacts)
    }
}

function Assert-Revision {
    param($State, [int]$Expected, [string]$Verb)
    if ($null -eq $State) { throw ('尚无交接状态；先执行 Claim 初始化：' + $Verb) }
    if ($Expected -lt 0) { throw ('执行 ' + $Verb + ' 必须显式给出 -ExpectRevision <当前版本号>。') }
    if ([int]$State.Revision -ne $Expected) {
        throw ('版本已变化：期望 ' + $Expected + '，当前 ' + $State.Revision + '。请重新 Get 后再写入，避免覆盖他人修改。')
    }
}

function Assert-Owner {
    param($State)
    if (-not [string]::Equals("$($State.Owner)", $Owner, [StringComparison]::OrdinalIgnoreCase)) {
        throw ('当前交接由 ' + $State.Owner + ' 持有；' + $Owner + ' 不是持有者。需要交接请让持有者执行 Release。')
    }
}

try {
    switch ($Action) {

        'Get' {
            $state = Read-HandoffState
            if ($null -eq $state) {
                [ordered]@{ Exists = $false; Root = $Root; StatePath = $StatePath; Hint = '尚未建立交接状态；执行 Claim 初始化。' } | ConvertTo-Json -Depth 8
                break
            }
            [ordered]@{
                Exists        = $true
                StatePath     = $StatePath
                JournalPath   = $JournalPath
                Revision      = $state.Revision
                Owner         = $state.Owner
                ClaimedAtUtc  = $state.ClaimedAtUtc
                UpdatedAtUtc  = $state.UpdatedAtUtc
                Status        = $state.Status
                Next          = $state.Next
                Blockers      = @($state.Blockers)
                JournalLines  = if (Test-Path -LiteralPath $JournalPath) { (Get-Content -LiteralPath $JournalPath).Count } else { 0 }
                Facts         = $state.Facts
            } | ConvertTo-Json -Depth 10
        }

        'Verify' {
            $state = Read-HandoffState
            if ($null -eq $state) { throw '尚未建立交接状态；执行 Claim 初始化。' }
            $current = Get-HandoffFacts
            $drift = @(Compare-HandoffFacts -Recorded $state.Facts -Current $current)
            $unknown = @($DriftKeys | Where-Object {
                -not $current.Contains($_) -or $null -eq $current[$_] -or
                $null -eq $state.Facts.PSObject.Properties[$_] -or $null -eq $state.Facts.PSObject.Properties[$_].Value
            })
            $result = [ordered]@{
                Revision     = $state.Revision
                Owner        = $state.Owner
                Status       = $state.Status
                Next         = $state.Next
                Blockers     = @($state.Blockers)
                DriftCount   = $drift.Count
                Drift        = @($drift)
                Current      = if ($Detailed) { $current } else { $null }
                Unknown      = $unknown
                Verdict      = if ($drift.Count -eq 0 -and $unknown.Count) { '已可比字段一致，仍有未知项，操作前复核。' } elseif ($drift.Count -eq 0) { '可比字段与交接记录一致。' } else { '现场已变化；先逐项核对 Drift，再决定是否沿用记录。' }
            }
            $result | ConvertTo-Json -Depth 10
        }

        'Init' {
            $handle = Enter-HandoffLock
            try {
                if (Test-Path -LiteralPath $StatePath) { throw ('交接状态已存在，拒绝重建（会丢失记录）：' + $StatePath) }
                $state = New-HandoffState -By $Owner
                Write-HandoffState -State $state
                Add-HandoffJournal -Event @{ At = (Get-UtcStamp); Action = 'Init'; By = $Owner; Revision = $state.Revision; Note = $Note }
                Write-Output ('已建立交接状态：' + $StatePath)
                Write-Output ('Revision=' + $state.Revision + ' Owner=' + $Owner)
            }
            finally { Exit-HandoffLock $handle }
        }

        'Claim' {
            $handle = Enter-HandoffLock
            try {
                $state = Read-HandoffState
                if ($null -ne $state -and -not $Force) {
                    if ([string]::Equals("$($state.Owner)", $Owner, [StringComparison]::OrdinalIgnoreCase)) {
                        throw ('交接已由你本人持有：Revision=' + $state.Revision + '。继续工作用 Update，不要重复 Claim。')
                    }
                    throw ('交接由 ' + $state.Owner + ' 持有（Revision=' + $state.Revision + '）。' +
                        '请让持有者执行 Release，或确认对方已停止后由你加 -Force 显式接管。')
                }
                if ($null -eq $state) {
                    $state = New-HandoffState -By $Owner
                    $event = @{ At = (Get-UtcStamp); Action = 'Claim'; By = $Owner; Revision = $state.Revision; Note = $Note }
                }
                else {
                    if ($ExpectRevision -ge 0) { Assert-Revision -State $state -Expected $ExpectRevision -Verb 'Claim' }
                    $previous = $state.Owner
                    $state.Owner = $Owner
                    $state.ClaimedAtUtc = Get-UtcStamp
                    $state.UpdatedAtUtc = Get-UtcStamp
                    $state.Revision = [int]$state.Revision + 1
                    if ($PSBoundParameters.ContainsKey('Status') -and $Status) { $state.Status = $Status }
                    if ($PSBoundParameters.ContainsKey('Next')) { $state.Next = $Next }
                    $state.Facts = Get-HandoffFacts
                    $event = @{ At = (Get-UtcStamp); Action = 'Claim'; By = $Owner; From = $previous; Revision = $state.Revision; Forced = [bool]$Force; Note = $Note }
                }
                Write-HandoffState -State $state
                Add-HandoffJournal -Event $event
                Write-Output ('接管完成：Owner=' + $Owner + ' Revision=' + $state.Revision)
                if ($event.ContainsKey('From')) { Write-Output ('上一持有者：' + $event['From']) }
            }
            finally { Exit-HandoffLock $handle }
        }

        'Update' {
            $handle = Enter-HandoffLock
            try {
                $state = Read-HandoffState
                Assert-Revision -State $state -Expected $ExpectRevision -Verb 'Update'
                Assert-Owner -State $state
                if ($PSBoundParameters.ContainsKey('Status') -and $Status) { $state.Status = $Status }
                if ($PSBoundParameters.ContainsKey('Next')) { $state.Next = $Next }
                if ($PSBoundParameters.ContainsKey('Blocker')) {
                    if ($AddBlocker) { $state.Blockers = @(@($state.Blockers) + @($Blocker) | Where-Object { $_ } | Select-Object -Unique) }
                    else { $state.Blockers = @($Blocker | Where-Object { $_ }) }
                }
                $state.UpdatedAtUtc = Get-UtcStamp
                $state.Revision = [int]$state.Revision + 1
                $state.Facts = Get-HandoffFacts
                Write-HandoffState -State $state
                Add-HandoffJournal -Event @{ At = (Get-UtcStamp); Action = 'Update'; By = $Owner; Revision = $state.Revision; Status = $state.Status; Next = $state.Next; Blockers = @($state.Blockers); Note = $Note }
                Write-Output ('已更新：Revision=' + $state.Revision + ' Status=' + $state.Status)
            }
            finally { Exit-HandoffLock $handle }
        }

        'Release' {
            if (-not $To) { throw 'Release 必须给出 -To <接手者>，否则交接对象不明。' }
            $handle = Enter-HandoffLock
            try {
                $state = Read-HandoffState
                Assert-Revision -State $state -Expected $ExpectRevision -Verb 'Release'
                Assert-Owner -State $state
                if ([string]::Equals($To, $Owner, [StringComparison]::OrdinalIgnoreCase)) { throw '不能交接给自己。' }
                $previous = $state.Owner
                $state.Owner = $To
                $state.ClaimedAtUtc = Get-UtcStamp
                $state.UpdatedAtUtc = Get-UtcStamp
                $state.Revision = [int]$state.Revision + 1
                if ($PSBoundParameters.ContainsKey('Status') -and $Status) { $state.Status = $Status }
                if ($PSBoundParameters.ContainsKey('Next')) { $state.Next = $Next }
                if ($PSBoundParameters.ContainsKey('Blocker')) {
                    if ($AddBlocker) { $state.Blockers = @(@($state.Blockers) + @($Blocker) | Where-Object { $_ } | Select-Object -Unique) }
                    else { $state.Blockers = @($Blocker | Where-Object { $_ }) }
                }
                $state.Facts = Get-HandoffFacts
                Write-HandoffState -State $state
                Add-HandoffJournal -Event @{ At = (Get-UtcStamp); Action = 'Release'; By = $previous; To = $To; Revision = $state.Revision; Status = $state.Status; Next = $state.Next; Note = $Note }
                Write-Output ('已交接：' + $previous + ' -> ' + $To + ' Revision=' + $state.Revision)
            }
            finally { Exit-HandoffLock $handle }
        }
    }
}
catch {
    # Terminate this invocation only. A bare 'exit 1' would kill the whole
    # host session, so this tool could not be driven from another script.
    throw $_.Exception
}