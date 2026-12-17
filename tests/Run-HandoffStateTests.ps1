# Offline regression for the multi-executor handoff ledger (Handoff-State.ps1).
#
# Every scenario runs inside a throwaway temporary directory. This test never
# touches the real repository ledger, never starts or stops the helper, and
# never changes routes, NRPT, DNS or scheduler state.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

$script = Join-Path (Split-Path -Parent $PSScriptRoot) 'Handoff-State.ps1'
if (-not (Test-Path -LiteralPath $script)) { throw ('Handoff tool not found: ' + $script) }

# Deterministic, local fixtures. Never depend on this machine's active route or VPN.
function Get-NetIPInterface {
    param($AddressFamily,$ErrorAction)
    [pscustomobject]@{InterfaceIndex=1;InterfaceMetric=5;InterfaceAlias="WLAN";ConnectionState="Disconnected"}
    [pscustomobject]@{InterfaceIndex=2;InterfaceMetric=55;InterfaceAlias="wired";ConnectionState="Connected"}
    [pscustomobject]@{InterfaceIndex=3;InterfaceMetric=10;InterfaceAlias="third";ConnectionState="Connected"}
}
function Get-NetRoute {
    param($AddressFamily,$DestinationPrefix,$PolicyStore,$ErrorAction)
    [pscustomobject]@{InterfaceIndex=1;RouteMetric=0}
    [pscustomobject]@{InterfaceIndex=2;RouteMetric=0}
    [pscustomobject]@{InterfaceIndex=3;RouteMetric=80}
}
function Get-DnsClientNrptRule {
    param($ErrorAction)
    [pscustomobject]@{Comment='FastLinkDirectTool';NameServers=@('127.0.0.1')}
    [pscustomobject]@{Comment='Unrelated';NameServers=@('127.0.0.1')}
}
function Get-NetAdapter { param($ErrorAction) [pscustomobject]@{Name='wired';Status='Up'} }
function Get-NetTCPConnection { param($LocalPort,$State,$ErrorAction) }
function Get-ScheduledTask { param($TaskName,$ErrorAction) }
function Get-Process { param($Name,$ErrorAction) }
$passed = 0
function Assert-Test([string]$Name, [scriptblock]$Body) {
    & $Body
    $script:passed++
    Write-Output ('PASS ' + $Name)
}
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw ('Assertion failed: ' + $Message) }
}
function Assert-Refused([string]$Message, [scriptblock]$Body) {
    $refused = $false
    try { $null = & $Body } catch { $refused = $true }
    Assert-True $refused $Message
}

$roots = New-Object System.Collections.ArrayList
function New-Sandbox {
    $root = Join-Path ([IO.Path]::GetTempPath()) ('handoff-test-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $root -Force
    $null = $script:roots.Add($root)
    return $root
}
function Invoke-Handoff { param([hashtable]$Arguments) & $script @Arguments }
function Get-State {
    param([string]$Root)
    $raw = [System.IO.File]::ReadAllText((Join-Path $Root 'handoff\state.json'))
    return $raw | ConvertFrom-Json
}
function Get-Journal {
    param([string]$Root)
    $path = Join-Path $Root 'handoff\journal.jsonl'
    if (-not (Test-Path -LiteralPath $path)) { return , @() }
    # Comma operator: 'return @(...)' would unwrap a single-element array into a
    # bare object, and .Count would then be empty instead of 1.
    return , @([System.IO.File]::ReadAllLines($path) | Where-Object { $_.Trim().Length -gt 0 } | ForEach-Object { $_ | ConvertFrom-Json })
}

try {
    Assert-Test 'Get before init reports absence instead of throwing' {
        $root = New-Sandbox
        $result = Invoke-Handoff @{ Action = 'Get'; Root = $root } | Out-String
        $state = $result | ConvertFrom-Json
        Assert-True ($state.Exists -eq $false) 'An uninitialized ledger must report Exists=false.'
    }

    Assert-Test 'Init creates state and first journal line' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-True ((Get-State $root).Revision -eq 1) 'Init must start at revision 1.'
        Assert-True ((Get-State $root).Owner -eq 'dev-A') 'Init must record the owner.'
        Assert-True ((Get-Journal $root).Count -eq 1) 'Init must write exactly one journal line.'
    }

    Assert-Test 'Init is refused when a ledger already exists' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'Re-initialising would discard the record and must be refused.' {
            Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-B' }
        }
        Assert-True ((Get-State $root).Owner -eq 'dev-A') 'A refused Init must not change the owner.'
    }

    Assert-Test 'second executor cannot silently claim a live ledger' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'A held lease must block a silent takeover.' {
            Invoke-Handoff @{ Action = 'Claim'; Root = $root; Owner = 'dev-B' }
        }
        Assert-True ((Get-State $root).Owner -eq 'dev-A') 'Refused claim must preserve the owner.'
    }

    Assert-Test 'claiming a lease you already hold is refused as a duplicate' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'Re-claiming your own lease must be refused.' {
            Invoke-Handoff @{ Action = 'Claim'; Root = $root; Owner = 'dev-A' }
        }
    }

    Assert-Test 'forced takeover transfers ownership and is journalled as forced' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $null = Invoke-Handoff @{ Action = 'Claim'; Root = $root; Owner = 'dev-B'; Force = $true }
        Assert-True ((Get-State $root).Owner -eq 'dev-B') 'Forced claim must move ownership.'
        $journal = Get-Journal $root
        $forced = @($journal | Where-Object { $_.Action -eq 'Claim' })
        Assert-True ($forced.Count -ge 1) 'Forced claim must be journalled.'
        Assert-True ($forced[-1].Forced -eq $true) 'The journal must record that the claim was forced.'
    }

    Assert-Test 'update requires an explicit expected revision' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'Update without -ExpectRevision must be refused.' {
            Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; Status = 'x' }
        }
    }

    Assert-Test 'stale revision write is refused (compare and swap)' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; Status = 'one' }
        Assert-Refused 'A stale writer must not clobber newer state.' {
            Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; Status = 'two' }
        }
        Assert-True ((Get-State $root).Status -eq 'one') 'The stale write must not be applied.'
    }

    Assert-Test 'non-owner cannot update or release the ledger' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'A non-owner update must be refused.' {
            Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-B'; ExpectRevision = 1; Status = 'x' }
        }
        Assert-Refused 'A non-owner release must be refused.' {
            Invoke-Handoff @{ Action = 'Release'; Root = $root; Owner = 'dev-B'; ExpectRevision = 1; To = 'dev-C' }
        }
        Assert-True ((Get-State $root).Owner -eq 'dev-A') 'Ownership must be unchanged after refusals.'
    }

    Assert-Test 'alternating handover preserves an append-only history' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $null = Invoke-Handoff @{ Action = 'Release'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; To = 'dev-B'; Next = 'run regression' }
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-B'; ExpectRevision = 2; Status = 'working' }
        $null = Invoke-Handoff @{ Action = 'Release'; Root = $root; Owner = 'dev-B'; ExpectRevision = 3; To = 'dev-A' }
        $final = Get-State $root
        Assert-True ($final.Owner -eq 'dev-A') 'Handing back must return ownership.'
        Assert-True ($final.Revision -eq 4) 'Every mutation must advance the revision by one.'
        $journal = Get-Journal $root
        Assert-True ($journal.Count -eq 4) 'History must keep one line per mutation.'
        Assert-True (($journal | ForEach-Object { $_.Revision }) -join ',' -eq '1,2,3,4') 'Journalled revisions must be strictly increasing.'
        Assert-True (@($journal | Where-Object { $_.Action -eq 'Release' }).Count -eq 2) 'Both handovers must be recorded.'
    }

    Assert-Test 'blockers accumulate only on request and can replace the list' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; Blocker = @('one'); AddBlocker = $true }
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 2; Blocker = @('two'); AddBlocker = $true }
        Assert-True (((Get-State $root).Blockers -join ',') -eq 'one,two') 'AddBlocker must append without dropping earlier entries.'
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 3; Blocker = @('only') }
        Assert-True (((Get-State $root).Blockers -join ',') -eq 'only') 'Without AddBlocker the list must be replaced.'
    }

    Assert-Test 'duplicate blockers are collapsed' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; Blocker = @('same', 'same'); AddBlocker = $true }
        Assert-True (@((Get-State $root).Blockers).Count -eq 1) 'Repeated blockers must collapse to one entry.'
    }

    Assert-Test 'release to yourself is refused' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'Handing over to the current holder is meaningless.' {
            Invoke-Handoff @{ Action = 'Release'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; To = 'dev-A' }
        }
    }

    Assert-Test 'release without a recipient is refused' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        Assert-Refused 'Release must name who picks the work up.' {
            Invoke-Handoff @{ Action = 'Release'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1 }
        }
    }

    Assert-Test 'persisted JSON is ASCII-only so any reader decodes it' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A'; Note = '等待实网窗口' }
        $null = Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; Status = '开发中'; Blocker = @('邮件收发待验收'); AddBlocker = $true }
        foreach ($file in @((Join-Path $root 'handoff\state.json'), (Join-Path $root 'handoff\journal.jsonl'))) {
            $text = [System.IO.File]::ReadAllText($file)
            $highBytes = @([char[]]$text | Where-Object { [int]$_ -gt 126 }).Count
            Assert-True ($highBytes -eq 0) ('Non-ASCII leaked into ' + (Split-Path -Leaf $file) + '; a default-encoding reader would corrupt it.')
        }
        # Round-trips through a deliberately ANSI-ish read exactly like a human's shell would.
        $journal = Get-Journal $root
        Assert-True ($journal.Count -eq 2) 'Escaped JSON must still parse back line by line.'
        Assert-True ((($journal[1].Blockers) -join ',') -eq '邮件收发待验收') 'Escaped non-ASCII must decode to the original text.'
        Assert-True ((Get-State $root).Status -eq '开发中') 'The state file must survive escaping unchanged.'
    }

    Assert-Test 'corrupt state is refused rather than overwritten' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $path = Join-Path $root 'handoff\state.json'
        [System.IO.File]::WriteAllText($path, '{ this is not json')
        Assert-Refused 'An unreadable ledger must never be silently replaced.' {
            Invoke-Handoff @{ Action = 'Update'; Root = $root; Owner = 'dev-A'; ExpectRevision = 1; Status = 'x' }
        }
        Assert-True ([System.IO.File]::ReadAllText($path) -eq '{ this is not json') 'The corrupt file must be left untouched for inspection.'
    }

    Assert-Test 'a failed read is recorded as unknown, never as a false zero' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $facts = (Get-State $root).Facts
        # In a throwaway directory there is no git repo and no installed exe.
        Assert-True ($facts.GitHead -eq $null) 'A missing git repository must read as unknown, not as a value.'
        Assert-True ($null -eq $facts.InstalledExePresent -or $facts.InstalledExePresent -is [bool]) 'The installed-exe probe must be a real answer or unknown.'
        Assert-True ($facts.DataDirectoryPresent -ne $null) 'Local data directory presence must always resolve.'
    }

    Assert-Test 'low-cost disconnected Wi-Fi and unrelated DNS rules are excluded' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $facts = (Get-State $root).Facts
        Assert-True ($facts.DefaultEgressAdapter -eq 'wired') 'Default did not use connected links and total metric.'
        Assert-True ($facts.NrptOwnedRuleCount -eq 1) 'Unrelated NRPT rule was counted.'
        Assert-Refused 'Forced claim must respect an explicitly supplied revision.' {
            Invoke-Handoff @{Action='Claim'; Root=$root; Owner='dev-B'; Force=$true; ExpectRevision=99}
        }
    }
    Assert-Test 'verify reports no drift when nothing moved' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $report = Invoke-Handoff @{ Action = 'Verify'; Root = $root } | Out-String
        $result = $report | ConvertFrom-Json
        Assert-True ($result.DriftCount -eq 0) 'An untouched sandbox must show zero drift.'
        Assert-True ($result.Verdict -match '一致') 'A clean verify must state the record is trustworthy.'
    }

    Assert-Test 'verify flags drift when the recorded reality no longer matches' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        # Simulate 'the handoff was written under a different reality'.
        $path = Join-Path $root 'handoff\state.json'
        $state = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
        $state.Facts.DefaultEgressAdapter = 'WLAN'
        $state.Facts.NrptOwnedRuleCount = 99
        $json = $state | ConvertTo-Json -Depth 12
        $builder = New-Object System.Text.StringBuilder
        foreach ($ch in $json.ToCharArray()) {
            $code = [int]$ch
            if ($code -lt 127) { $null = $builder.Append($ch) } else { $null = $builder.Append('\u' + $code.ToString('x4')) }
        }
        [System.IO.File]::WriteAllText($path, $builder.ToString())
        $result = (Invoke-Handoff @{ Action = 'Verify'; Root = $root } | Out-String) | ConvertFrom-Json
        Assert-True ($result.DriftCount -eq 2) 'Both tampered fields must be reported.'
        $fields = @($result.Drift | ForEach-Object { $_.Field }) -join ','
        Assert-True ($fields -match 'DefaultEgressAdapter') 'Egress drift must be named.'
        Assert-True ($fields -match 'NrptOwnedRuleCount') 'NRPT drift must be named.'
        Assert-True ($result.Verdict -match '变化') 'Drift must not be reported as trustworthy.'
    }

    Assert-Test 'verify does not mistake an unreadable field for drift' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $path = Join-Path $root 'handoff\state.json'
        $state = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
        # Null on either side means 'unknown', which must never raise drift.
        $state.Facts.DnsTcp53ListenerCount = $null
        $json = $state | ConvertTo-Json -Depth 12
        $builder = New-Object System.Text.StringBuilder
        foreach ($ch in $json.ToCharArray()) {
            $code = [int]$ch
            if ($code -lt 127) { $null = $builder.Append($ch) } else { $null = $builder.Append('\u' + $code.ToString('x4')) }
        }
        [System.IO.File]::WriteAllText($path, $builder.ToString())
        $result = (Invoke-Handoff @{ Action = 'Verify'; Root = $root } | Out-String) | ConvertFrom-Json
        $named = @($result.Drift | ForEach-Object { $_.Field })
        Assert-True (-not ($named -contains 'DnsTcp53ListenerCount')) 'An unreadable field is unknown, not changed.'
    }

    Assert-Test 'read-only actions never write to the ledger' {
        $root = New-Sandbox
        $null = Invoke-Handoff @{ Action = 'Init'; Root = $root; Owner = 'dev-A' }
        $statePath = Join-Path $root 'handoff\state.json'
        $journalPath = Join-Path $root 'handoff\journal.jsonl'
        $stateHash = (Get-FileHash -LiteralPath $statePath -Algorithm SHA256).Hash
        $journalHash = (Get-FileHash -LiteralPath $journalPath -Algorithm SHA256).Hash
        $null = Invoke-Handoff @{ Action = 'Get'; Root = $root }
        $null = Invoke-Handoff @{ Action = 'Verify'; Root = $root }
        Assert-True ((Get-FileHash -LiteralPath $statePath -Algorithm SHA256).Hash -eq $stateHash) 'Get/Verify must not rewrite state.'
        Assert-True ((Get-FileHash -LiteralPath $journalPath -Algorithm SHA256).Hash -eq $journalHash) 'Get/Verify must not append to the journal.'
    }

    Assert-Test 'the maintenance tool is not part of the compiled production sources' {
        $sources = @(& (Join-Path (Split-Path -Parent $PSScriptRoot) 'ProductionSources.ps1'))
        $names = @($sources | ForEach-Object { Split-Path -Leaf $_ })
        Assert-True (-not ($names -contains 'Handoff-State.ps1')) 'Handoff tooling must never be compiled into the application.'
    }

    Write-Output ('HANDOFF_TESTS_OK ' + $passed)
    # The ledger probes run git in throwaway directories, so those child
    # processes leave a non-zero $LASTEXITCODE behind. Clear it so a caller
    # that chains on $LASTEXITCODE does not read a false failure.
    $global:LASTEXITCODE = 0
}
finally {
    foreach ($root in $roots) {
        if (Test-Path -LiteralPath $root) {
            $resolved = (Resolve-Path -LiteralPath $root).Path
            $parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
            if ([IO.Path]::GetFullPath((Split-Path -Parent $resolved)).TrimEnd('\') -ne $parent -or
                (Split-Path -Leaf $resolved) -notlike 'handoff-test-*') {
                throw 'Refusing unsafe cleanup'
            }
            Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}