# Exercise the captured-output contract. No executable, user data or workspace lookup.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$reader = Join-Path $PSScriptRoot 'check_owned_result.ps1'
if (-not (Test-Path -LiteralPath $reader -PathType Leaf)) { throw 'Missing owned result verifier.' }

$line = [Environment]::NewLine
if ($line -cne ([string][char]13 + [char]10)) { throw 'Use the Windows x64 test role.' }
$unit = "OWNED_UNIT_CONTRACT_OK$line"
$rows = @(
    'OWNED_POOL_V1 zero live=16 raw=0 candidates=544 payload=544 record_pad=224 slab_pad=3328 spare=0 capacity=4096 index=64 descriptors=192 control=24 retained=4376 ticket=24'
    'OWNED_POOL_V1 mixed live=16 raw=1 candidates=8702 payload=4606 record_pad=210 slab_pad=3376 spare=0 capacity=8192 index=64 descriptors=192 control=24 retained=8472 ticket=24'
    'OWNED_POOL_V1 raw live=16 raw=16 candidates=131072 payload=65536 record_pad=0 slab_pad=0 spare=0 capacity=65536 index=64 descriptors=192 control=24 retained=65816 ticket=24'
    'OWNED_POOL_OK'
)
$valid = ($rows -join $line) + $line
$spare = $valid.Replace('spare=0 capacity=4096', 'spare=9 capacity=4105').Replace('retained=4376', 'retained=4385')

function Check([string]$Kind, [string]$OutputText, [string]$Reject = '', [int]$Code = 0, [string]$Diagnostic = '') {
    $stdout = [Text.Encoding]::UTF8.GetBytes($OutputText)
    $stderr = [Text.Encoding]::UTF8.GetBytes($Diagnostic)
    try {
        $response = @(& $reader -Case $Kind -Stdout $stdout -Stderr $stderr -ExitCode $Code)
    } catch {
        if (-not $Reject -or $_.Exception.Message -cne "Owned result: $Reject") { throw }
        return
    }
    if ($Reject) { throw "Expected refusal: $Reject" }
    if ($response.Count -ne 1 -or $response[0] -isnot [bool] -or -not $response[0]) {
        throw 'Expected one affirmative result.'
    }
}

Check Contract $unit
Check Pool $valid
Check Pool $spare
Check Contract $valid 'contract'
Check Pool "$($rows[3])$line" 'shape'
Check Pool ($valid.Replace('live=16 raw=0', 'raw=0 live=16')) 'field'
Check Pool (($rows[1,0,2,3] -join $line) + $line) 'state'
Check Pool ($valid.Replace('payload=4606', 'payload=4607')) 'fixture'
Check Pool ($valid.Replace('spare=0 capacity=8192', 'spare=1 capacity=8192')) 'capacity'
Check Pool ($valid.Replace('retained=65816', 'retained=65815')) 'retained'
Check Pool ($valid.Replace('retained=4376 ticket=24', 'retained=4376 ticket=32')) 'layout'
Check Pool ($valid.Replace('raw=1 ', 'raw=01 ')) 'number'
Check Pool ($valid.Replace('spare=0', 'spare=18446744073709551616')) 'number'
Check Pool ($valid.Replace('spare=0', 'spare=18446744073709551615')) 'capacity'
Check Pool ($valid.Replace($line, [string][char]10)) 'shape'
Check Pool ($valid.TrimEnd()) 'shape'
Check Pool ($valid + $line) 'shape'
Check Pool ($valid.Replace('OWNED_POOL_OK', 'owned_pool_ok')) 'shape'
Check Pool ($valid + [char]0x100) 'encoding'
Check Pool ('x' * 2049) 'bytes'
Check Pool $valid 'exit' 1
Check Contract $unit 'stderr' 0 'diagnostic'

# V2 always requires all six states. No retry as the earlier three-row format.
$v2 = @(
    $rows[0].Replace('OWNED_POOL_V1', 'OWNED_POOL_V2')
    $rows[1].Replace('OWNED_POOL_V1', 'OWNED_POOL_V2')
    $rows[2].Replace('OWNED_POOL_V1', 'OWNED_POOL_V2')
    'OWNED_POOL_V2 cliff14 live=16 raw=14 candidates=114756 payload=57412 record_pad=28 slab_pad=4000 spare=0 capacity=61440 index=64 descriptors=192 control=24 retained=61720 ticket=24'
    'OWNED_POOL_V2 cliff15 live=16 raw=15 candidates=122914 payload=61474 record_pad=14 slab_pad=4048 spare=0 capacity=65536 index=64 descriptors=192 control=24 retained=65816 ticket=24'
    'OWNED_POOL_V2 near live=16 raw=0 candidates=65280 payload=65280 record_pad=0 slab_pad=256 spare=0 capacity=65536 index=64 descriptors=192 control=24 retained=65816 ticket=24'
    'OWNED_POOL_V2_OK'
)
$current = ($v2 -join $line) + $line
$under = $current.Replace('spare=0 capacity=61440', 'spare=3815 capacity=65255').Replace('retained=61720', 'retained=65535')
$tie = $current.Replace('spare=0 capacity=61440', 'spare=3816 capacity=65256').Replace('retained=61720', 'retained=65536')

Check PoolV2 $current
Check PoolV2 $under
Check PoolV2 $tie 'admission'
Check PoolV2 $valid 'shape'
Check Pool $current 'shape'
Check PoolV2 "$($v2[6])$line" 'shape'
Check PoolV2 (($v2[0,1,2,6] -join $line) + $line) 'shape'
Check PoolV2 (($v2[0,1,2,4,3,5,6] -join $line) + $line) 'state'
Check PoolV2 ($current.Replace($v2[2], $rows[2])) 'state'
Check PoolV2 ($current.Replace($v2[6], $rows[3])) 'shape'
Check PoolV2 ($current.Replace('raw=14 candidates=114756', 'candidates=114756 raw=14')) 'field'
Check PoolV2 ($current.Replace('slab_pad=4048', 'slab_pad=4047')) 'fixture'
Check PoolV2 ($current.Replace('payload=65280', 'payload=65536')) 'fixture'
Check PoolV2 ($current.Replace('capacity=61440', 'capacity=61441')) 'capacity'
Check PoolV2 ($current.Replace('retained=61720', 'retained=61721')) 'retained'
Check PoolV2 ($current.Replace($v2[5], $v2[5].Replace('ticket=24', 'ticket=32'))) 'layout'
Check PoolV2 $current 'stderr' 0 'diagnostic'
Check PoolV2 $current 'exit' 1
'Owned result controls passed: V1 and V2.'
