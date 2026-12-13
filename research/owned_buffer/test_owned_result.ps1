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
'Owned result controls passed.'
