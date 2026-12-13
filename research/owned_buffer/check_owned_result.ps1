# Check one complete Windows x64 capture. This does not launch or trust an image.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Contract', 'Pool')][string]$Case,
    [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Stdout,
    [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Stderr,
    [Parameter(Mandatory)][int]$ExitCode
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ExitCode -ne 0) { throw 'Owned result: exit' }
if ($Stderr.Length) { throw 'Owned result: stderr' }
if (-not $Stdout.Length -or $Stdout.Length -gt 2048) { throw 'Owned result: bytes' }
foreach ($b in $Stdout) {
    if ($b -notin 10, 13 -and ($b -lt 32 -or $b -gt 126)) { throw 'Owned result: encoding' }
}
$text = [Text.Encoding]::ASCII.GetString($Stdout)
$crlf = [string][char]13 + [char]10
if ($Case -eq 'Contract') {
    if (-not $text.Equals("OWNED_UNIT_CONTRACT_OK$crlf", [StringComparison]::Ordinal)) {
        throw 'Owned result: contract'
    }
    return $true
}

$lines = $text.Split([string[]]@($crlf), [StringSplitOptions]::None)
if ($lines.Count -ne 5 -or $lines[4].Length -or $lines[3] -cne 'OWNED_POOL_OK') {
    throw 'Owned result: shape'
}
$keys = 'live raw candidates payload record_pad slab_pad spare capacity index descriptors control retained ticket'.Split(' ')
$states = 'zero','mixed','raw'
$expected = @(
    @(16, 0, 544, 544, 224, 3328),
    @(16, 1, 8702, 4606, 210, 3376),
    @(16, 16, 131072, 65536, 0, 0)
)
$layout = $null
for ($i = 0; $i -lt 3; ++$i) {
    $words = $lines[$i].Split([char]32)
    if ($words.Count -ne $keys.Count + 2 -or $words[0] -cne 'OWNED_POOL_V1' -or
        $words[1] -cne $states[$i]) { throw 'Owned result: state' }
    $row = @{}
    for ($j = 0; $j -lt $keys.Count; ++$j) {
        $field = $words[$j + 2].Split([char]61)
        if ($field.Count -ne 2 -or $field[0] -cne $keys[$j]) { throw 'Owned result: field' }
        [uint64]$value = 0
        if ($field[1] -cnotmatch '\A(?:0|[1-9][0-9]{0,19})\z' -or
            -not [uint64]::TryParse($field[1], [Globalization.NumberStyles]::None,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$value)) { throw 'Owned result: number' }
        if ($j -lt 6 -and $value -ne $expected[$i][$j]) { throw 'Owned result: fixture' }
        # Keep intermediate sums wider than size_t. Never wrap or compare as double.
        $row[$keys[$j]] = [decimal]$value
    }
    if ($row.capacity -ne ($row.payload + $row.record_pad + $row.slab_pad + $row.spare)) {
        throw 'Owned result: capacity'
    }
    if ($row.retained -ne ($row.capacity + $row.index + $row.descriptors + $row.control)) {
        throw 'Owned result: retained'
    }
    # One directory and ticket shape for all three snapshots of the same pool.
    if ($row.index -ne 64 -or $row.descriptors -lt 192 -or $row.control -le 0 -or $row.ticket -le 0) {
        throw 'Owned result: layout'
    }
    $signature = @($row.index, $row.descriptors, $row.control, $row.ticket) -join ':'
    if ($i -and $layout -cne $signature) { throw 'Owned result: layout' }
    $layout = $signature
}
return $true
