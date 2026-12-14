# Check one complete Windows x64 capture. This does not launch or trust an image.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Contract', 'Pool', 'PoolV2', 'XpressBufferV1')][string]$Case,
    [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Stdout,
    [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Stderr,
    [Parameter(Mandatory)][int]$ExitCode
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ExitCode -ne 0) { throw 'Owned result: exit' }
if ($Stderr.Length) { throw 'Owned result: stderr' }
# Four bounded hex rows and their marker; all other profiles retain 2 KiB.
$limit = if ($Case -eq 'XpressBufferV1') { 345455 } else { 2048 }
if (-not $Stdout.Length -or $Stdout.Length -gt $limit) { throw 'Owned result: bytes' }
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

if ($Case -eq 'XpressBufferV1') {
    # Frame evidence only. No codec invocation or producer authentication.
    $frames = $text.Split([string[]]@($crlf), 7, [StringSplitOptions]::None)
    if ($frames.Count -ne 6 -or $frames[5].Length -or $frames[4] -cne 'XPRESS_BUFFER_OK cases=4') {
        throw 'Owned result: shape'
    }
    $fixtures = @(
        @('zero4k', 4096, 'ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7'),
        @('ramp4k', 4096, 'c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193'),
        @('noise4k', 4096, 'f2bf781e1932af5faf5740e5d320535f15f5f1ac7a06fc0190085e0c7e134469'),
        @('ramp64k', 65536, '7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2')
    )
    $pattern = [regex]('\AXPRESS_BUFFER_V1 id=(?<id>[a-z0-9]+) n=(?<n>[1-9][0-9]{0,4}) ' +
        'input_sha256=(?<inputHash>[0-9a-f]{64}) stored=(?<used>[1-9][0-9]{0,19}) ' +
        'capacity=(?<cap>[1-9][0-9]{0,19}) frame_sha256=(?<frameHash>[0-9a-f]{64}) ' +
        'restored=(?<size>[1-9][0-9]{0,4}) restored_sha256=(?<outputHash>[0-9a-f]{64}) ' +
        'frame_hex=(?<hex>[0-9a-f]+)\z')
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i = 0; $i -lt $fixtures.Count; ++$i) {
        $row = $pattern.Match($frames[$i])
        if (-not $row.Success) { throw 'Owned result: field' }
        $v = $row.Groups
        $id, $n, $sha = $fixtures[$i]
        if ($v['id'].Value -cne $id -or $v['n'].Value -cne [string]$n -or $v['size'].Value -cne [string]$n -or
            $v['inputHash'].Value -cne $sha -or $v['outputHash'].Value -cne $sha) {
            throw 'Owned result: fixture'
        }
        [uint64]$used = 0
        [uint64]$capacity = 0
        if (-not [uint64]::TryParse($v['used'].Value, [ref]$used) -or
            -not [uint64]::TryParse($v['cap'].Value, [ref]$capacity)) { throw 'Owned result: number' }
        if ($capacity -lt $used) { throw 'Owned result: capacity' }
        $hex = $v['hex'].Value
        if ($used -gt (2 * $n + 4096)) { throw 'Owned result: extent' }
        if ($hex.Length -ne (2 * [int]$used)) { throw 'Owned result: extent' }
        $bytes = [Convert]::FromHexString($hex)
        $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        if ($v['frameHash'].Value -cne $digest) { throw 'Owned result: digest' }
        if (-not $seen.Add($hex)) { throw 'Owned result: duplicate' }
    }
    return $true
}

$lines = $text.Split([string[]]@($crlf), [StringSplitOptions]::None)
# Select once. V2 must not accept an old prefix or fall back on failure.
$current = $Case -eq 'PoolV2'
$count = if ($current) { 6 } else { 3 }
$tag = if ($current) { 'OWNED_POOL_V2' } else { 'OWNED_POOL_V1' }
$marker = if ($current) { 'OWNED_POOL_V2_OK' } else { 'OWNED_POOL_OK' }
if ($lines.Count -ne ($count + 2) -or $lines[$count + 1].Length -or $lines[$count] -cne $marker) {
    throw 'Owned result: shape'
}
$keys = 'live raw candidates payload record_pad slab_pad spare capacity index descriptors control retained ticket'.Split(' ')
$states = 'zero','mixed','raw','cliff14','cliff15','near'
$expected = @(
    @(16, 0, 544, 544, 224, 3328),
    @(16, 1, 8702, 4606, 210, 3376),
    @(16, 16, 131072, 65536, 0, 0),
    @(16, 14, 114756, 57412, 28, 4000),
    @(16, 15, 122914, 61474, 14, 4048),
    @(16, 0, 65280, 65280, 0, 256)
)
$layout = $null
for ($i = 0; $i -lt $count; ++$i) {
    $words = $lines[$i].Split([char]32)
    if ($words.Count -ne $keys.Count + 2 -or $words[0] -cne $tag -or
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
    # This control requires the 15-slab state to beat 16 raw units.
    # Count actual spare capacity and the complete object, not just stored bytes.
    if ($current -and $states[$i] -ceq 'cliff14' -and $row.retained -ge 65536) {
        throw 'Owned result: admission'
    }
    # All states use the same directory and ticket shape.
    if ($row.index -ne 64 -or $row.descriptors -lt 192 -or $row.control -le 0 -or $row.ticket -le 0) {
        throw 'Owned result: layout'
    }
    $signature = @($row.index, $row.descriptors, $row.control, $row.ticket) -join ':'
    if ($i -and $layout -cne $signature) { throw 'Owned result: layout' }
    $layout = $signature
}
return $true
