# Independent frozen neutral Merkle KAT. Caller supplies exact held parsed JSON.
# No file, stock, process, network or native calls. No helper self-acquisition.
function P0Test-Check($condition, [string]$label) {
    if (-not $condition) { throw [System.InvalidOperationException]::new('MERKLE_KAT_' + $label) }
}
function P0Test-EqualBytes([byte[]]$a,[byte[]]$b) {
    if ($a.Length -ne $b.Length) { return $false }
    for ($i=0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
    return $true
}
function P0Test-IndependentPin([byte[]]$bytes) {
    $prefix = [Text.Encoding]::ASCII.GetBytes('blob ' + $bytes.Length.ToString([Globalization.CultureInfo]::InvariantCulture) + [char]0)
    $blob = [byte[]]($prefix + $bytes)
    return ,([object[]]@(
        [long]$bytes.Length,
        ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()),
        ([Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($blob)).ToLowerInvariant()),
        ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($blob)).ToLowerInvariant())
    ))
}
function P0Test-MatchPin([byte[]]$bytes,$expected,[string]$label) {
    $actual = P0Test-IndependentPin $bytes
    P0Test-Check ($expected.Length -eq 4 -and $actual[0] -eq $expected[0] -and $actual[1] -ceq $expected[1] -and $actual[2] -ceq $expected[2] -and $actual[3] -ceq $expected[3]) $label
}
function P0Test-Canonical($outer) {
    # Fixture envelopes have only ASCII keys and strings or the exact bool trap.
    $keys = [string[]]@($outer.Keys)
    [Array]::Sort($keys,[StringComparer]::Ordinal)
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($key in $keys) {
        $parts.Add((ConvertTo-Json -InputObject $key -Compress) + ':' + (ConvertTo-Json -InputObject $outer[$key] -Compress))
    }
    return ,([Text.Encoding]::ASCII.GetBytes('{' + [string]::Join(',', $parts) + '}' + [char]10))
}
function P0Test-Part([byte[]]$raw,[int]$start,[int]$n) {
    if ($start -lt 0 -or $n -lt 0 -or $start -gt $raw.Length -or $n -gt $raw.Length-$start) { throw 'MERKLE_KAT_slice' }
    $part = [byte[]]::new($n)
    [Array]::Copy($raw,$start,$part,0,$n)
    return ,$part
}
function P0Test-U([byte[]]$raw,[int]$start,[int]$count) {
    $v = [long]0
    for ($i=0; $i -lt $count; $i++) { $v += [long]$raw[$start+$i] * ([long]1 -shl (8*$i)) }
    return $v
}
function P0Test-Put([byte[]]$raw,[int]$start,[long]$value,[int]$count) {
    for ($i=0; $i -lt $count; $i++) { $raw[$start+$i] = [byte](($value -shr (8*$i)) -band 255) }
}
function P0Test-Envelope([byte[]]$raw) {
    $outer = @{
        version='1'
        packetBytes=$raw.Length.ToString([Globalization.CultureInfo]::InvariantCulture)
        packetSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
        chunks=([int][Math]::Ceiling($raw.Length / 6000)).ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    $count = [int]$outer.chunks
    for ($i=0; $i -lt 6; $i++) {
        $key = 'chunk' + $i.ToString([Globalization.CultureInfo]::InvariantCulture)
        $outer[$key] = '-'
        if ($i -lt $count) {
            $outer[$key] = [Convert]::ToBase64String((P0Test-Part $raw ($i*6000) ([Math]::Min(6000,$raw.Length-$i*6000))))
        }
    }
    return ,$outer
}
function P0Test-Observations($fixture) {
    $rows = @{}
    foreach ($path in $fixture.observedRoles.Keys) {
        $r = $fixture.observedRoles[$path]
        $rows[$path] = [object[]]@($r[0],$r[1],$r[2])
    }
    return ,$rows
}
function P0Test-Bodies([string]$label,$fixture) {
    $rows = @{}
    foreach ($path in $fixture.observedRoles.Keys) {
        $rows[$path] = [Text.Encoding]::ASCII.GetBytes('invented Merkle authority ' + $label + ' ' + $path + [char]10)
    }
    return ,$rows
}
function P0Test-Refuse([string]$reason,[scriptblock]$thunk) {
    $seen = $false
    try { [void](& $thunk) }
    catch {
        P0Test-Check ($_.Exception.Message -ceq $reason) ('reason_' + $reason)
        $seen = $true
    }
    P0Test-Check $seen ('expected_refusal_' + $reason)
}
function P0Test-PacketMutation([byte[]]$original,$row) {
    if ($row.Contains('offset')) {
        $at = [int]$row.offset
        $old = [Convert]::FromHexString($row.oldHex)
        $new = [Convert]::FromHexString($row.newHex)
        P0Test-Check ((P0Test-EqualBytes (P0Test-Part $original $at $old.Length) $old) -and $old.Length -eq $new.Length) 'mutation_old'
        $raw = [byte[]]($original.Clone())
        [Array]::Copy($new,0,$raw,$at,$new.Length)
        return ,$raw
    }
    if ($row.Contains('appendHex')) { return ,([byte[]]($original + [Convert]::FromHexString($row.appendHex))) }
    $at = 124 + (P0Test-U $original 16 2) + (P0Test-U $original 24 4)
    for ($i=0; $i -lt 2; $i++) { $at += 8 + (P0Test-U $original ($at+4) 4) }
    $length = P0Test-U $original ($at+4) 4
    $old = P0Test-Part $original ($at+8) $length
    P0Test-MatchPin $old $row.oldTreePin 'old_ci'
    $removed = [Convert]::FromHexString($row.removedHex)
    $offset = -1
    $hits = 0
    for ($i=0; $i -le $old.Length-$removed.Length; $i++) {
        if (P0Test-EqualBytes (P0Test-Part $old $i $removed.Length) $removed) { $offset=$i; $hits++ }
    }
    P0Test-Check ($hits -eq 1) 'ci_removed'
    $new = [byte[]]((P0Test-Part $old 0 $offset) + (P0Test-Part $old ($offset+$removed.Length) ($old.Length-$offset-$removed.Length)))
    P0Test-MatchPin $new $row.newTreePin 'new_ci'
    $h = P0Test-Part $original $at 8
    P0Test-Put $h 2 ((P0Test-U $h 2 2)-1) 2
    P0Test-Put $h 4 $new.Length 4
    $tail = $at + 8 + $old.Length
    $raw = [byte[]]((P0Test-Part $original 0 $at) + $h + $new + (P0Test-Part $original $tail ($original.Length-$tail)))
    P0Test-Put $raw 12 $raw.Length 4
    return ,$raw
}
function P0Test-TransportMutation($outer,[string]$ident) {
    switch -CaseSensitive ($ident) {
        'missing_chunk' { $outer.Remove('chunk0') }
        'extra_chunk' { $outer.chunk6='-' }
        'wrong_count' { $outer.chunks='2' }
        'leading_zero_extent' { $outer.packetBytes='0'+$outer.packetBytes }
        'redacted_chunk' { $outer.chunk0='***' }
        'whitespace_chunk' { $outer.chunk0 += [char]10 }
        'unused_not_sentinel' { $outer.chunk5='' }
        'wrong_sha' { $outer.packetSha256='1'*64 }
        'declared_size_minus' { $outer.packetBytes=([long]$outer.packetBytes-1).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'version_other' { $outer.version='2' }
        'primitive_count_bool' { $outer.chunks=$true }
        'noncanonical_pad_bits' {
            $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
            $s=$outer.chunk0
            $outer.chunk0=$s.Substring(0,$s.Length-3)+$alphabet[$alphabet.IndexOf($s[$s.Length-3])+1]+$s.Substring($s.Length-2)
        }
        default { throw 'MERKLE_KAT_transport_mutation' }
    }
    return ,$outer
}
function P0Test-VerifyFrozen($fixture) {
    P0Test-Check ($fixture.schema -ceq 'FlitzRAM-P0-Merkle-neutral-fixture/1' -and $fixture.positive.Length -eq 2 -and $fixture.packetMutations.Length -eq 29 -and $fixture.contextMutations.Length -eq 8 -and $fixture.coherent.Length -eq 2 -and $fixture.coherentMutations.Length -eq 2 -and $fixture.transport.Length -eq 9 -and $fixture.transportFaults.Length -eq 12 -and $fixture.scalar.Length -eq 30) 'denominator'
    foreach ($item in $fixture.positive) {
        $raw = [Convert]::FromBase64String($item.packetB64)
        P0Test-MatchPin $raw $item.packetPin 'positive_packet'
        $outer = P0Test-Envelope $raw
        P0Test-MatchPin (P0Test-Canonical $outer) $item.outerPin 'positive_outer'
        P0Test-Check (P0Test-EqualBytes (P0Merkle-Transport $outer) $raw) 'transport_roundtrip'
        $seen = P0Merkle-VerifyPacket $raw $item.context (P0Test-Observations $item)
        $fromBodies = P0Merkle-Receive $outer $item.context (P0Test-Bodies $item.label $item)
        foreach ($result in @($seen,$fromBodies)) {
            P0Test-Check ($result.relation -ceq 'PASS_NEUTRAL_RELATION' -and $result.sourceOwnerKnown.GetType() -eq [bool] -and -not $result.sourceOwnerKnown -and $result.authority.head -ceq $item.context.head -and $result.authority.parent -ceq $item.context.parent -and $result.authority.tree -ceq $item.root -and $result.authority.sourceRoster -ceq $item.sourceRoster -and $result.authority.runId -ceq $item.context.run -and $result.authority.workflow -ceq $item.context.workflow) 'positive_relation'
        }
    }
    $first = $fixture.positive[0]
    $original = [Convert]::FromBase64String($first.packetB64)
    foreach ($row in $fixture.packetMutations) {
        $raw = P0Test-PacketMutation $original $row
        P0Test-MatchPin $raw $row.pin 'mutation_packet'
        $outer = P0Test-Envelope $raw
        P0Test-MatchPin (P0Test-Canonical $outer) $row.outerPin 'mutation_outer'
        P0Test-Refuse $row.expected { P0Merkle-Receive $outer $first.context (P0Test-Bodies $first.label $first) }
    }
    foreach ($row in $fixture.contextMutations) {
        $context = @{}
        foreach ($key in $first.context.Keys) { $context[$key]=$first.context[$key] }
        $obs = P0Test-Observations $first
        $field = $row.field
        if ($field -ceq 'head' -or $field -ceq 'parent' -or $field -ceq 'run') { $context[$field]=$row.value }
        elseif ($field -ceq 'observedRoles') {
            if ($row.Contains('remove')) { $obs.Remove($row.remove) }
            else { $obs[$row.add]=[object[]]@(1,('1'*64),('2'*64)) }
        }
        else {
            $index = @{observedExtent=0;observedStrong=1;observedNative=2}[$field]
            $obs[$row.path][$index] = $row.value
        }
        P0Test-Refuse $row.expected { P0Merkle-VerifyPacket $original $context $obs }
    }
    for ($i=0; $i -lt 2; $i++) {
        $item=$fixture.coherent[$i]
        $row=$fixture.coherentMutations[$i]
        $raw=[Convert]::FromBase64String($item.packetB64)
        P0Test-MatchPin $raw $row.packetPin 'coherent_packet'
        $outer=P0Test-Envelope $raw
        P0Test-MatchPin (P0Test-Canonical $outer) $row.outerPin 'coherent_outer'
        P0Test-Check ($item.context.head -ceq $row.externalHead -and $item.context.parent -ceq $row.externalParent) 'coherent_context'
        P0Test-Refuse $row.expected { P0Merkle-Receive $outer $item.context (P0Test-Bodies $first.label $first) }
    }
    foreach ($row in $fixture.transport) {
        $raw=[byte[]]::new([int]$row.bytes)
        for ($i=0; $i -lt $raw.Length; $i++) { $raw[$i]=[byte]($i % 251) }
        P0Test-MatchPin $raw $row.pin 'size_raw'
        $outer=P0Test-Envelope $raw
        if ($row.expected -cne 'PASS_TRANSPORT_ONLY') {
            P0Test-Refuse $row.expected { P0Merkle-Transport $outer }
        }
        else {
            P0Test-MatchPin (P0Test-Canonical $outer) $row.outerPin 'size_outer'
            P0Test-Check (P0Test-EqualBytes (P0Merkle-Transport $outer) $raw) 'size_transport'
            P0Test-Check ([int]$outer.chunks -eq $row.chunkSizes.Length -and $row.encodedSizes.Length -eq 6) 'size_counts'
            for ($i=0; $i -lt 6; $i++) {
                P0Test-Check ($outer['chunk'+$i].Length -eq $row.encodedSizes[$i]) 'encoded_size'
                if ($i -lt [int]$outer.chunks) {
                    P0Test-Check ([Convert]::FromBase64String($outer['chunk'+$i]).Length -eq $row.chunkSizes[$i]) 'decoded_size'
                }
            }
        }
    }
    foreach ($row in $fixture.transportFaults) {
        $outer=P0Test-TransportMutation (P0Test-Envelope $original) $row.id
        P0Test-MatchPin (P0Test-Canonical $outer) $row.outerPin 'transport_fault_outer'
        $keys=[string[]]@($outer.Keys)
        [Array]::Sort($keys,[StringComparer]::Ordinal)
        P0Test-Check ($keys.Length -eq $row.keys.Length) 'transport_fault_keys'
        for ($i=0; $i -lt $keys.Length; $i++) { P0Test-Check ($keys[$i] -ceq $row.keys[$i]) 'transport_fault_key' }
        P0Test-Refuse $row.expected { P0Merkle-Transport $outer }
    }
    foreach ($row in $fixture.scalar) {
        if ($row.status.StartsWith('PASS',[StringComparison]::Ordinal)) {
            P0Test-Check ((P0Merkle-Bound $row.input $row.min $row.max 'SCALAR') -eq $row.input) 'scalar_positive'
        }
        else { P0Test-Refuse $row.status { P0Merkle-Bound $row.input $row.min $row.max $row.status } }
    }
    # Private typed receipt only. Independent outer source holder may publish a
    # neutral test marker after exact closure, not actual source authority.
    return @{relation='PASS_NEUTRAL_KAT';proofPositive=2;proofRefused=39;transportPositive=8;transportRefused=13;scalar=30;sourceOwnerKnown=$false}
}
