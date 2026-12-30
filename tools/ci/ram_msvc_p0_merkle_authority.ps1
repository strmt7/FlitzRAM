# Original neutral Git256 P0 role membership receiver.
# No file, process, network, OS, stock, native metadata or ownership operation.
# Independent actual raw source/event custody remains outside this helper.

function P0Merkle-RolePaths {
    return ,([string[]]@(
    '.github/workflows/ram-msvc-stock-p0.yml',
    'tools/ci/ram_fl11_file_acl_component.ps1',
    'tools/ci/ram_msvc_p0_extd_page.ps1',
    'tools/ci/ram_msvc_p0_extd_pages_frozen.json',
    'tools/ci/ram_msvc_p0_frozen_verifier.ps1',
    'tools/ci/ram_msvc_p0_merkle_authority.ps1',
    'tools/ci/ram_msvc_p0_merkle_authority.py',
    'tools/ci/ram_msvc_p0_mixed_controls_frozen.json',
    'tools/ci/ram_msvc_p0_native_abi.ps1',
    'tools/ci/ram_msvc_p0_native_actor.ps1',
    'tools/ci/ram_msvc_p0_native_owner.ps1',
    'tools/ci/ram_msvc_p0_owner_clarifier_frozen.json',
    'tools/ci/ram_msvc_p0_pending_controls_frozen.json',
    'tools/ci/ram_msvc_p0_phase_decision.ps1',
    'tools/ci/ram_msvc_p0_phase_inputs_frozen.json',
    'tools/ci/ram_msvc_p0_row_projection_frozen.json',
    'tools/ci/ram_msvc_p0_stock_plan_frozen.json'
    ))
}
function P0Merkle-TreePaths {
    return ,([string[]]@('', 'tools', 'tools/ci', '.github', '.github/workflows'))
}
function P0Merkle-Workflow {
    return 'strmt7/FlitzRAM/.github/workflows/ram-msvc-stock-p0.yml@refs/heads/main'
}
function P0Merkle-Need($condition, [string]$reason) {
    if (-not $condition) { throw [System.InvalidOperationException]::new($reason) }
}
function P0Merkle-IsInt($value) {
    return ($null -ne $value -and ($value.GetType() -eq [int] -or $value.GetType() -eq [long]))
}
function P0Merkle-IsString($value) {
    return ($null -ne $value -and $value.GetType() -eq [string])
}
function P0Merkle-IsBytes($value) {
    return ($null -ne $value -and $value.GetType() -eq [byte[]])
}
function P0Merkle-Bound($value, [long]$low, [long]$high, [string]$reason) {
    P0Merkle-Need ((P0Merkle-IsInt $value) -and $value -ge $low -and $value -le $high) $reason
    return [long]$value
}
function P0Merkle-Keys($obj, [string[]]$keys, [string]$reason) {
    P0Merkle-Need ($null -ne $obj -and ($obj.GetType() -eq [hashtable] -or $obj.GetType() -eq [System.Management.Automation.OrderedHashtable])) $reason
    P0Merkle-Need ($obj.Count -eq $keys.Length) $reason
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($k in $obj.Keys) {
        P0Merkle-Need (P0Merkle-IsString $k) $reason
        P0Merkle-Need ($seen.Add($k)) $reason
    }
    foreach ($k in $keys) { P0Merkle-Need ($seen.Contains($k)) $reason }
}
function P0Merkle-Hex([byte[]]$raw) {
    return ([Convert]::ToHexString($raw).ToLowerInvariant())
}
function P0Merkle-Sha([byte[]]$raw) {
    return (P0Merkle-Hex ([Security.Cryptography.SHA256]::HashData($raw)))
}
function P0Merkle-Native([string]$kind, [byte[]]$raw) {
    # Fixed independent neutral Git object hash; raw lengths already bounded.
    $prefix = [Text.Encoding]::ASCII.GetBytes($kind + ' ' + $raw.Length.ToString([Globalization.CultureInfo]::InvariantCulture) + [char]0)
    $all = [byte[]]::new($prefix.Length + $raw.Length)
    [Array]::Copy($prefix, 0, $all, 0, $prefix.Length)
    [Array]::Copy($raw, 0, $all, $prefix.Length, $raw.Length)
    return (P0Merkle-Sha $all)
}
function P0Merkle-NativeId($value) {
    return ((P0Merkle-IsString $value) -and $value -cmatch '\A[0-9a-f]{64}\z' -and $value -cne ('0' * 64))
}
function P0Merkle-Context($context) {
    P0Merkle-Keys $context @('head', 'parent', 'run', 'workflow') 'CONTEXT'
    foreach ($k in $context.Keys) { P0Merkle-Need (P0Merkle-IsString $context[$k]) 'CONTEXT' }
    P0Merkle-Need ((P0Merkle-NativeId $context['head']) -and (P0Merkle-NativeId $context['parent']) -and $context['head'] -cne $context['parent']) 'CONTEXT'
    P0Merkle-Need ($context['run'] -cmatch '\A[1-9][0-9]{0,20}\z' -and $context['workflow'] -ceq (P0Merkle-Workflow)) 'CONTEXT'
}
function P0Merkle-Transport($outer) {
    P0Merkle-Keys $outer @('version','packetBytes','packetSha256','chunks','chunk0','chunk1','chunk2','chunk3','chunk4','chunk5') 'TRANSPORT_KEYS'
    foreach ($k in $outer.Keys) { P0Merkle-Need (P0Merkle-IsString $outer[$k]) 'TRANSPORT_KEYS' }
    P0Merkle-Need ($outer['version'] -ceq '1' -and $outer['packetBytes'] -cmatch '\A[1-9][0-9]{0,4}\z' -and $outer['chunks'] -cmatch '\A[1-6]\z') 'TRANSPORT_EXTENT'
    $n = P0Merkle-Bound ([long]$outer['packetBytes']) 1 32768 'TRANSPORT_EXTENT'
    $count = [int]$outer['chunks']
    P0Merkle-Need ($count -eq [Math]::Ceiling($n / 6000)) 'TRANSPORT_CHUNK'
    $bytes = [byte[]]::new($n)
    $pos = [long]0
    for ($i=0; $i -lt 6; $i++) {
        $chunk = $outer['chunk' + $i.ToString([Globalization.CultureInfo]::InvariantCulture)]
        if ($i -ge $count) {
            P0Merkle-Need ($chunk -ceq '-') 'TRANSPORT_CHUNK'
            continue
        }
        $wanted = [Math]::Min([long]6000, $n - $pos)
        P0Merkle-Need ($wanted -gt 0 -and $chunk.Length -eq 4 * [Math]::Ceiling($wanted / 3) -and $chunk.Length -le 8000) 'TRANSPORT_CHUNK'
        try { $part = [Convert]::FromBase64String($chunk) }
        catch { throw [System.InvalidOperationException]::new('TRANSPORT_CHUNK') }
        # Re-encoding rejects whitespace and noncanonical pad bits.
        P0Merkle-Need ($part.Length -eq $wanted -and [Convert]::ToBase64String($part) -ceq $chunk) 'TRANSPORT_CHUNK'
        [Array]::Copy($part, 0, $bytes, $pos, $wanted)
        $pos += $wanted
    }
    P0Merkle-Need ($pos -eq $n) 'TRANSPORT_CHUNK'
    P0Merkle-Need ($outer['packetSha256'] -cmatch '\A[0-9a-f]{64}\z' -and (P0Merkle-Sha $bytes) -ceq $outer['packetSha256']) 'TRANSPORT_DIGEST'
    return ,$bytes
}
function P0Merkle-Slice([byte[]]$raw, [long]$start, [long]$length, [string]$reason) {
    P0Merkle-Need ($start -ge 0 -and $start -le $raw.Length -and $length -ge 0 -and $length -le $raw.Length - $start) $reason
    $part = [byte[]]::new($length)
    [Array]::Copy($raw, $start, $part, 0, $length)
    return ,$part
}
function P0Merkle-Take([hashtable]$cursor, [long]$length, [string]$reason) {
    $part = P0Merkle-Slice $cursor.raw $cursor.pos $length $reason
    $cursor.pos += $length
    return ,$part
}
function P0Merkle-LE([byte[]]$raw, [long]$start, [int]$count) {
    # Internal fixed-size slices already checked by the packet cursor.
    $value = [long]0
    for ($i=0; $i -lt $count; $i++) { $value += ([long]$raw[$start+$i] -shl (8*$i)) }
    return $value
}
function P0Merkle-Ascii([byte[]]$raw, [string]$reason) {
    foreach ($byte in $raw) { P0Merkle-Need ($byte -le 127) $reason }
    return [Text.Encoding]::ASCII.GetString($raw)
}
function P0Merkle-Tree([byte[]]$raw, [long]$count) {
    $result = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $fold = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $prev = ''
    $pos = [long]0
    while ($pos -lt $raw.Length) {
        P0Merkle-Need ($result.Count -lt $count) 'TREE_SHAPE'
        $end = $pos
        $limit = [Math]::Min([long]$raw.Length, $pos + 128)
        while ($end -lt $limit -and $raw[$end] -ne 0) { $end++ }
        P0Merkle-Need ($end -lt $limit -and $raw.Length - $end - 1 -ge 32) 'TREE_SHAPE'
        $entry = P0Merkle-Ascii (P0Merkle-Slice $raw $pos ($end-$pos) 'TREE_SHAPE') 'TREE_SHAPE'
        $space = $entry.IndexOf(' ')
        P0Merkle-Need ($space -gt 0) 'TREE_SHAPE'
        $mode = $entry.Substring(0,$space)
        $name = $entry.Substring($space+1)
        P0Merkle-Need (($mode -ceq '40000' -or $mode -ceq '100644') -and $name -cmatch '\A[A-Za-z0-9._+@=,-]{1,120}\z' -and $name -cne '.' -and $name -cne '..') 'TREE_SHAPE'
        $key = $name
        if ($mode -ceq '40000') { $key += '/' }
        $oid = P0Merkle-Hex (P0Merkle-Slice $raw ($end+1) 32 'TREE_SHAPE')
        P0Merkle-Need ([StringComparer]::Ordinal.Compare($key,$prev) -gt 0 -and $fold.Add($name) -and (P0Merkle-NativeId $oid)) 'TREE_SHAPE'
        $result.Add($name, [object[]]@($mode,$oid))
        $prev = $key
        $pos = $end + 33
    }
    P0Merkle-Need ($result.Count -eq $count) 'TREE_SHAPE'
    return ,$result
}
function P0Merkle-Member($rows, [string]$name, [string]$mode, [string]$oid, [string]$reason) {
    P0Merkle-Need ($rows.ContainsKey($name)) $reason
    $row = $rows[$name]
    P0Merkle-Need ($row[0] -ceq $mode -and $row[1] -ceq $oid) $reason
}
function P0Merkle-Commit([byte[]]$raw, [string]$root, [string]$parent) {
    try { $text = [Text.UTF8Encoding]::new($false,$true).GetString($raw) }
    catch { throw [System.InvalidOperationException]::new('COMMIT_RELATION') }
    $split = $text.IndexOf("`n`n", [StringComparison]::Ordinal)
    P0Merkle-Need ($split -ge 0 -and $text.IndexOf([char]0) -lt 0) 'COMMIT_RELATION'
    $header = $text.Substring(0,$split)
    P0Merkle-Need ($header.IndexOf([char]13) -lt 0) 'COMMIT_RELATION'
    $lines = $header.Split([char]10)
    P0Merkle-Need ($lines.Length -ge 2 -and $lines[0] -ceq ('tree ' + $root) -and $lines[1] -ceq ('parent ' + $parent)) 'COMMIT_RELATION'
    for ($i=2; $i -lt $lines.Length; $i++) {
        $space = $lines[$i].IndexOf([char]32)
        $key = $lines[$i]
        if ($space -ge 0) { $key = $key.Substring(0,$space) }
        P0Merkle-Need ($key -cne 'tree' -and $key -cne 'parent') 'COMMIT_RELATION'
    }
}
function P0Merkle-RoleObservations($bodies) {
    $paths = P0Merkle-RolePaths
    P0Merkle-Keys $bodies $paths 'ROLE_ROSTER'
    $aggregate = [long]0
    foreach ($path in $paths) {
        $body = $bodies[$path]
        P0Merkle-Need (P0Merkle-IsBytes $body) 'ROLE_BODY'
        $n = P0Merkle-Bound ([long]$body.Length) 1 ([Math]::Min([long]131072,524288-$aggregate)) 'ROLE_BODY'
        $aggregate += $n
    }
    $observations = @{}
    foreach ($path in $paths) {
        # Cooperative caller must not mutate supplied arrays during this operation.
        $body = [byte[]]($bodies[$path].Clone())
        $observations[$path] = [object[]]@([long]$body.Length, (P0Merkle-Sha $body), (P0Merkle-Native 'blob' $body))
    }
    return ,$observations
}
function P0Merkle-VerifyPacketCore($raw, $context, $observedRoles, [bool]$rawBodies) {
    # Internal neutral relation parser. Compute raw body pins only after the
    # complete path membership proof; no physical source owner credit.
    P0Merkle-Need ((P0Merkle-IsBytes $raw) -and $raw.Length -ge 124 -and $raw.Length -le 32768) 'HEADER'
    # Private bounded copy; no concurrent caller mutation is admitted.
    $raw = [byte[]]($raw.Clone())
    $cursor = @{raw=$raw;pos=[long]0}
    $header = P0Merkle-Take $cursor 124 'HEADER'
    P0Merkle-Need ((P0Merkle-Ascii (P0Merkle-Slice $header 0 8 'HEADER') 'HEADER') -ceq 'FP0MERK1' -and (P0Merkle-LE $header 8 2) -eq 1 -and (P0Merkle-LE $header 10 2) -eq 124 -and (P0Merkle-LE $header 12 4) -eq $raw.Length -and (P0Merkle-LE $header 18 2) -eq 5 -and (P0Merkle-LE $header 20 2) -eq 17 -and (P0Merkle-LE $header 22 2) -eq 0) 'HEADER'
    $runN = P0Merkle-Bound (P0Merkle-LE $header 16 2) 1 21 'HEADER'
    $commitN = P0Merkle-Bound (P0Merkle-LE $header 24 4) 1 2048 'HEADER'
    $runRaw = P0Merkle-Take $cursor $runN 'HEADER'
    $commit = P0Merkle-Take $cursor $commitN 'HEADER'
    $head = P0Merkle-Hex (P0Merkle-Slice $header 28 32 'HEADER')
    $parent = P0Merkle-Hex (P0Merkle-Slice $header 60 32 'HEADER')
    $root = P0Merkle-Hex (P0Merkle-Slice $header 92 32 'HEADER')
    P0Merkle-Context $context
    P0Merkle-Need ($head -ceq $context['head'] -and $parent -ceq $context['parent'] -and (P0Merkle-Ascii $runRaw 'CONTEXT') -ceq $context['run'] -and (P0Merkle-NativeId $root)) 'CONTEXT'
    P0Merkle-Need ((P0Merkle-Native 'commit' $commit) -ceq $head) 'COMMIT_HASH'
    P0Merkle-Commit $commit $root $parent
    $tables = [object[]]::new(5)
    $ids = [string[]]::new(5)
    $caps = [int[]]@(32,32,256,32,128)
    $total = [long]0
    for ($i=0; $i -lt 5; $i++) {
        $t = P0Merkle-Take $cursor 8 'TREE_HEADER'
        P0Merkle-Need ($t[0] -eq $i -and $t[1] -eq 0) 'TREE_HEADER'
        $n = P0Merkle-Bound (P0Merkle-LE $t 2 2) 1 $caps[$i] 'TREE_HEADER'
        $extent = P0Merkle-Bound (P0Merkle-LE $t 4 4) 1 (24576-$total) 'TREE_HEADER'
        $total += $extent
        $tree = P0Merkle-Take $cursor $extent 'TREE_HEADER'
        $tables[$i] = P0Merkle-Tree $tree $n
        $ids[$i] = P0Merkle-Native 'tree' $tree
    }
    P0Merkle-Need ($ids[0] -ceq $root) 'TREE_IDENTITY'
    P0Merkle-Member $tables[0] 'tools' '40000' $ids[1] 'TREE_IDENTITY'
    P0Merkle-Member $tables[1] 'ci' '40000' $ids[2] 'TREE_IDENTITY'
    P0Merkle-Member $tables[0] '.github' '40000' $ids[3] 'TREE_IDENTITY'
    P0Merkle-Member $tables[3] 'workflows' '40000' $ids[4] 'TREE_IDENTITY'
    $roleStart = $cursor.pos
    $paths = P0Merkle-RolePaths
    $claimed = @{}
    $aggregate = [long]0
    for ($i=0; $i -lt $paths.Length; $i++) {
        $h = P0Merkle-Take $cursor 72 'ROLE_HEADER'
        P0Merkle-Need ((P0Merkle-LE $h 0 2) -eq $i) 'ROLE_HEADER'
        $pathN = P0Merkle-Bound (P0Merkle-LE $h 2 2) 1 240 'ROLE_HEADER'
        $bodyN = P0Merkle-Bound (P0Merkle-LE $h 4 4) 1 ([Math]::Min([long]131072,524288-$aggregate)) 'ROLE_HEADER'
        $aggregate += $bodyN
        $path = $paths[$i]
        $received = P0Merkle-Ascii (P0Merkle-Take $cursor $pathN 'ROLE_PATH') 'ROLE_PATH'
        P0Merkle-Need ($received -ceq $path) 'ROLE_PATH'
        $strong = P0Merkle-Hex (P0Merkle-Slice $h 8 32 'ROLE_HEADER')
        $oid = P0Merkle-Hex (P0Merkle-Slice $h 40 32 'ROLE_HEADER')
        $table = 2
        if ($i -eq 0) { $table = 4 }
        $name = $path.Substring($path.LastIndexOf('/')+1)
        P0Merkle-Member $tables[$table] $name '100644' $oid 'ROLE_MEMBERSHIP'
        $claimed[$path] = [object[]]@($bodyN,$strong,$oid)
    }
    P0Merkle-Need ($cursor.pos -eq $raw.Length) 'HEADER'
    if ($rawBodies) { $observedRoles = P0Merkle-RoleObservations $observedRoles }
    P0Merkle-Keys $observedRoles $paths 'ROLE_ROSTER'
    foreach ($path in $paths) {
        $o = $observedRoles[$path]
        $c = $claimed[$path]
        P0Merkle-Need ($null -ne $o -and $o.GetType() -eq [object[]] -and $o.Length -eq 3) 'ROLE_BODY'
        P0Merkle-Need ((P0Merkle-IsInt $o[0]) -and (P0Merkle-IsString $o[1]) -and (P0Merkle-IsString $o[2])) 'ROLE_BODY'
        P0Merkle-Need ($o[0] -eq $c[0] -and $o[1] -ceq $c[1] -and $o[2] -ceq $c[2]) 'ROLE_BODY'
    }
    $roster = P0Merkle-Slice $raw $roleStart ($raw.Length-$roleStart) 'HEADER'
    $authority = @{head=$head;tree=$root;parent=$parent;sourceRoster=(P0Merkle-Sha $roster);runId=$context['run'];workflow=(P0Merkle-Workflow)}
    return @{relation='PASS_NEUTRAL_RELATION';authority=$authority;sourceOwnerKnown=$false}
}
function P0Merkle-VerifyPacket($raw, $context, $observedRoles) {
    # Neutral typed fixture receipt only, never actual physical source custody.
    return (P0Merkle-VerifyPacketCore $raw $context $observedRoles $false)
}
function P0Merkle-VerifyBodies($raw, $context, $independentBodies) {
    return (P0Merkle-VerifyPacketCore $raw $context $independentBodies $true)
}
function P0Merkle-Receive($outer, $context, $independentBodies) {
    $raw = P0Merkle-Transport $outer
    return (P0Merkle-VerifyBodies $raw $context $independentBodies)
}
