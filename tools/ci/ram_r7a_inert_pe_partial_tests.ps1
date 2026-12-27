# Original fixed partial PE synthetic-only controls. Existing authored
# N1T images and independently qualified inert parser; no stock DLL bodies.
Set-StrictMode -Version Latest
function N1QT-Rows {
    $old=N1T-HeldRows;$result=[Collections.Generic.List[object]]::new()
    foreach($i in @(1,2,3)){
        $row=$old[$i]
        $result.Add([ordered]@{metadata=$row.metadata;sha256=$row.sha256})
    }
    return ,$result.ToArray()
}
function N1QT-Bad([scriptblock]$change,[string]$reason) {
    $rows=N1QT-Rows
    $selected=& $change $rows
    N1T-Refuse { $null=N1Q-PartialGraph $selected $true } $reason
}
function N1QT-Edges($graph) {
    $result=[Collections.Generic.List[string]]::new()
    foreach($e in $graph.edges){$result.Add((@($e.from,$e.lane,$e.depth,$e.module,$e.symbol,$e.kind,$e.physical)-join'|'))}
    return ($result.ToArray()-join"`n")
}
function N1QT-Run {
    $rows=N1QT-Rows;$g=N1Q-PartialGraph $rows $true
    N1T-Need ($g.roles.Length-eq3 -and $g.bodyBytes-eq24576 -and $g.importSymbols-eq4 -and
      $g.exportRows-eq10 -and $g.edgeCount-eq5 -and $g.unresolvedContracts.Length-eq0 -and
      $g.unresolvedPhysical.Length-eq1 -and $g.unresolvedPhysical[0]-ceq'beta.dll' -and
      $g.allFixedParsed -and $g.fileIdentity-ceq'UNASSESSED' -and $g.physicalClosure-ceq'PARTIAL' -and
      $g.windowsResolution-ceq'UNASSESSED' -and $g.dynamicInitializers-ceq'UNASSESSED' -and
      $g.loader-ceq'NO' -and $g.factory-ceq'NO' -and $g.device-ceq'NO')
    $expected=@(
      'sdk-bin/dxcompiler.dll|import|0|alpha.dll|N:F|FORWARD|system32/alpha.dll',
      'sdk-bin/dxcompiler.dll|import|1|beta.dll|O:2|PHYSICAL_UNOBSERVED|',
      'sdk-bin/dxcompiler.dll|import|0|alpha.dll|O:3|DIRECT_VIRTUAL|system32/alpha.dll',
      'sdk-bin/dxil.dll|delay|0|beta.dll|N:G|PHYSICAL_UNOBSERVED|',
      'system32/alpha.dll|import|0|beta.dll|N:B|PHYSICAL_UNOBSERVED|')
    N1T-Need ((N1QT-Edges $g)-ceq($expected-join"`n"))
    # Independent authored altered PE: alpha forwarder targets API contract,
    # its ordinary import still points to beta. Exact parser before relation.
    $spec=(N1T-Specs)[3];$spec.exports[1].target='ext-ms-win-core-test-l1-1-0.X'
    $b=N1T-Image $spec
    try {
        $m=N1P-Inspect $b $spec.role $spec.module
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()
        $rows[2]=[ordered]@{metadata=$m;sha256=$sha}
    }finally{[Array]::Clear($b,0,$b.Length)}
    $v=N1Q-PartialGraph $rows $true
    N1T-Need ($v.edgeCount-eq5 -and $v.unresolvedPhysical.Length-eq1 -and
        $v.unresolvedContracts.Length-eq1 -and $v.unresolvedContracts[0]-ceq'ext-ms-win-core-test-l1-1-0.dll' -and
        $v.edges[1].kind-ceq'API_UNMAPPED' -and $v.edges[1].module-ceq$v.unresolvedContracts[0] -and
        $v.edges[1].symbol-ceq'N:X' -and $v.edges[1].physical-ceq'')
    # Deliberately changed inert metadata (not altered stock or body).
    N1QT-Bad {param($r)return ,@($r[0],$r[1])} 'N1Q_ROSTER_COUNT'
    N1QT-Bad {param($r)return ,@($r[1],$r[0],$r[2])} 'N1Q_ROSTER_ORDER'
    N1QT-Bad {param($r)$r[2].sha256=$r[0].sha256;return ,$r} 'N1Q_ROLE_OR_BODY_ALIAS'
    N1QT-Bad {param($r)$r[2].sha256='x'*64;return ,$r} 'N1Q_HELD_STRONG'
    N1QT-Bad {param($r)$r[2].metadata.bytes=8193L;return ,$r} 'N1G_NUMBER'
    N1QT-Bad {param($r)$r[0]['identity']='not-a-file-id';return ,$r} 'N1G_MAP'
    N1QT-Bad {param($r)$r[0].metadata.imports[0].symbols[0]='N:Absent';return ,$r} 'N1Q_MISSING_NAME'
    N1QT-Bad {param($r)$r[0].metadata.imports[0].symbols[1]='O:4';return ,$r} 'N1Q_MISSING_ORDINAL'
    N1QT-Bad {param($r)$r[0].metadata.imports[0].module='..\beta.dll';return ,$r} 'N1_MODULE_NAME'
    N1QT-Bad {param($r)$r[0].metadata.imports[0].module='dxil.dll';return ,$r} 'N1Q_SDK_DEPENDENCY'
    N1QT-Bad {param($r)$r[2].metadata.slots[1].target=[ordered]@{module='alpha.dll';contract=$false;symbol='N:F'};return ,$r} 'N1Q_FORWARD_CYCLE'
    N1QT-Bad {param($r)$r[2].metadata.slots[2].kind='HOLE';$r[2].metadata.names=@($r[2].metadata.names[0],$r[2].metadata.names[2]);
        return ,$r} 'N1Q_EXPORT_HOLE'
    [ordered]@{state='PASS';syntheticRows=3;logical=24576;edges=5;knownDirect=1;unresolvedPhysical=1;
        alteredApi=1;refused=12;fileIdentity='UNASSESSED';stock='NO';loader='NO';factory='NO';device='NO'}
}
