# Original fixed partial PE declaration relation, source only.
# Reuses exact prior pure N1G structural validation, without synthetic file IDs.
# Parent owns same-event fixed holders; no path access, loader or OS mapping.
Set-StrictMode -Version Latest
function N1Q-Metadata($held) {
    N1G-Keys $held @('metadata','sha256')
    N1G-Text $held.sha256 64 64
    N1G-Need ($held.sha256-cmatch'\A[0-9a-f]{64}\z') 'N1Q_HELD_STRONG'
    $m=$held.metadata
    N1G-Keys $m @('role','bytes','sections','certificate','imports','importSymbols','slots','names','forwarders','scope')
    N1G-Text $m.role 4 105
    $name=N1G-Role $m.role
    N1G-Number $m.bytes 512 33554432L;N1G-Number $m.sections 1 96
    N1G-Number $m.certificate 0 $m.bytes;N1G-Number $m.importSymbols 0 16384
    N1G-Number $m.forwarders 0 16384
    N1G-Text $m.scope 31 31
    N1G-Need ($m.scope-ceq'INERT_STATIC_CANDIDATE_METADATA') 'N1G_SCOPE'
    N1G-Array $m.imports 512;N1G-Array $m.slots 16384;N1G-Array $m.names 16384
    $imports=0L;$previousLane='import';$ordinaryCount=0L;$delayCount=0L;$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $m.imports){
        N1G-Keys $row @('lane','module','contract','symbols')
        N1G-Text $row.lane 5 6
        N1G-Need ($row.lane-cin@('import','delay') -and !($previousLane-ceq'delay' -and $row.lane-cne'delay')) 'N1G_LANE'
        $previousLane=$row.lane
        if($row.lane-ceq'import'){$ordinaryCount++}else{$delayCount++}
        N1G-Need ($ordinaryCount-le256 -and $delayCount-le256) 'N1G_IMPORT_LANE_CAP'
        N1G-Module $row.module $row.contract
        N1G-Need ($seen.Add($row.lane+':'+$row.module)) 'N1G_IMPORT_DUPLICATE'
        N1G-Need ($seen.Count-le512) 'N1G_IMPORT_COUNT'
        N1G-Array $row.symbols (16384L-$imports)
        N1G-Need ($row.symbols.Length-ge1) 'N1G_IMPORT_EMPTY'
        foreach($symbol in $row.symbols){N1G-CanonicalSymbol $symbol}
        $imports+=$row.symbols.Length
    }
    N1G-Need ($imports-eq$m.importSymbols) 'N1G_IMPORT_SUM'
    $slots=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $prev=0L;$forwards=0L
    foreach($slot in $m.slots){
        N1G-Keys $slot @('ordinal','kind','target');N1G-Number $slot.ordinal 1 65535
        N1G-Need ($prev-eq0 -or $slot.ordinal-eq$prev+1) 'N1G_SLOT_ORDER';$prev=$slot.ordinal
        N1G-Text $slot.kind 4 14
        N1G-Need ($slot.kind-cin@('HOLE','DIRECT_RAW','DIRECT_VIRTUAL','FORWARD')) 'N1G_SLOT_KIND'
        if($slot.kind-ceq'FORWARD'){
            N1G-Keys $slot.target @('module','contract','symbol')
            N1G-Module $slot.target.module $slot.target.contract
            N1G-CanonicalSymbol $slot.target.symbol
            $forwards++
        }else{N1G-Need ($null-eq$slot.target) 'N1G_DIRECT_TARGET'}
        $key=N1P-Ordinal $slot.ordinal
        $slots.Add($key,$slot)
    }
    N1G-Need ($forwards-eq$m.forwarders) 'N1G_FORWARD_SUM'
    $names=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $previous=$null
    foreach($row in $m.names){
        N1G-Keys $row @('symbol','ordinal');N1G-CanonicalSymbol $row.symbol
        N1G-Need ($row.symbol.StartsWith('N:',[StringComparison]::Ordinal) -and
            ($null-eq$previous -or [StringComparer]::Ordinal.Compare($previous,$row.symbol)-lt0)) 'N1G_NAME_ORDER'
        $previous=$row.symbol;N1G-Number $row.ordinal 1 65535
        $key=N1P-Ordinal $row.ordinal
        N1G-Need ($slots.ContainsKey($key) -and $slots[$key].kind-cne'HOLE') 'N1G_NAME_SLOT'
        $names.Add($row.symbol,$key)
    }
    if($m.role-ceq'SELF'){
        N1G-Need ($m.slots.Length-eq0 -and $m.names.Length-eq0 -and $name-ceq'') 'N1G_SELF_EXPORT'
    }
    return [ordered]@{role=$m.role;name=$name;bytes=$m.bytes;sha256=$held.sha256;
        imports=$m.imports;importSymbols=$imports;slots=$slots;names=$names;exportRows=($m.slots.Length+$m.names.Length)}
}
function N1Q-Roster([bool]$synthetic) {
    if($synthetic){
        return ,@(
          [ordered]@{role='sdk-bin/dxcompiler.dll';bytes=8192L;sha256=''},
          [ordered]@{role='sdk-bin/dxil.dll';bytes=8192L;sha256=''},
          [ordered]@{role='system32/alpha.dll';bytes=8192L;sha256=''})
    }
    return ,@(
      [ordered]@{role='sdk-bin/dxcompiler.dll';bytes=14261232L;sha256='495033935c058fc6d318ac257afdfa910795bf41b7e5ba905a0e7191dc8bd4fa'},
      [ordered]@{role='sdk-bin/dxil.dll';bytes=1503656L;sha256='db108ffef7bcecb984bdccf2b4725719d65b2ce7f1ebc40019dbe6c5a7016e09'},
      [ordered]@{role='system32/kernel32.dll';bytes=857856L;sha256='ea6ea7ae7fc4c8231e8703a20c669381ef0573122d28cda85fed8ba9d739313b'},
      [ordered]@{role='system32/ole32.dll';bytes=1708056L;sha256='7c04e298bf478b5081d2d4305f933c9b7006e778a83a91ba80f757d4b62ecf7d'},
      [ordered]@{role='system32/oleaut32.dll';bytes=911968L;sha256='30d217947638f7a574e27327748a07b0bb6b4bd9c3eb11112daaf8fa7ac97ebc'},
      [ordered]@{role='system32/advapi32.dll';bytes=766072L;sha256='a6ca21a4a4eebe07cc74dddcc0c9b1373c3947cac4cc22b8ac1eadd54463f014'},
      [ordered]@{role='system32/vcruntime140.dll';bytes=176488L;sha256='eb1ee979bf02324712346e5bdbfc59c785388bc50d18cc2688aae4b0734915a0'},
      [ordered]@{role='system32/vcruntime140_1.dll';bytes=50544L;sha256='a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63'},
      [ordered]@{role='system32/msvcp140.dll';bytes=652136L;sha256='59d325227321d52b9a523ea401ce6787a5d59f78229a0ff3a6f124e5d3445685'},
      [ordered]@{role='system32/ucrtbase.dll';bytes=1395464L;sha256='ebdb6391c6f8bff7e5ebf4d3f5d84fca941207cb22feff6e2151136fff7d11d5'}
    )
}
function N1Q-Resolve($state,[string]$from,[string]$lane,[string]$module,[bool]$contract,[string]$symbol) {
    $walk=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($depth=0;$depth-le16;$depth++){
        N1G-Need ($walk.Add($module+'|'+$symbol)) 'N1Q_FORWARD_CYCLE'
        if($contract){
            if(!$state.contracts.Contains($module)){
                N1G-Need ($state.contracts.Count+$state.unresolved.Count-lt4096) 'N1Q_UNRESOLVED_CAP'
                N1G-Need ($state.contracts.Add($module)) 'N1Q_CONTRACT_INSERT'
            }
            N1G-Edge $state $from $lane $depth $module $symbol 'API_UNMAPPED' ''
            return
        }
        N1G-Need ($module-cnotin@('dxcompiler.dll','dxil.dll')) 'N1Q_SDK_DEPENDENCY'
        $role='system32/'+$module
        if(!$state.byRole.ContainsKey($role)){
            if(!$state.unresolved.Contains($module)){
                N1G-Need ($state.contracts.Count+$state.unresolved.Count-lt4096) 'N1Q_UNRESOLVED_CAP'
                N1G-Need ($state.unresolved.Add($module)) 'N1Q_PHYSICAL_INSERT'
            }
            N1G-Edge $state $from $lane $depth $module $symbol 'PHYSICAL_UNOBSERVED' ''
            return
        }
        $row=$state.byRole[$role];$ordinal=$symbol
        if($symbol.StartsWith('N:',[StringComparison]::Ordinal)){
            N1G-Need ($row.names.ContainsKey($symbol)) 'N1Q_MISSING_NAME';$ordinal=$row.names[$symbol]
        }
        N1G-Need ($row.slots.ContainsKey($ordinal)) 'N1Q_MISSING_ORDINAL'
        $slot=$row.slots[$ordinal];N1G-Need ($slot.kind-cne'HOLE') 'N1Q_EXPORT_HOLE'
        N1G-Edge $state $from $lane $depth $module $symbol $slot.kind $role
        if($slot.kind-cne'FORWARD'){return}
        N1G-Need ($depth-lt16) 'N1Q_FORWARD_DEPTH'
        $module=$slot.target.module;$contract=$slot.target.contract;$symbol=$slot.target.symbol
    }
    N1G-Need $false 'N1Q_FORWARD_DEPTH'
}
function N1Q-Sorted([Collections.Generic.HashSet[string]]$values){
    $result=[string[]]::new($values.Count);$values.CopyTo($result)
    [Array]::Sort($result,[Collections.IComparer][StringComparer]::Ordinal)
    return ,$result
}
function N1Q-PartialGraph($heldRows,[bool]$synthetic) {
    $roster=N1Q-Roster $synthetic
    N1G-Array $heldRows $roster.Length;N1G-Need ($heldRows.Length-eq$roster.Length) 'N1Q_ROSTER_COUNT'
    $state=[ordered]@{byRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal);
        edges=[Collections.Generic.List[object]]::new();
        contracts=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);
        unresolved=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)}
    $sha=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $logical=0L;$imports=0L;$exports=0L;$roleNames=[string[]]::new($roster.Length)
    for($i=0;$i-lt$roster.Length;$i++){
        $held=$heldRows[$i];$expected=$roster[$i]
        N1G-Keys $held @('metadata','sha256')
        N1G-Keys $held.metadata @('role','bytes','sections','certificate','imports','importSymbols','slots','names','forwarders','scope')
        N1G-Text $held.metadata.role 4 105
        N1G-Need ($held.metadata.role-ceq$expected.role) 'N1Q_ROSTER_ORDER'
        N1G-Number $held.metadata.bytes $expected.bytes $expected.bytes
        N1G-Text $held.sha256 64 64
        N1G-Need ($synthetic -or $held.sha256-ceq$expected.sha256) 'N1Q_STRONG_STOCK'
        N1G-Number $held.metadata.importSymbols 0 16384
        N1G-Array $held.metadata.slots 16384;N1G-Array $held.metadata.names 16384
        N1G-Need ($held.metadata.importSymbols-le65536L-$imports -and
          ($held.metadata.slots.Length+$held.metadata.names.Length)-le131072L-$exports) 'N1Q_AGGREGATE_CAP'
        $row=N1Q-Metadata $held
        N1G-Need (!$state.byRole.ContainsKey($row.role) -and $sha.Add($row.sha256)) 'N1Q_ROLE_OR_BODY_ALIAS'
        $logical+=$row.bytes;$imports+=$row.importSymbols;$exports+=$row.exportRows
        $state.byRole.Add($row.role,$row);$roleNames[$i]=$row.role
    }
    N1G-Need ($logical-eq$(if($synthetic){24576L}else{22283472L})) 'N1Q_LOGICAL'
    foreach($fixed in $roster){
        $m=$state.byRole[$fixed.role]
        foreach($desc in $m.imports){
            foreach($symbol in $desc.symbols){
                N1Q-Resolve $state $m.role $desc.lane $desc.module $desc.contract $symbol
                N1G-Need ($state.contracts.Count+$state.unresolved.Count-le4096) 'N1Q_UNRESOLVED_CAP'
            }
        }
    }
    return [ordered]@{scope='INERT_FIXED_PARTIAL_CANDIDATE_GRAPH';roles=$roleNames;
        bodyBytes=$logical;importSymbols=$imports;exportRows=$exports;edgeCount=$state.edges.Count;
        edges=$state.edges.ToArray();unresolvedContracts=(N1Q-Sorted $state.contracts);
        unresolvedPhysical=(N1Q-Sorted $state.unresolved);allFixedParsed=$true;
        fileIdentity='UNASSESSED';physicalClosure='PARTIAL';windowsResolution='UNASSESSED';dynamicInitializers='UNASSESSED';
        loader='NO';factory='NO';device='NO';rights='UNASSESSED'}
}
