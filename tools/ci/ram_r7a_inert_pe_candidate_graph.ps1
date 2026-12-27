# Original R7a N1 graph of inert parsed candidate PE metadata.
# No file/path acquisition, target, OS resolution or loading. The actor must
# independently prove exact current held identities and protected rights.
# An API contract stays unresolved; physical candidates do not prove actual
# Windows loader selection or dynamic initializer dependencies.
Set-StrictMode -Version Latest
function N1G-Need([bool]$ok,[string]$reason) {
    if(!$ok){throw [InvalidOperationException]::new($reason)}
}
function N1G-Keys($value,[string[]]$keys) {
    N1G-Need ($null-ne$value -and $value.GetType()-eq[Collections.Specialized.OrderedDictionary] -and
        $value.Count-eq$keys.Length) 'N1G_MAP'
    $actual=@($value.Keys)
    for($i=0;$i-lt$keys.Length;$i++){
        N1G-Need ($actual[$i].GetType()-eq[string] -and $actual[$i]-ceq$keys[$i]) 'N1G_KEYS'
    }
}
function N1G-Number($value,[long]$minimum,[long]$maximum) {
    N1G-Need ($null-ne$value -and ($value.GetType()-eq[int] -or $value.GetType()-eq[long]) -and
        $value-ge$minimum -and $value-le$maximum) 'N1G_NUMBER'
}
function N1G-Text($value,[long]$minimum,[long]$maximum) {
    N1G-Need ($null-ne$value -and $value.GetType()-eq[string] -and
        $value.Length-ge$minimum -and $value.Length-le$maximum) 'N1G_TEXT'
}
function N1G-Array($value,[long]$maximum) {
    N1G-Need ($null-ne$value -and ($value.GetType()-eq[object[]] -or $value.GetType()-eq[string[]]) -and
        $value.Length-le$maximum) 'N1G_ARRAY'
}
function N1G-Module($module,$contract) {
    N1G-Text $module 5 96
    $p=N1P-ModuleName $module
    N1G-Need ($p.name-ceq$module -and $null-ne$contract -and $contract.GetType()-eq[bool] -and
        $p.contract-eq$contract) 'N1G_MODULE'
}
function N1G-Role([string]$role) {
    if($role-ceq'SELF'){return ''}
    if($role-ceq'sdk-bin/dxcompiler.dll'){return 'dxcompiler.dll'}
    if($role-ceq'sdk-bin/dxil.dll'){return 'dxil.dll'}
    N1G-Need ($role.StartsWith('system32/',[StringComparison]::Ordinal)) 'N1G_ROLE'
    $name=$role.Substring(9)
    N1G-Module $name $false
    N1G-Need ($name-cnotin@('dxcompiler.dll','dxil.dll')) 'N1G_SDK_ALIAS'
    return $name
}
function N1G-CanonicalSymbol($symbol) {
    N1G-Text $symbol 3 514
    N1G-Need ((N1P-Symbol $symbol)-ceq$symbol) 'N1G_SYMBOL'
}
function N1G-Metadata($held) {
    N1G-Keys $held @('metadata','sha256','identity')
    N1G-Text $held.sha256 64 64;N1G-Text $held.identity 49 49
    N1G-Need ($held.sha256-cmatch'\A[0-9a-f]{64}\z' -and
        $held.identity-cmatch'\A[0-9a-f]{16}:[0-9a-f]{32}\z') 'N1G_HELD_IDENTITY'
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
    return [ordered]@{role=$m.role;name=$name;bytes=$m.bytes;sha256=$held.sha256;identity=$held.identity;
        imports=$m.imports;importSymbols=$imports;slots=$slots;names=$names;exportRows=($m.slots.Length+$m.names.Length)}
}
function N1G-Enqueue($state,[string]$role) {
    N1G-Need ($state.byRole.ContainsKey($role)) 'N1G_MISSING_PHYSICAL'
    if($state.reached.Add($role)){
        N1G-Need ($state.reached.Count-le128) 'N1G_REACH_CAP'
        $state.queue.Enqueue($role)
    }
}
function N1G-Edge($state,[string]$from,[string]$lane,[long]$depth,[string]$module,
        [string]$symbol,[string]$kind,[string]$physical) {
    N1G-Need ($state.edges.Count-lt65536) 'N1G_EDGE_CAP'
    $state.edges.Add([ordered]@{from=$from;lane=$lane;depth=$depth;module=$module;
        symbol=$symbol;kind=$kind;physical=$physical})
}
function N1G-Resolve($state,[string]$from,[string]$lane,$module,$contract,[string]$symbol) {
    # Import dependency cycles are deduplicated via reached modules.
    # A forwarder cycle is forbidden per exact (module,symbol) chain.
    $walk=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($depth=0;$depth-le16;$depth++){
        N1G-Need ($walk.Add($module+'|'+$symbol)) 'N1G_FORWARD_CYCLE'
        if($contract){
            if($state.contracts.Add($module)){
                N1G-Need ($state.contracts.Count-le4096) 'N1G_CONTRACT_CAP'
            }
            N1G-Edge $state $from $lane $depth $module $symbol 'API_UNMAPPED' ''
            return
        }
        N1G-Need ($module-cnotin@('dxcompiler.dll','dxil.dll')) 'N1G_SDK_DEPENDENCY'
        $role='system32/'+$module
        N1G-Enqueue $state $role
        $row=$state.byRole[$role]
        $ordinal=$symbol
        if($symbol.StartsWith('N:',[StringComparison]::Ordinal)){
            N1G-Need ($row.names.ContainsKey($symbol)) 'N1G_MISSING_NAME'
            $ordinal=$row.names[$symbol]
        }
        N1G-Need ($row.slots.ContainsKey($ordinal)) 'N1G_MISSING_ORDINAL'
        $slot=$row.slots[$ordinal]
        N1G-Need ($slot.kind-cne'HOLE') 'N1G_EXPORT_HOLE'
        N1G-Edge $state $from $lane $depth $module $symbol $slot.kind $role
        if($slot.kind-cne'FORWARD'){return}
        N1G-Need ($depth-lt16) 'N1G_FORWARD_DEPTH'
        $module=$slot.target.module;$contract=$slot.target.contract;$symbol=$slot.target.symbol
    }
    N1G-Need $false 'N1G_FORWARD_DEPTH'
}
function N1G-CandidateGraph($heldRows) {
    N1G-Array $heldRows 128
    N1G-Need ($heldRows.Length-ge3) 'N1G_ROOTS'
    $state=[ordered]@{byRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal);
        reached=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);
        queue=[Collections.Generic.Queue[string]]::new();
        edges=[Collections.Generic.List[object]]::new();
        contracts=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)}
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $sha=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $logical=0L;$importCount=0L;$exportCount=0L
    foreach($held in $heldRows){
        # Reject aggregate declared cardinalities before building per-role
        # resolved dictionaries (not a total heap bound).
        N1G-Keys $held @('metadata','sha256','identity')
        N1G-Keys $held.metadata @('role','bytes','sections','certificate','imports','importSymbols','slots','names','forwarders','scope')
        N1G-Number $held.metadata.bytes 512 33554432L
        N1G-Number $held.metadata.importSymbols 0 16384
        N1G-Array $held.metadata.slots 16384;N1G-Array $held.metadata.names 16384
        N1G-Need ($held.metadata.bytes-le536870912L-$logical -and
            $held.metadata.importSymbols-le65536L-$importCount -and
            ($held.metadata.slots.Length+$held.metadata.names.Length)-le131072L-$exportCount) 'N1G_AGGREGATE_CAP'
        $m=N1G-Metadata $held
        N1G-Need (!$state.byRole.ContainsKey($m.role) -and $ids.Add($m.identity) -and $sha.Add($m.sha256)) 'N1G_OWNER_ALIAS'
        N1G-Need ($m.bytes-le536870912L-$logical -and $m.importSymbols-le65536L-$importCount -and
            $m.exportRows-le131072L-$exportCount) 'N1G_AGGREGATE_CAP'
        $logical+=$m.bytes;$importCount+=$m.importSymbols;$exportCount+=$m.exportRows
        $state.byRole.Add($m.role,$m)
    }
    foreach($root in @('SELF','sdk-bin/dxcompiler.dll','sdk-bin/dxil.dll')){N1G-Enqueue $state $root}
    $order=[Collections.Generic.List[string]]::new()
    while($state.queue.Count-gt0){
        $role=$state.queue.Dequeue();$order.Add($role);$m=$state.byRole[$role]
        foreach($descriptor in $m.imports){
            foreach($symbol in $descriptor.symbols){
                N1G-Resolve $state $role $descriptor.lane $descriptor.module $descriptor.contract $symbol
            }
        }
    }
    N1G-Need ($state.reached.Count-eq$state.byRole.Count) 'N1G_EXTRA_UNREACHED'
    $contracts=[string[]]::new($state.contracts.Count);$state.contracts.CopyTo($contracts)
    [Array]::Sort($contracts,[Collections.IComparer][StringComparer]::Ordinal)
    return [ordered]@{scope='INERT_STATIC_CANDIDATE_GRAPH';roles=[string[]]$order.ToArray();
        reachable=$order.Count;bodyBytes=$logical;importSymbols=$importCount;exportRows=$exportCount;
        edgeCount=$state.edges.Count;edges=$state.edges.ToArray();unresolvedContracts=$contracts;
        physicalClosure='CANDIDATE_ONLY';windowsResolution='UNASSESSED';dynamicInitializers='UNASSESSED';
        loader='NO';factory='NO';device='NO';rights='UNASSESSED'}
}
