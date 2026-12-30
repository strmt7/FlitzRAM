# Exact historical fixed P0 names and pins, not current stock proof.
function P0-FixedAncestors {
    return ,@(
        'C:\',
        'C:\Program Files',
        'C:\Program Files (x86)',
        'C:\Program Files (x86)\Windows Kits',
        'C:\Program Files\Microsoft Visual Studio',
        'C:\Program Files\PowerShell',
        'C:\Program Files (x86)\Windows Kits\10',
        'C:\Program Files\Microsoft Visual Studio\18',
        'C:\Program Files\PowerShell\7',
        'C:\Program Files (x86)\Windows Kits\10\Include',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\ucrt',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\include',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64',
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64'
    )
}
function P0-IncludeRoots {
    return ,@(
        'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\include',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\ucrt',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared',
        'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um'
    )
}
function P0-StockRows {
    return ,@(
        @{role='PWSH';path='C:\Program Files\PowerShell\7\pwsh.exe';extent=[uint64]301344;sha='d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734';perPassReads=6},
        @{role='SMA';path='C:\Program Files\PowerShell\7\System.Management.Automation.dll';extent=[uint64]19674936;sha='f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf';perPassReads=302},
        @{role='CL';path='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\cl.exe';extent=[uint64]784232;sha='d8c46a127d398eba987caecda686ec54f8563774535d364a784aaffac7daadee';perPassReads=13},
        @{role='C1XX';path='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\c1xx.dll';extent=[uint64]12583264;sha='b81dee743af12f5447d091b132a15613e3ab28aeae69b3c16c708101a7926691';perPassReads=194},
        @{role='C2';path='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\c2.dll';extent=[uint64]12683576;sha='edec5bd39cd78cf31137e7a387f94753dc69b5a1ed5a16725a61aa1bfbe67580';perPassReads=195},
        @{role='C1_DLL';path='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\c1.dll';extent=[uint64]3511608;sha='afc642f7f1f8aa0b872ce021ad5539689425f2b6a8338bdf017063d069ea1f14';perPassReads=55}
    )
}
# Original bounded directory census and canonical metadata rows. All paths
# are fixed roots or exact names from a complete same-held parent page.
function P0-CommitFirstPage($G,$State,$Result,[int]$Depth) {
    if($Result.status-cne'PASS' -or ($State.dots-band$Result.dots)-ne0){
        return (P0-Fail $G 'PAGE_SHAPE' $false)
    }
    $files=$G.files;$directories=$G.directories;$extent=$G.includeExtent;$charge=$G.canonicalCharge
    foreach($row in $Result.rows){
        if($State.map.ContainsKey($row.name) -or $G.names.Contains($row.path) -or
           $G.discovered.Contains($row.id) -or $G.identities.Contains($row.id)){
            return (P0-Fail $G 'PAGE_DUPLICATE' $false)
        }
        if($row.directory){
            if($Depth-ge12){return (P0-Fail $G 'DIRECTORY_DEPTH_CAP' $false)}
            $r=P0-Charge $directories 1 1024
            if($r.status-cne'ADMIT_CHARGE_ONLY'){return (P0-Fail $G 'DIRECTORY_COUNT_CAP' $false)}
            $directories=$r.value
        }else{
            $r=P0-Charge $files 1 8192
            if($r.status-cne'ADMIT_CHARGE_ONLY'){return (P0-Fail $G 'FILE_COUNT_CAP' $false)}
            $files=$r.value
            $r=P0-Charge $extent $row.eof 536870912UL
            if($r.status-cne'ADMIT_CHARGE_ONLY'){return (P0-Fail $G 'INCLUDE_EXTENT_CAP' $false)}
            $extent=$r.value
        }
        $r=P0-Charge $charge 768 8388608
        if($r.status-cne'ADMIT_CHARGE_ONLY'){return (P0-Fail $G 'CANONICAL_CAP' $false)}
        $charge=$r.value
    }
    # The complete page is already privately decoded and all its rows admitted
    # before any long-lived accumulation or new child acquisition. Two named
    # copies per discovered row are charged, plus one decoded page scratch
    # separately precharged at actor entry; no process RSS claim.
    try{
        foreach($row in $Result.rows){
            $State.map.Add($row.name,$row)
            if(!$G.names.Add($row.path) -or !$G.discovered.Add($row.id)){
                return (P0-Fail $G 'PAGE_ACCUMULATION_UNKNOWN' $true)
            }
        }
        $State.dots=$State.dots-bor$Result.dots
        $G.files=$files;$G.directories=$directories;$G.includeExtent=$extent;$G.canonicalCharge=$charge
    }catch{return (P0-Fail $G 'PAGE_ACCUMULATION_UNKNOWN' $true)}
    return $true
}
function P0-FirstDirectory($G,$S,[int]$Depth) {
    if(!(P0-Active $G) -or !(P0-LiveSlot $G $S) -or !$S.directory -or $Depth-lt0 -or $Depth-gt12){
        $null=P0-Fail $G 'DIRECTORY_SCOPE' $false;return $null
    }
    $state=@{map=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase);
        dots=[uint32]0;secondSeen=$null;secondDots=[uint32]0}
    $S.enumerated=$state;$class=[int32]20
    while($true){
        $page=P0-ExtdNativePage $G $S $class $class
        if($null-eq$page){return $null}
        if($page.terminal){break}
        try{$result=P0-ExtdPage $page.bytes $S.path}
        catch{$null=P0-Fail $G 'PAGE_DECODE_REFUSED' $false;return $null}
        $G.pendingRows=$result
        if(!(P0-CommitFirstPage $G $state $result $Depth)){return $null}
        $G.pendingRows=$null;$G.pendingPage=$null
        $class=[int32]19
    }
    return $state
}
function P0-SecondDirectory($G,$S,$State) {
    if(!(P0-Active $G) -or !(P0-LiveSlot $G $S) -or ![Object]::ReferenceEquals($S.enumerated,$State)){
        return (P0-Fail $G 'REPEAT_SCOPE_UNKNOWN' $true)
    }
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $State.secondSeen=$seen;$class=[int32]20
    while($true){
        $page=P0-ExtdNativePage $G $S $class $class
        if($null-eq$page){return $false}
        if($page.terminal){break}
        try{$result=P0-ExtdPage $page.bytes $S.path}
        catch{return (P0-Fail $G 'REPEAT_PAGE_REFUSED' $false)}
        $G.pendingRows=$result
        if($result.status-cne'PASS' -or ($State.secondDots-band$result.dots)-ne0){
            return (P0-Fail $G 'REPEAT_PAGE_SHAPE' $false)
        }
        # Exact set equality, independent of enumerator order: each second
        # row matches the first exact typed row, no duplicate, complete same
        # cardinality and dots. This proves sorted canonical set equality
        # without retaining an extra full second copy.
        foreach($row in $result.rows){
            if(!$State.map.ContainsKey($row.name)){return (P0-Fail $G 'REPEAT_EXTRA_NAME' $false)}
            $first=$State.map[$row.name]
            if(!(P0-RowEqual $first $row) -or $seen.Contains($first.name)){
                return (P0-Fail $G 'REPEAT_ROW_CHANGED' $false)
            }
            if(!$seen.Add($first.name)){return (P0-Fail $G 'REPEAT_SEEN_UNKNOWN' $true)}
        }
        $State.secondDots=$State.secondDots-bor$result.dots
        $G.pendingRows=$null;$G.pendingPage=$null;$class=[int32]19
    }
    if($seen.Count-ne$State.map.Count -or $State.secondDots-ne$State.dots){
        return (P0-Fail $G 'REPEAT_CARDINALITY_CHANGED' $false)
    }
    return $true
}
function P0-PrincipalCode([string]$Name) {
    switch -CaseSensitive ($Name) {
        'SYSTEM' {return [byte]1}
        'ADMINISTRATORS' {return [byte]2}
        'TRUSTED_INSTALLER' {return [byte]3}
        'OTHER' {return [byte]4}
        default {throw [InvalidOperationException]::new('P0_PRINCIPAL')}
    }
}
function P0-PackRow($Mark,$Row,$Parent,[byte]$RootOrdinal,[bool]$Fixed) {
    # Two distinct fixed schemas: descendant has parent EXTD EA evidence;
    # fixed mark has no EA field and no inferred value. Private bytes only.
    P0-Need ($Mark.path-is[string] -and (P0-FullPath $Mark.path) -and $Mark.path.Length-le240 -and
        $Mark.id-cmatch'^[0-9a-f]{32}$' -and $Mark.aclHash-cmatch'^[0-9a-f]{64}$' -and
        $Mark.volume-is[uint64] -and $Mark.volume-ne0 -and !$Mark.deletePending) 'P0_PACK_MARK'
    if($Fixed){
        P0-Need ($RootOrdinal-eq0 -and $null-eq$Row) 'P0_PACK_FIXED'
    }else{
        P0-Need ($RootOrdinal-ge1 -and $RootOrdinal-le4 -and $null-ne$Parent -and
            $Parent.mark.id-cmatch'^[0-9a-f]{32}$' -and (P0-EntryMatch $Mark $Row)) 'P0_PACK_DESCENDANT'
    }
    $path=[Text.Encoding]::ASCII.GetBytes($Mark.path)
    $extent=if($Fixed){132+$path.Length}else{136+$path.Length}
    P0-Need ($extent-le376) 'P0_PACK_EXTENT'
    $bytes=[byte[]]::new($extent)
    $bytes[0]=$RootOrdinal;$bytes[1]=if($Mark.directory){[byte]1}else{[byte]2}
    [Array]::Copy([BitConverter]::GetBytes([uint16]$path.Length),0,$bytes,2,2)
    $at=4;[Array]::Copy($path,0,$bytes,$at,$path.Length);$at+=$path.Length
    [Array]::Copy([BitConverter]::GetBytes([uint64]$Mark.volume),0,$bytes,$at,8);$at+=8
    $id=[Convert]::FromHexString($Mark.id);[Array]::Copy($id,0,$bytes,$at,16);$at+=16
    $parentId=[byte[]]::new(16)
    if($null-ne$Parent){$parentId=[Convert]::FromHexString($Parent.mark.id)}
    [Array]::Copy($parentId,0,$bytes,$at,16);$at+=16
    foreach($v in @($Mark.creation,$Mark.write,$Mark.change,$Mark.eof,$Mark.allocation)){
        [Array]::Copy([BitConverter]::GetBytes([int64]$v),0,$bytes,$at,8);$at+=8
    }
    [Array]::Copy([BitConverter]::GetBytes([uint32]$Mark.attributes),0,$bytes,$at,4);$at+=4
    if(!$Fixed){[Array]::Copy([BitConverter]::GetBytes([uint32]$Row.ea),0,$bytes,$at,4);$at+=4}
    foreach($v in @($Mark.tag,$Mark.links)){
        [Array]::Copy([BitConverter]::GetBytes([uint32]$v),0,$bytes,$at,4);$at+=4
    }
    $acl=[Convert]::FromHexString($Mark.aclHash);[Array]::Copy($acl,0,$bytes,$at,32);$at+=32
    $bytes[$at]=P0-PrincipalCode $Mark.owner;$bytes[$at+1]=P0-PrincipalCode $Mark.group
    $bytes[$at+2]=if($Mark.directory){[byte]1}else{[byte]0};$bytes[$at+3]=0
    P0-Need ($at+4-eq$bytes.Length) 'P0_PACK_EXACT'
    return ,$bytes
}
function P0-Traverse($G,$S,[byte]$RootOrdinal,[int]$Depth,[bool]$FixedRoot) {
    if(!(P0-Active $G) -or !(P0-LiveSlot $G $S) -or $null-eq$S.mark -or !$S.directory -or
       $Depth-lt0 -or $Depth-gt12 -or (($Depth-eq0)-ne$FixedRoot)){
        return (P0-Fail $G 'TRAVERSE_SCOPE_UNKNOWN' $true)
    }
    # New dynamic directories were just observed under their exact parent
    # occurrence. Fixed roots were observed earlier and need fresh repeat.
    if($FixedRoot -and !(P0-Observe $G $S $null 'repeat')){return $false}
    $first=P0-FirstDirectory $G $S $Depth;if($null-eq$first){return $false}
    $keys=[string[]]@($first.map.Keys);[Array]::Sort[string]($keys,[StringComparer]::Ordinal)
    foreach($name in $keys){
        if(!(P0-Active $G)){return $false}
        $row=$first.map[$name]
        $child=P0-Open $G $row.path $row.directory $false $S
        if($null-eq$child){return $false}
        if(!(P0-Observe $G $child $row 'entry')){return $false}
        if($row.directory){
            if(!(P0-Traverse $G $child $RootOrdinal ($Depth+1) $false)){return $false}
        }else{
            if(!(P0-Observe $G $child $null 'repeat')){return $false}
        }
        try{$child.pending=P0-PackRow $child.mark $row $S $RootOrdinal $false}
        catch{return (P0-Fail $G 'CANONICAL_PACK_REFUSED' $false)}
        if(!(P0-RetireOne $G $child)){return $false}
        try{$G.canonical.Add($row.path,$child.pending);$child.pending=$null}
        catch{return (P0-Fail $G 'CANONICAL_ACCUMULATION_UNKNOWN' $true)}
    }
    if(!(P0-SecondDirectory $G $S $first) -or !(P0-Observe $G $S $null 'repeat')){return $false}
    $S.enumerated=$null;return $true
}
function P0-PlanAuthority($Raw) {
    $plan=P0-FrozenJson $Raw 28602 '499ebc07779864e773c877b343a98bdb0046e27487856553e1e16a481e496d5a'
    $ancestors=P0-FixedAncestors;$roots=P0-IncludeRoots;$stocks=P0-StockRows
    if($ancestors.Count-ne23 -or $roots.Count-ne4 -or $stocks.Count-ne6 -or
       $plan.authority.ancestors.Count-ne23 -or $plan.authority.roots.Count-ne4 -or $plan.authority.stock.Count-ne6){
        return $null
    }
    for($i=0;$i-lt23;$i++){if(!(P0-Exact $ancestors[$i] $plan.authority.ancestors[$i])){return $null}}
    for($i=0;$i-lt4;$i++){if(!(P0-Exact $roots[$i] $plan.authority.roots[$i])){return $null}}
    for($i=0;$i-lt6;$i++){
        $s=$stocks[$i];$a=$plan.authority.stock[$i]
        $gate=P0-PhaseDecision @{kind='fixed';path=$s.path;expected=$a.path;extent=$s.extent;expectedExtent=$a.extent;
            sha=$s.sha;expectedSha=$a.historicalSHA256;distinct=$true;identityDistinct=$true}
        if($gate-cne'CONTINUE' -or !(P0-Exact $s.role $a.role) -or $s.perPassReads-ne$a.perPassReads){return $null}
    }
    if($plan.authority.totals.stockBytes-ne49538960 -or $plan.authority.totals.stockPerPassReadCalls-ne765 -or
       $plan.authority.totals.stockTwoPassBytes-ne99077920 -or $plan.authority.totals.stockTwoPassReadCalls-ne1530 -or
       $plan.authority.totals.maxFileOpenSimultaneous-ne42 -or $plan.authority.totals.retainedCap-ne8388608){
        return $null
    }
    return @{ancestors=$ancestors;roots=$roots;stocks=$stocks;og=$plan.authority.stock}
}
function P0-ExternalAuthority($Expected,$Observed) {
    # Two distinct exact inputs bound by a later independently admitted
    # source/event carrier. This actor does not run Git, re-read a checkout,
    # establish source ownership, or trust a self-created authority object.
    if($null-eq$Expected -or $null-eq$Observed -or [Object]::ReferenceEquals($Expected,$Observed) -or
       !(P0-Keys $Expected @('head','tree','parent','sourceRoster','runId','workflow')) -or
       !(P0-Keys $Observed @('head','tree','parent','sourceRoster','runId','workflow','sourceOwnerKnown')) -or
       !(P0-Strings $Expected @('head','tree','parent','sourceRoster','runId','workflow')) -or
       !(P0-Strings $Observed @('head','tree','parent','sourceRoster','runId','workflow')) -or
       !(P0-Bools $Observed @('sourceOwnerKnown')) -or !$Observed.sourceOwnerKnown){return $false}
    foreach($k in @('head','tree','parent','sourceRoster')){
        if($Expected[$k]-cnotmatch'^[0-9a-f]{64}$' -or $Expected[$k]-ceq('0'*64) -or
           !(P0-Exact $Expected[$k] $Observed[$k])){return $false}
    }
    if((P0-Exact $Expected.head $Expected.parent) -or $Expected.runId-cnotmatch'^[1-9][0-9]{0,20}$' -or
       !(P0-Exact $Expected.runId $Observed.runId) -or !(P0-Exact $Expected.workflow $Observed.workflow) -or
       !(P0-Exact $Expected.workflow 'strmt7/FlitzRAM/.github/workflows/ram-msvc-stock-p0.yml@refs/heads/main')){
        return $false
    }
    return ((P0-Exact $env:GITHUB_ACTIONS 'true') -and (P0-Exact $env:RUNNER_OS 'Windows') -and
        (P0-Exact $env:RUNNER_ENVIRONMENT 'github-hosted') -and
        (P0-Exact $env:RUNNER_ARCH 'X64') -and (P0-Exact $env:GITHUB_REPOSITORY 'strmt7/FlitzRAM') -and
        (P0-Exact $env:GITHUB_REF 'refs/heads/main') -and (P0-Exact $env:GITHUB_EVENT_NAME 'push') -and
        (P0-Exact $env:GITHUB_SHA $Expected.head) -and (P0-Exact $env:GITHUB_RUN_ID $Expected.runId) -and
        (P0-Exact $env:GITHUB_WORKFLOW_REF $Expected.workflow))
}
function P0-HostAuthority($Plan,$Expected,$Observed) {
    if($null-eq$Plan -or !(P0-ExternalAuthority $Expected $Observed)){return $false}
    $runtime=P0-NativeRuntime
    if(!$runtime){return $false}
    # Exact current process/managed assembly path observations, not proof of
    # the loaded module image, transitive loader closure or binary rights.
    if(!(P0-Exact ([Environment]::ProcessPath) $Plan.stocks[0].path) -or
       !(P0-Exact ([Management.Automation.PSObject].Assembly.Location) $Plan.stocks[1].path)){
        return $false
    }
    $r=P0-PhaseDecision @{kind='host';image=$env:ImageOS;version=$env:ImageVersion;architecture=$env:RUNNER_ARCH;
        build=[Environment]::OSVersion.Version.Build;runtime=$runtime;authority=$true}
    return ($r-ceq'CONTINUE')
}
function P0-OpenFixed($G,$Plan) {
    if(!(P0-Active $G)){return $false}
    try{$D=$G.abi.declared;$drive=$D::GetDriveTypeW('C:\')}
    catch{return (P0-Fail $G 'DRIVE_UNKNOWN' $true)}
    if($drive-isnot[uint32]){return (P0-Fail $G 'DRIVE_UNKNOWN' $true)}
    if($drive-ne3){return (P0-Fail $G 'DRIVE_REFUSED' $false)}
    foreach($path in $Plan.ancestors){
        if(!$G.names.Add($path)){return (P0-Fail $G 'FIXED_NAME_ALIAS' $false)}
        $parentPath=P0-ParentPath $path
        $parent=if($null-eq$parentPath){$null}else{$G.fixed[$parentPath]}
        $s=P0-Open $G $path $true $false $parent
        if($null-eq$s){return $false}
        if(P0-Exact $path 'C:\'){if(!(P0-Volume $G $s)){return $false}}
        if(!(P0-Observe $G $s $null 'fixed')){return $false}
        $G.fixed.Add($path,$s)
    }
    for($i=0;$i-lt6;$i++){
        $spec=$Plan.stocks[$i];$a=$Plan.og[$i]
        $distinct=$G.names.Add($spec.path)
        $gate=P0-PhaseDecision @{kind='fixed';path=$spec.path;expected=$a.path;extent=$spec.extent;
            expectedExtent=$a.extent;sha=$spec.sha;expectedSha=$a.historicalSHA256;distinct=$distinct;identityDistinct=$true}
        if($gate-cne'CONTINUE'){return (P0-Fail $G 'STOCK_FIXED_SCOPE' $false)}
        $parent=$G.fixed[(P0-ParentPath $spec.path)]
        $s=P0-Open $G $spec.path $false $true $parent
        if($null-eq$s){return $false}
        if(!(P0-Observe $G $s $null 'fixed') -or $s.mark.eof-ne$spec.extent){
            return (P0-Fail $G 'STOCK_EXTENT_REFUSED' $false)
        }
        $G.fixed.Add($spec.path,$s)
        if(!(P0-StockPass $G $s $spec) -or !(P0-StockPass $G $s $spec)){return $false}
    }
    return ($G.fixed.Count-eq29 -and $G.stack.Count-eq29 -and $G.stockPasses-eq12 -and
        $G.readCalls-eq1530 -and $G.readBytes-eq99077920UL)
}
function P0-NamedRepeatAll($G,$Plan) {
    $order=[Collections.Generic.List[string]]::new(29)
    foreach($path in $Plan.ancestors){$order.Add($path)}
    foreach($spec in $Plan.stocks){$order.Add($spec.path)}
    foreach($path in $order){
        $original=$G.fixed[$path]
        if(!(P0-Observe $G $original $null 'repeat')){return $false}
        $parentPath=P0-ParentPath $path
        $parent=if($null-eq$parentPath){$null}else{$G.fixed[$parentPath]}
        $named=P0-Open $G $path $original.directory $original.body $parent
        if($null-eq$named){return $false}
        if(!(P0-Observe $G $named $original.mark 'named') -or !(P0-RetireOne $G $named)){return $false}
    }
    return $true
}
function P0-HashMetadata($G,$Plan) {
    if($G.sticky -or $G.stack.Count-ne0 -or $G.pins.Count-ne0 -or
       $G.descriptorState-cne'NONE' -or $G.hashState-cne'NONE' -or $G.status-cne'RUNNING'){
        $null=P0-Fail $G 'FINAL_HASH_SCOPE' $true;return $null
    }
    if(!(P0-Active $G)){return $null}
    $G.hashState='RESERVED'
    try{$G.hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)}
    catch{$null=P0-Fail $G 'FINAL_HASH_UNKNOWN' $true;return $null}
    if($null-eq$G.hash){$null=P0-Fail $G 'FINAL_HASH_UNKNOWN' $true;return $null}
    $G.hashState='OWNED'
    try{
        $G.hash.AppendData([Text.Encoding]::ASCII.GetBytes('FLITZ_RAM_MSVCP0_METADATA_R0'+[char]0))
        $G.hash.AppendData([BitConverter]::GetBytes([uint64]$G.fixed.Count))
        $order=[Collections.Generic.List[string]]::new(29)
        foreach($path in $Plan.ancestors){$order.Add($path)}
        foreach($spec in $Plan.stocks){$order.Add($spec.path)}
        foreach($path in $order){
            $s=$G.fixed[$path]
            if($s.state-cne'RETIRED' -or $null-eq$s.mark){throw [InvalidOperationException]::new('P0_FIXED_FINAL')}
            $fixed=P0-PackRow $s.mark $null $s.parent ([byte]0) $true
            $G.hash.AppendData($fixed)
        }
        $G.hash.AppendData([BitConverter]::GetBytes([uint64]$G.canonical.Count))
        $keys=[string[]]@($G.canonical.Keys);[Array]::Sort[string]($keys,[StringComparer]::Ordinal)
        foreach($key in $keys){$G.hash.AppendData($G.canonical[$key])}
        $digest=[Convert]::ToHexString($G.hash.GetHashAndReset()).ToLowerInvariant()
    }catch{$null=P0-Fail $G 'FINAL_HASH_UNKNOWN' $true;return $null}
    if(!(P0-DisposeHash $G)){return $null}
    return $digest
}
function P0-FailureResult($G) {
    if(!$G.sticky){$null=P0-RetireAll $G}
    if($G.sticky){
        return @{state='HOLD_UNKNOWN';reason=$G.status;stock=$false;metadata=$false;compiler=$false;retained=$true}
    }
    return @{state='REFUSE_KNOWN';reason=$G.status;stock=$false;metadata=$false;compiler=$false;retained=$false}
}
function P0-RunMetadata($PlanRaw,$ExpectedAuthority,$ObservedAuthority) {
    # Not an executable entry point. The later exact one-event hosted carrier
    # must independently admit all source/event roles, acquire them, retain
    # custody through this call, and release a final safe receipt only after
    # its own same-held repeat and retirement. No process/tool/driver launch.
    if($null-ne(Get-Variable -Name P0RetainedGraph -Scope Script -ErrorAction SilentlyContinue)){
        return @{state='REFUSE_KNOWN';reason='ONE_ACTOR_ONLY';metadata=$false;compiler=$false}
    }
    try{$plan=P0-PlanAuthority $PlanRaw}
    catch{return @{state='REFUSE_KNOWN';reason='PLAN_AUTHORITY';metadata=$false;compiler=$false}}
    if(!(P0-HostAuthority $plan $ExpectedAuthority $ObservedAuthority)){
        return @{state='REFUSE_KNOWN';reason='HOST_AUTHORITY';metadata=$false;compiler=$false}
    }
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $script:P0RetainedGraph=@{state='DECLARATION_PENDING';watch=$watch}
    try{$abi=P0-NewDeclarations;$G=P0-NewGraph $abi $watch;$script:P0RetainedGraph=$G}
    catch{return @{state='HOLD_UNKNOWN';reason='DECLARATION_UNKNOWN';metadata=$false;compiler=$false;retained=$true}}
    try{
        if(!(P0-OpenFixed $G $plan)){
            if(!$G.sticky -and $G.status-ceq'RUNNING'){$null=P0-Fail $G 'FIXED_AGGREGATE' $false}
            return (P0-FailureResult $G)
        }
        for($i=0;$i-lt4;$i++){
            $root=$G.fixed[$plan.roots[$i]]
            if(!(P0-Traverse $G $root ([byte]($i+1)) 0 $true)){return (P0-FailureResult $G)}
        }
        $descendants=$G.files+$G.directories-4
        $caps=$G.files-le8192 -and $G.directories-le1024 -and $G.includeExtent-le536870912UL -and
            $G.enumCalls-le4096 -and $G.canonicalCharge-eq(417536UL+768UL*$descendants) -and
            $G.canonicalCharge-le8388608 -and $G.canonical.Count-eq$descendants -and
            $G.discovered.Count-eq$descendants -and $G.identities.Count-eq(29+$descendants) -and
            $G.names.Count-eq(29+$descendants) -and $G.stockPasses-eq12 -and
            $G.readCalls-eq1530 -and $G.readBytes-eq99077920UL
        if(!$caps){$null=P0-Fail $G 'FINAL_CAPS' $false;return (P0-FailureResult $G)}
        if(!(P0-NamedRepeatAll $G $plan)){return (P0-FailureResult $G)}
        if(!(P0-RetireAll $G)){return (P0-FailureResult $G)}
        if($G.knownClose-ne$G.openCount -or $G.aclFreed-ne$G.aclCalls){
            $null=P0-Fail $G 'FINAL_CUSTODY_UNKNOWN' $true;return (P0-FailureResult $G)
        }
        $digest=P0-HashMetadata $G $plan
        if($null-eq$digest){return (P0-FailureResult $G)}
        $final=P0-PhaseDecision @{kind='final';unknown=$G.sticky;
            inFlight=($G.pins.Count-ne0 -or $G.hashState-cne'NONE' -or $G.descriptorState-cne'NONE');
            allRetired=($G.stack.Count-eq0 -and $G.knownClose-eq$G.openCount);
            deadline=($watch.ElapsedMilliseconds-lt180000);repeat=$true;caps=$caps}
        if($final-cne'OBSERVE_METADATA_ONLY'){
            $null=P0-Fail $G 'FINAL_GATE' ($final-ceq'HOLD_UNKNOWN');return (P0-FailureResult $G)
        }
        $G.status='OBSERVE_METADATA_ONLY'
        # Small typed private receipt only. Canonical row bytes stay inside the
        # retained graph; no path, FileID, SID, header body or stock body output.
        return @{state=$G.status;files=$G.files;directories=$G.directories;includeExtent=$G.includeExtent;
            enumCalls=$G.enumCalls;canonicalCharge=$G.canonicalCharge;canonicalRows=$G.canonical.Count;
            metadataSha256=$digest;stockPasses=$G.stockPasses;stockBytes=$G.readBytes;stockReadCalls=$G.readCalls;
            knownClose=$G.knownClose;knownAclFree=$G.aclFreed;stock=$true;metadata=$true;compiler=$false;
            loaderClosure='UNASSESSED';publisher='UNASSESSED';rights='UNASSESSED';physical='UNASSESSED'}
    }catch{
        $null=P0-Fail $G 'ACTOR_UNKNOWN' $true
        return (P0-FailureResult $G)
    }
}
