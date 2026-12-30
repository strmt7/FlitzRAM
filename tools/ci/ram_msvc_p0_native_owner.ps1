# Original P0 raw metadata owner primitives. Functions only; no native call
# at source import. Every caller must be the separately admitted fixed actor.
function FL11-Exact([string]$A,[string]$B) {return (P0-Exact $A $B)}
function P0-Fail($G,[string]$Reason,[bool]$Sticky) {
    if($G.status-ceq'RUNNING' -or $Sticky){$G.status=$Reason}
    if($Sticky){$G.sticky=$true}
    return $false
}
function P0-Active($G) {
    if($G.sticky -or $G.status-cne'RUNNING'){return $false}
    if($G.watch.ElapsedMilliseconds-ge180000){return (P0-Fail $G 'DEADLINE_KNOWN' $false)}
    return $true
}
function P0-ValidHandle($Value) {
    return ($Value-is[IntPtr] -and $Value.ToInt64()-gt0)
}
function P0-NewGraph($Abi,$Watch) {
    P0-Need (P0-NativeImportShape $Abi.declared) 'P0_ABI_REQUIRED'
    P0-Need ($Watch-is[Diagnostics.Stopwatch] -and $Watch.IsRunning) 'P0_WATCH_REQUIRED'
    return @{abi=$Abi;watch=$Watch;status='RUNNING';sticky=$false;
        stack=[Collections.Generic.List[object]]::new(42);pins=[Collections.Generic.List[object]]::new(2);
        descriptorState='NONE';descriptor=[IntPtr]::Zero;descriptorSlot=$null;descriptorReturn=$null;
        pendingAcl=$null;hash=$null;hashState='NONE';fixed=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal);
        names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);
        identities=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);
        discovered=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);
        volume=[uint64]0;ntfs=$false;openCount=0;knownClose=0;observations=0;queryCalls=0;aclCalls=0;
        aclFreed=0;readCalls=0;readBytes=[uint64]0;stockPasses=0;enumCalls=0;files=[uint64]0;
        directories=[uint64]4;includeExtent=[uint64]0;canonicalCharge=[uint64]417536;
        canonical=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal);
        ioScratch=[byte[]]::new(65536);countScratch=[byte[]]::new(4);pendingPage=$null;pendingRows=$null}
}
function P0-ParentPath([string]$Path) {
    if(P0-Exact $Path 'C:\'){return $null}
    $at=$Path.LastIndexOf([char]92)
    if($at-lt2){return $null}
    if($at-eq2){return 'C:\'}
    return $Path.Substring(0,$at)
}
function P0-FullPath([string]$Path) {
    if($Path.Length-lt3 -or $Path.Length-gt240 -or !$Path.StartsWith('C:\',[StringComparison]::Ordinal)){return $false}
    if(P0-Exact $Path 'C:\'){return $true}
    $rest=$Path.Substring(3)
    foreach($part in $rest.Split([char]92)){
        if(!(P0-NameAllowed $part)){return $false}
    }
    return $true
}
function P0-LiveSlot($G,$S) {
    if($null-eq$S -or $S.state-cne'OWNED' -or !(P0-ValidHandle $S.raw)){return $false}
    foreach($item in $G.stack){if([Object]::ReferenceEquals($item,$S)){return $true}}
    return $false
}
function P0-Open($G,[string]$Path,[bool]$Directory,[bool]$Body,$Parent) {
    if(!(P0-Active $G)){return $null}
    if(!(P0-FullPath $Path) -or ($Directory -and $Body) -or $G.stack.Count-ge42 -or $G.openCount-ge9274){
        $null=P0-Fail $G 'OPEN_SCOPE' $false;return $null
    }
    if(P0-Exact $Path 'C:\'){
        if($null-ne$Parent -or !$Directory -or ($G.stack.Count-ne0 -and !$G.fixed.ContainsKey('C:\'))){
            $null=P0-Fail $G 'ROOT_SCOPE' $false;return $null
        }
    }else{
        if(!(P0-LiveSlot $G $Parent) -or $null-eq$Parent.mark -or !$Parent.directory -or
           !(P0-Exact (P0-ParentPath $Path) $Parent.path)){
            $null=P0-Fail $G 'PARENT_SCOPE' $true;return $null
        }
    }
    $access=if($Directory){[uint32]0x00120081}elseif($Body){[uint32]2147614720}else{[uint32]0x00120080}
    $flags=if($Directory){[uint32]0x02200000}else{[uint32]0x00200000}
    $S=@{path=$Path;directory=$Directory;body=$Body;parent=$Parent;state='RESERVED';raw=[IntPtr]::Zero;
        mark=$null;rawId=$null;pending=$null;pendingRecord=$null;enumerated=$null;ordinal=$G.openCount}
    $G.stack.Add($S)
    if(!(P0-Active $G)){$S.state='NONE';$G.stack.RemoveAt($G.stack.Count-1);return $null}
    $G.openCount++
    try{
        $D=$G.abi.declared;$raw=$D::CreateFileW($Path,$access,[uint32]1,[IntPtr]::Zero,[uint32]3,$flags,[IntPtr]::Zero)
        $S.raw=$raw
    }catch{$null=P0-Fail $G 'OPEN_UNKNOWN' $true;return $null}
    $rawKind=if($raw-isnot[IntPtr]){'UNKNOWN'}elseif($raw-eq[IntPtr](-1)){'INVALID'}
        elseif(P0-ValidHandle $raw){'VALID'}else{'UNKNOWN'}
    $alias=$false
    if($rawKind-ceq'VALID'){
        for($i=0;$i-lt($G.stack.Count-1);$i++){if($G.stack[$i].raw-eq$raw){$alias=$true}}
    }
    $state=P0-PhaseDecision @{kind='open';reserved=$true;returned=$true;raw=$rawKind;alias=$alias}
    if($state-ceq'REFUSE_KNOWN'){$S.state='NONE';$G.stack.RemoveAt($G.stack.Count-1);$null=P0-Fail $G 'OPEN_REFUSED' $false;return $null}
    if($state-cne'CONTINUE'){$null=P0-Fail $G 'OPEN_UNKNOWN' $true;return $null}
    $S.state='OWNED';return $S
}
function P0-RetireOne($G,$S) {
    if($G.sticky -or $G.pins.Count-ne0 -or $G.descriptorState-cne'NONE' -or
       $G.hashState-cne'NONE' -or $G.stack.Count-lt1 -or
       ![Object]::ReferenceEquals($G.stack[$G.stack.Count-1],$S) -or !(P0-LiveSlot $G $S)){
        return (P0-Fail $G 'CLOSE_CUSTODY_UNKNOWN' $true)
    }
    $S.state='CLOSE_UNKNOWN'
    try{$D=$G.abi.declared;$value=$D::CloseHandle($S.raw)}
    catch{return (P0-Fail $G 'CLOSE_UNKNOWN' $true)}
    if($value-isnot[int32] -or $value-ne1){return (P0-Fail $G 'CLOSE_UNKNOWN' $true)}
    $S.state='RETIRED';$G.knownClose++
    try{$G.stack.RemoveAt($G.stack.Count-1)}catch{return (P0-Fail $G 'CLOSE_GRAPH_UNKNOWN' $true)}
    return $true
}
function P0-RetireAll($G) {
    if($G.sticky){return $false}
    if($G.pins.Count-ne0 -or $G.descriptorState-cne'NONE' -or $G.hashState-cne'NONE'){
        return (P0-Fail $G 'RETIRE_PENDING_UNKNOWN' $true)
    }
    while($G.stack.Count-gt0){
        if(!(P0-RetireOne $G $G.stack[$G.stack.Count-1])){return $false}
    }
    return $true
}
function P0-Pin($G,$Bytes) {
    if(!(P0-Active $G)){return $null}
    if($Bytes-isnot[byte[]] -or $Bytes.Length-lt1 -or $Bytes.Length-gt65536 -or $G.pins.Count-ge2){
        $null=P0-Fail $G 'PIN_SHAPE_UNKNOWN' $true;return $null
    }
    $S=@{state='RESERVED';bytes=$Bytes;handle=$null;ptr=[IntPtr]::Zero}
    $G.pins.Add($S)
    try{
        $S.handle=[Runtime.InteropServices.GCHandle]::Alloc($Bytes,[Runtime.InteropServices.GCHandleType]::Pinned)
        $S.ptr=$S.handle.AddrOfPinnedObject()
    }catch{$null=P0-Fail $G 'PIN_UNKNOWN' $true;return $null}
    if(!(P0-ValidHandle $S.ptr)){
        $null=P0-Fail $G 'PIN_POINTER_UNKNOWN' $true;return $null
    }
    for($i=0;$i-lt($G.pins.Count-1);$i++){
        if($G.pins[$i].ptr-eq$S.ptr){$null=P0-Fail $G 'PIN_ALIAS_UNKNOWN' $true;return $null}
    }
    $S.state='OWNED';return $S
}
function P0-UnpinAll($G) {
    if($G.sticky){return $false}
    while($G.pins.Count-gt0){
        $S=$G.pins[$G.pins.Count-1]
        if($S.state-cne'OWNED' -or $null-eq$S.handle -or !(P0-ValidHandle $S.ptr)){
            return (P0-Fail $G 'UNPIN_STATE_UNKNOWN' $true)
        }
        $S.state='UNKNOWN'
        try{$handle=$S.handle;$handle.Free();if($handle.IsAllocated){return (P0-Fail $G 'UNPIN_UNKNOWN' $true)}}
        catch{return (P0-Fail $G 'UNPIN_UNKNOWN' $true)}
        $S.state='RETIRED';$G.pins.RemoveAt($G.pins.Count-1)
    }
    return $true
}
function P0-ImmediateResult($Value) {
    if($Value-isnot[System.ValueTuple[int32,int32]]){return $null}
    $nativeError=[BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$Value.Item2),0)
    return @{returned=$true;value=[int32]$Value.Item1;error=$nativeError;errorKnown=$true}
}
function P0-Query($G,$S,[int32]$Class,[int]$Size) {
    if(!(P0-Active $G)){return $null}
    if(!(P0-LiveSlot $G $S) -or $G.queryCalls-ge112128 -or
       !(($Class-eq18 -and $Size-eq24) -or ($Class-eq1 -and $Size-eq24) -or
         ($Class-eq9 -and $Size-eq8) -or ($Class-eq0 -and $Size-eq40))){
        $null=P0-Fail $G 'QUERY_SCOPE_UNKNOWN' $true;return $null
    }
    $bytes=[byte[]]::new($Size);$S.pending=$bytes
    $pin=P0-Pin $G $bytes;if($null-eq$pin){return $null}
    if(!(P0-Active $G)){$null=P0-UnpinAll $G;return $null}
    $G.queryCalls++
    try{$r=P0-ImmediateResult ($G.abi.query.call.Invoke($S.raw,$Class,$pin.ptr,[uint32]$Size))}
    catch{$null=P0-Fail $G 'QUERY_UNKNOWN' $true;return $null}
    if($null-eq$r){$null=P0-Fail $G 'QUERY_UNKNOWN' $true;return $null}
    $state=P0-ReadDecision $r
    if($state-ceq'HOLD_UNKNOWN'){$null=P0-Fail $G 'QUERY_PENDING_UNKNOWN' $true;return $null}
    if(!(P0-UnpinAll $G)){return $null}
    if($state-cne'CONTINUE'){$null=P0-Fail $G 'QUERY_REFUSED' $false;return $null}
    return ,$bytes
}
function P0-ExtdNativePage($G,$S,[int32]$Expected,[int32]$Class) {
    if(!(P0-Active $G)){return $null}
    if(!(P0-LiveSlot $G $S) -or !$S.directory -or $G.enumCalls-ge4096 -or
       !(P0-EnumerationClassAllowed $Expected $Class)){
        $null=P0-Fail $G 'ENUMERATION_SCOPE' $false;return $null
    }
    $bytes=$G.ioScratch;[Array]::Clear($bytes,0,$bytes.Length);$G.pendingPage=$bytes
    $pin=P0-Pin $G $bytes;if($null-eq$pin){return $null}
    if(!(P0-Active $G)){$null=P0-UnpinAll $G;return $null}
    $G.enumCalls++
    try{$r=P0-ImmediateResult ($G.abi.query.call.Invoke($S.raw,$Class,$pin.ptr,[uint32]65536))}
    catch{$null=P0-Fail $G 'ENUMERATION_UNKNOWN' $true;return $null}
    if($null-eq$r){$null=P0-Fail $G 'ENUMERATION_UNKNOWN' $true;return $null}
    $e=@{kind='enumeration';expectedClass=$Expected;actualClass=$Class;returned=$r.returned;
        value=$r.value;error=$r.error;errorKnown=$r.errorKnown}
    $state=P0-PhaseDecision $e
    if($state-ceq'HOLD_UNKNOWN'){$null=P0-Fail $G 'ENUMERATION_PENDING_UNKNOWN' $true;return $null}
    if(!(P0-UnpinAll $G)){return $null}
    if($state-cne'CONTINUE'){$null=P0-Fail $G 'ENUMERATION_REFUSED' $false;return $null}
    if($r.value-eq0){$G.pendingPage=$null;return @{terminal=$true;bytes=$null}}
    return @{terminal=$false;bytes=$bytes}
}
function P0-FreeDescriptor($G,$S) {
    if($G.sticky -or $G.descriptorState-cne'OWNED' -or
       ![Object]::ReferenceEquals($G.descriptorSlot,$S) -or !(P0-ValidHandle $G.descriptor)){
        return (P0-Fail $G 'DESCRIPTOR_CUSTODY_UNKNOWN' $true)
    }
    $G.descriptorState='UNKNOWN'
    try{$D=$G.abi.declared;$G.descriptorReturn=$D::LocalFree($G.descriptor)}
    catch{return (P0-Fail $G 'DESCRIPTOR_FREE_UNKNOWN' $true)}
    if($G.descriptorReturn-isnot[IntPtr] -or $G.descriptorReturn-ne[IntPtr]::Zero){
        return (P0-Fail $G 'DESCRIPTOR_FREE_UNKNOWN' $true)
    }
    $G.aclFreed++;$G.descriptorState='NONE';$G.descriptor=[IntPtr]::Zero;$G.descriptorSlot=$null
    return $true
}
function P0-Acl($G,$S) {
    if(!(P0-Active $G)){return $null}
    if(!(P0-LiveSlot $G $S) -or $G.descriptorState-cne'NONE' -or $G.pins.Count-ne0 -or $G.aclCalls-ge18688){
        $null=P0-Fail $G 'ACL_CUSTODY_UNKNOWN' $true;return $null
    }
    $G.descriptorState='RESERVED';$G.descriptorSlot=$S;$pointer=[IntPtr]::Zero
    if(!(P0-Active $G)){$G.descriptorState='NONE';$G.descriptorSlot=$null;return $null}
    $G.aclCalls++
    try{$D=$G.abi.declared;$value=$D::GetSecurityInfo($S.raw,1,[uint32]7,
        [IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero,[ref]$pointer);$G.descriptor=$pointer}
    catch{$G.descriptor=$pointer;$null=P0-Fail $G 'ACL_RETURN_UNKNOWN' $true;return $null}
    if($value-isnot[uint32] -or $pointer-isnot[IntPtr]){$null=P0-Fail $G 'ACL_RETURN_UNKNOWN' $true;return $null}
    $kind=if($pointer-eq[IntPtr]::Zero){'NULL'}elseif(P0-ValidHandle $pointer){'DISTINCT'}else{'UNKNOWN'}
    if($kind-ceq'DISTINCT'){foreach($slot in $G.stack){if($slot.raw-eq$pointer){$kind='ALIAS'}}}
    $r=P0-PhaseDecision @{kind='descriptor';returned=$true;status=$value;pointer=$kind;qualified=$true}
    if($r-ceq'REFUSE_KNOWN'){
        $G.descriptorState='NONE';$G.descriptorSlot=$null;$null=P0-Fail $G 'ACL_REFUSED' $false;return $null
    }
    if($r-cne'CONTINUE'){$null=P0-Fail $G 'ACL_POINTER_UNKNOWN' $true;return $null}
    $G.descriptorState='OWNED'
    if(!(P0-Active $G)){$null=P0-FreeDescriptor $G $S;return $null}
    try{$valid=$D::IsValidSecurityDescriptor($pointer)}
    catch{$null=P0-Fail $G 'ACL_VALIDATION_UNKNOWN' $true;return $null}
    if($valid-isnot[int32] -or ($valid-ne0 -and $valid-ne1)){$null=P0-Fail $G 'ACL_VALIDATION_UNKNOWN' $true;return $null}
    if($valid-eq0){$null=P0-Fail $G 'ACL_INVALID' $false;$null=P0-FreeDescriptor $G $S;return $null}
    if(!(P0-Active $G)){$null=P0-FreeDescriptor $G $S;return $null}
    try{$length=$D::GetSecurityDescriptorLength($pointer)}
    catch{$null=P0-Fail $G 'ACL_LENGTH_UNKNOWN' $true;return $null}
    if($length-isnot[uint32]){$null=P0-Fail $G 'ACL_LENGTH_UNKNOWN' $true;return $null}
    if($length-lt20 -or $length-gt65536){$null=P0-Fail $G 'ACL_EXTENT' $false;$null=P0-FreeDescriptor $G $S;return $null}
    if(!(P0-Active $G)){$null=P0-FreeDescriptor $G $S;return $null}
    try{$G.pendingAcl=[byte[]]::new([int]$length);[Runtime.InteropServices.Marshal]::Copy($pointer,$G.pendingAcl,0,[int]$length)}
    catch{$null=P0-Fail $G 'ACL_COPY_UNKNOWN' $true;return $null}
    if(!(P0-FreeDescriptor $G $S)){return $null}
    try{
        $shape=FL11-AclShape $G.pendingAcl
        $role=if(P0-Exact $S.path 'C:\'){'VOLUME'}else{'LEAF'}
        if($shape.status-cne'METADATA' -or (FL11-AclRole $shape $role $true)-cne'ADMIT'){
            $null=P0-Fail $G 'ACL_POLICY' $false;return $null
        }
        $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($G.pendingAcl)).ToLowerInvariant()
        $out=@{hash=$digest;owner=$shape.owner;group=$shape.group};$G.pendingAcl=$null;return $out
    }catch{$null=P0-Fail $G 'ACL_SHAPE' $false;return $null}
}
function P0-PathName($G,$S) {
    if(!(P0-Active $G) -or !(P0-LiveSlot $G $S)){return $false}
    if($G.queryCalls-ge112128){return (P0-Fail $G 'PATH_QUERY_CAP' $false)}
    $bytes=[byte[]]::new(1024);$S.pending=$bytes
    $pin=P0-Pin $G $bytes;if($null-eq$pin){return $false}
    if(!(P0-Active $G)){$null=P0-UnpinAll $G;return $false}
    $G.queryCalls++
    try{$D=$G.abi.declared;$count=$D::GetFinalPathNameByHandleW($S.raw,$pin.ptr,[uint32]512,[uint32]0)}
    catch{return (P0-Fail $G 'PATH_RETURN_UNKNOWN' $true)}
    if($count-isnot[uint32]){return (P0-Fail $G 'PATH_RETURN_UNKNOWN' $true)}
    if(!(P0-UnpinAll $G)){return $false}
    if($count-eq0 -or $count-ge512){return (P0-Fail $G 'PATH_REFUSED' $false)}
    if($bytes[2*$count]-ne0 -or $bytes[2*$count+1]-ne0){return (P0-Fail $G 'PATH_TERMINATOR' $false)}
    $chars=[char[]]::new([int]$count)
    for($i=0;$i-lt$count;$i++){
        if($bytes[2*$i+1]-ne0 -or $bytes[2*$i]-lt32 -or $bytes[2*$i]-gt126){
            return (P0-Fail $G 'PATH_SHAPE' $false)
        }
        $chars[$i]=[char]$bytes[2*$i]
    }
    $name=[string]::new($chars)
    if(!(P0-Exact $name ('\\?\'+$S.path))){return (P0-Fail $G 'PATH_CHANGED' $false)}
    return $true
}
function P0-Volume($G,$S) {
    if(!(P0-Active $G) -or !(P0-LiveSlot $G $S) -or !(P0-Exact $S.path 'C:\') -or !$S.directory){
        return (P0-Fail $G 'VOLUME_SCOPE' $false)
    }
    $bytes=[byte[]]::new(76);$S.pending=$bytes
    $pin=P0-Pin $G $bytes;if($null-eq$pin){return $false}
    if(!(P0-Active $G)){$null=P0-UnpinAll $G;return $false}
    try{
        $D=$G.abi.declared
        $value=$D::GetVolumeInformationByHandleW($S.raw,[IntPtr]::Zero,[uint32]0,$pin.ptr,
            [IntPtr]::Add($pin.ptr,4),[IntPtr]::Add($pin.ptr,8),[IntPtr]::Add($pin.ptr,12),[uint32]32)
    }catch{return (P0-Fail $G 'VOLUME_RETURN_UNKNOWN' $true)}
    if($value-isnot[int32] -or ($value-ne0 -and $value-ne1)){return (P0-Fail $G 'VOLUME_RETURN_UNKNOWN' $true)}
    if(!(P0-UnpinAll $G)){return $false}
    if($value-ne1){return (P0-Fail $G 'VOLUME_REFUSED' $false)}
    $component=P0-U32 $bytes 4
    if($component-lt120 -or $component-gt255){return (P0-Fail $G 'VOLUME_COMPONENT' $false)}
    $want=[Text.Encoding]::Unicode.GetBytes('NTFS'+[char]0)
    $prefix=[byte[]]::new($want.Length);[Array]::Copy($bytes,12,$prefix,0,$want.Length)
    if(!(P0-BytesEqual $want $prefix)){return (P0-Fail $G 'VOLUME_NOT_NTFS' $false)}
    $G.ntfs=$true;$S.pending=$null;return $true
}
function P0-MarkEqual($A,$B) {
    if($null-eq$A -or $null-eq$B){return $false}
    foreach($k in @('path','id','aclHash','owner','group')){
        if($A[$k]-isnot[string] -or $B[$k]-isnot[string] -or !(P0-Exact $A[$k] $B[$k])){return $false}
    }
    foreach($k in @('volume','directory','fileType','attributes','tag','eof','allocation','creation','write','change','links','deletePending')){
        if($A[$k].GetType()-ne$B[$k].GetType() -or $A[$k]-ne$B[$k]){return $false}
    }
    return $true
}
function P0-EntryMatch($Mark,$Row) {
    if($null-eq$Mark -or $null-eq$Row -or $Row.ea-ne0 -or !(P0-Exact $Mark.path $Row.path) -or
       !(P0-Exact $Mark.id $Row.id)){return $false}
    foreach($k in @('directory','attributes','tag','eof','allocation','creation','write','change')){
        if($Mark[$k].GetType()-ne$Row[$k].GetType() -or $Mark[$k]-ne$Row[$k]){return $false}
    }
    return $true
}
function P0-Observe($G,$S,$Expected,[string]$Mode) {
    if(!(P0-Active $G)){return $false}
    if(!(P0-LiveSlot $G $S) -or $G.observations-ge18688 -or
       !( @('fixed','entry','named','repeat') -ccontains $Mode) -or
       (($Mode-ceq'repeat')-ne($null-ne$S.mark)) -or
       ($Mode-ceq'entry' -and $null-eq$Expected) -or ($Mode-ceq'named' -and $null-eq$Expected)){
        return (P0-Fail $G 'OBSERVE_SCOPE_UNKNOWN' $true)
    }
    if($null-ne$S.pendingRecord){return (P0-Fail $G 'OBSERVE_PENDING_UNKNOWN' $true)}
    $S.pendingRecord=@{mode=$Mode;expected=$Expected;id=$null;type=$null;standard=$null;attr=$null;basic=$null;mark=$null}
    $G.observations++
    $id=P0-Query $G $S 18 24
    if($null-eq$id){return $false}
    $S.pendingRecord.id=$id
    if($Mode-ceq'repeat' -and !(P0-BytesEqual $id $S.rawId)){
        return (P0-Fail $G 'SAME_HELD_IDENTITY_UNKNOWN' $true)
    }
    $volume=P0-U64 $id 0;$idBytes=[byte[]]::new(16);[Array]::Copy($id,8,$idBytes,0,16)
    $any=$false;foreach($value in $idBytes){if($value-ne0){$any=$true}}
    if($volume-eq0 -or !$any){return (P0-Fail $G 'FILEID_SHAPE' $false)}
    $idHex=[Convert]::ToHexString($idBytes).ToLowerInvariant()
    if($G.volume-ne0 -and $volume-ne$G.volume){return (P0-Fail $G 'VOLUME_CHANGED' $false)}
    if(($Mode-ceq'entry' -or $Mode-ceq'named') -and !(P0-Exact $Expected.id $idHex)){
        return (P0-Fail $G 'NAMED_ID_REFUSED' $false)
    }
    if($Mode-ceq'named' -and $Expected.volume-ne$volume){return (P0-Fail $G 'NAMED_VOLUME' $false)}
    if($G.volume-eq0){
        if(!(P0-Exact $S.path 'C:\') -or !$G.ntfs){return (P0-Fail $G 'ROOT_ID_SCOPE' $false)}
        $G.volume=$volume
    }
    $identity=if($Mode-ceq'entry'){$Expected.id}else{$idHex} # exact one-volume identity
    if(($Mode-ceq'fixed' -or $Mode-ceq'entry') -and $G.identities.Contains($identity)){
        return (P0-Fail $G 'IDENTITY_ALIAS' $false)
    }
    if(!(P0-Active $G)){return $false}
    if($G.queryCalls-ge112128){return (P0-Fail $G 'TYPE_QUERY_CAP' $false)}
    $G.queryCalls++
    try{$D=$G.abi.declared;$type=$D::GetFileType($S.raw)}
    catch{return (P0-Fail $G 'FILETYPE_UNKNOWN' $true)}
    $S.pendingRecord.type=$type
    if($type-isnot[uint32]){return (P0-Fail $G 'FILETYPE_UNKNOWN' $true)}
    if($type-ne1){
        if($Mode-ceq'repeat' -or ($type-ne2 -and $type-ne3)){return (P0-Fail $G 'FILETYPE_UNKNOWN' $true)}
        return (P0-Fail $G 'FILETYPE_REFUSED' $false)
    }
    $standard=P0-Query $G $S 1 24;if($null-eq$standard){return $false};$S.pendingRecord.standard=$standard
    $attr=P0-Query $G $S 9 8;if($null-eq$attr){return $false};$S.pendingRecord.attr=$attr
    $basic=P0-Query $G $S 0 40;if($null-eq$basic){return $false};$S.pendingRecord.basic=$basic
    $allocation=P0-I64 $standard 0;$eof=P0-I64 $standard 8;$links=P0-U32 $standard 16
    $attrs=P0-U32 $attr 0;$tag=P0-U32 $attr 4
    if($standard[20]-gt1 -or $standard[21]-gt1 -or (P0-U32 $basic 32)-ne$attrs){
        return (P0-Fail $G 'TYPED_METADATA_UNKNOWN' $true)
    }
    $dir=$standard[21]-eq1;$pending=$standard[20]-eq1
    $max=if($S.body){67108864L}else{2097152L}
    $extentValid=$allocation-ge0 -and $eof-ge0 -and ($dir -or $eof-le$max)
    $r=P0-PhaseDecision @{kind='metadata';known=$true;directory=$dir;links=$links;deletePending=$pending;
        attributes=$attrs;tag=$tag;ntfs=$G.ntfs;extentValid=$extentValid}
    if($r-cne'CONTINUE' -or $dir-ne$S.directory){return (P0-Fail $G 'TYPED_METADATA_REFUSED' ($r-ceq'HOLD_UNKNOWN'))}
    $mark=@{path=$S.path;id=$idHex;volume=$volume;directory=$dir;fileType=$type;attributes=$attrs;tag=$tag;
        eof=$eof;allocation=$allocation;creation=(P0-I64 $basic 0);write=(P0-I64 $basic 16);
        change=(P0-I64 $basic 24);links=$links;deletePending=$pending;aclHash='';owner='';group=''}
    $S.pendingRecord.mark=$mark
    if($Mode-ceq'entry' -and !(P0-EntryMatch $mark $Expected)){return (P0-Fail $G 'PARENT_OCCURRENCE_CHANGED' $false)}
    if(!(P0-PathName $G $S)){return $false}
    $acl=P0-Acl $G $S;if($null-eq$acl){return $false}
    $mark.aclHash=$acl.hash;$mark.owner=$acl.owner;$mark.group=$acl.group
    if($Mode-ceq'repeat'){
        if(!(P0-MarkEqual $mark $S.mark)){return (P0-Fail $G 'SAME_HELD_MARK_CHANGED' $false)}
    }elseif($Mode-ceq'named'){
        if(!(P0-MarkEqual $mark $Expected)){return (P0-Fail $G 'NAMED_MARK_CHANGED' $false)}
        $S.mark=$mark;$S.rawId=$id
    }else{
        if(!$G.identities.Add($identity)){return (P0-Fail $G 'IDENTITY_ALIAS' $false)}
        if($Mode-ceq'entry'){$mark.id=$Expected.id}
        $S.mark=$mark;$S.rawId=$id
    }
    $S.pendingRecord=$null;$S.pending=$null;return $true
}
function P0-SeekStart($G,$S) {
    if(!(P0-Active $G) -or !(P0-LiveSlot $G $S) -or !$S.body){return (P0-Fail $G 'SEEK_SCOPE' $false)}
    $bytes=[byte[]]::new(8);[Array]::Fill[byte]($bytes,[byte]255);$S.pending=$bytes
    $pin=P0-Pin $G $bytes;if($null-eq$pin){return $false}
    if(!(P0-Active $G)){$null=P0-UnpinAll $G;return $false}
    try{$D=$G.abi.declared;$value=$D::SetFilePointerEx($S.raw,[int64]0,$pin.ptr,[uint32]0)}
    catch{return (P0-Fail $G 'SEEK_UNKNOWN' $true)}
    if($value-isnot[int32] -or ($value-ne0 -and $value-ne1)){return (P0-Fail $G 'SEEK_UNKNOWN' $true)}
    if(!(P0-UnpinAll $G)){return $false}
    if($value-ne1 -or (P0-I64 $bytes 0)-ne0){return (P0-Fail $G 'SEEK_REFUSED' $false)}
    $S.pending=$null;return $true
}
function P0-StockRead($G,$S,[int]$Extent,[int]$Expected) {
    if(!(P0-Active $G)){return $null}
    if(!(P0-LiveSlot $G $S) -or !$S.body -or $Extent-lt1 -or $Extent-gt65536 -or
       ($Expected-ne$Extent -and !($Extent-eq1 -and $Expected-eq0)) -or
       $G.readCalls-ge1530 -or $G.readBytes-gt99077920UL -or [uint64]$Expected-gt(99077920UL-$G.readBytes)){
        $null=P0-Fail $G 'STOCK_READ_SCOPE' $false;return $null
    }
    $bytes=$G.ioScratch;[Array]::Clear($bytes,0,$bytes.Length)
    $countBytes=$G.countScratch;[Array]::Fill[byte]($countBytes,[byte]255)
    $S.pending=@{data=$bytes;count=$countBytes;requested=$Extent;expected=$Expected}
    $pin=P0-Pin $G $bytes;if($null-eq$pin){return $null}
    $countPin=P0-Pin $G $countBytes
    if($null-eq$countPin){if(!$G.sticky){$null=P0-UnpinAll $G};return $null}
    if(!(P0-Active $G)){$null=P0-UnpinAll $G;return $null}
    $G.readCalls++
    try{$r=P0-ImmediateResult ($G.abi.read.call.Invoke($S.raw,$pin.ptr,[uint32]$Extent,$countPin.ptr,[IntPtr]::Zero))}
    catch{$null=P0-Fail $G 'READ_UNKNOWN' $true;return $null}
    if($null-eq$r){$null=P0-Fail $G 'READ_UNKNOWN' $true;return $null}
    $state=P0-ReadDecision $r
    if($state-ceq'HOLD_UNKNOWN'){$null=P0-Fail $G 'READ_PENDING_UNKNOWN' $true;return $null}
    if($state-cne'CONTINUE'){
        if(!(P0-UnpinAll $G)){return $null}
        $null=P0-Fail $G 'READ_REFUSED' $false;return $null
    }
    $count=P0-U32 $countBytes 0
    if($count-gt$Extent){$null=P0-Fail $G 'READ_COUNT_UNKNOWN' $true;return $null}
    if(!(P0-UnpinAll $G)){return $null}
    if($count-ne$Expected){$null=P0-Fail $G 'READ_EXTENT_REFUSED' $false;return $null}
    $G.readBytes+=[uint64]$count;$S.pending=$null
    return @{data=$bytes;count=$count}
}
function P0-DisposeHash($G) {
    if($G.sticky -or $G.hashState-cne'OWNED' -or $null-eq$G.hash){
        return (P0-Fail $G 'HASH_CUSTODY_UNKNOWN' $true)
    }
    $G.hashState='UNKNOWN'
    try{$G.hash.Dispose()}catch{return (P0-Fail $G 'HASH_DISPOSE_UNKNOWN' $true)}
    $G.hash=$null;$G.hashState='NONE';return $true
}
function P0-StockPass($G,$S,$Spec) {
    if(!(P0-Active $G) -or $G.hashState-cne'NONE' -or $G.stockPasses-ge12){return (P0-Fail $G 'STOCK_PASS_SCOPE' $false)}
    if(!(P0-Observe $G $S $null 'repeat') -or $S.mark.eof-ne$Spec.extent){return (P0-Fail $G 'STOCK_PRE_MARK' $false)}
    if(!(P0-SeekStart $G $S)){return $false}
    $G.hashState='RESERVED'
    try{$G.hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)}
    catch{return (P0-Fail $G 'HASH_CREATE_UNKNOWN' $true)}
    if($null-eq$G.hash){return (P0-Fail $G 'HASH_CREATE_UNKNOWN' $true)}
    $G.hashState='OWNED';$startCalls=$G.readCalls;$offset=[uint64]0
    while($offset-lt[uint64]$Spec.extent){
        $extent=[int][Math]::Min([uint64]65536,[uint64]$Spec.extent-$offset)
        $r=P0-StockRead $G $S $extent $extent
        if($null-eq$r){if(!$G.sticky){$null=P0-DisposeHash $G};return $false}
        try{$G.hash.AppendData($r.data,0,[int]$r.count)}
        catch{return (P0-Fail $G 'HASH_APPEND_UNKNOWN' $true)}
        $offset+=[uint64]$r.count
    }
    $r=P0-StockRead $G $S 1 0
    if($null-eq$r){if(!$G.sticky){$null=P0-DisposeHash $G};return $false}
    try{$digest=[Convert]::ToHexString($G.hash.GetHashAndReset()).ToLowerInvariant()}
    catch{return (P0-Fail $G 'HASH_FINAL_UNKNOWN' $true)}
    if(!(P0-DisposeHash $G)){return $false}
    if($G.readCalls-$startCalls-ne$Spec.perPassReads -or $offset-ne$Spec.extent -or !(P0-Exact $digest $Spec.sha)){
        return (P0-Fail $G 'STOCK_DIGEST_REFUSED' $false)
    }
    if(!(P0-Observe $G $S $null 'repeat')){return $false}
    $G.stockPasses++;return $true
}
