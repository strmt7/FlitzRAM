param([byte[]]$Frozen,[byte[]]$Again)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function FL11-Exact([string]$A,[string]$B){return [String]::Equals($A,$B,[StringComparison]::Ordinal)}
function FK-Need([bool]$ok){if(!$ok){throw [InvalidOperationException]::new('FL11_FILE_KAT')}}
function FK-Hash([byte[]]$b){return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()}
# Original bounded, inert-at-import FL11 file and ACL primitives.
# No invocation at file scope. An independently admitted retained outer
# driver must supply the exact reflected declarations; no path parameter.
# The separate native actor is not approved by this source.
function FL11-U16([byte[]]$B,[int]$At) {
    return [BitConverter]::ToUInt16($B,$At)
}
function FL11-U32([byte[]]$B,[int]$At) {
    return [BitConverter]::ToUInt32($B,$At)
}
function FL11-U64([byte[]]$B,[int]$At) {
    return [BitConverter]::ToUInt64($B,$At)
}
function FL11-BytesEqual([byte[]]$A,[byte[]]$B) {
    if($null-eq$A -or $null-eq$B -or $A.Length-ne$B.Length){return $false}
    return [Linq.Enumerable]::SequenceEqual[byte]($A,$B)
}
function FL11-RecordShape($Id,$Standard,$Attribute,[bool]$Root,[uint64]$Cap) {
    if($Id-isnot[byte[]] -or $Id.Length-ne24 -or
       $Standard-isnot[byte[]] -or $Standard.Length-ne24 -or
       $Attribute-isnot[byte[]] -or $Attribute.Length-ne8){return @{status='EXTENT'}}
    $volume=FL11-U64 $Id 0
    $identity=[byte[]]::new(16);[Array]::Copy($Id,8,$identity,0,16)
    $any=$false
    foreach($value in $identity){if($value-ne0){$any=$true}}
    if($volume-eq0 -or !$any){return @{status='FILEID_SHAPE'}}
    $allocation=[BitConverter]::ToInt64($Standard,0)
    $eof=[BitConverter]::ToInt64($Standard,8)
    $links=FL11-U32 $Standard 16
    $dir=if($Root){1}else{0}
    if($allocation-lt0 -or $eof-lt0 -or $links-eq0 -or
        $Standard[20]-ne0 -or $Standard[21]-ne$dir){return @{status='STANDARD_SHAPE'}}
    $attributes=FL11-U32 $Attribute 0
    if(($attributes-band0x400)-ne0){return @{status='REPARSE'}}
    if((($attributes-band0x10)-ne0)-ne$Root){return @{status='ATTRIBUTE_SHAPE'}}
    if(!$Root -and ($eof-lt512 -or [uint64]$eof-gt$Cap)){return @{status='LEAF_EXTENT'}}
    return @{status='METADATA';volume=$volume;id=$identity;allocation=$allocation;eof=$eof;
        links=$links;attributes=$attributes;root=$Root}
}
function FL11-SameIdentity($A,$B) {
    return ($A.volume-eq$B.volume -and (FL11-BytesEqual $A.id $B.id))
}
function FL11-SameRecord($A,$B) {
    return ((FL11-SameIdentity $A $B) -and $A.allocation-eq$B.allocation -and
        $A.eof-eq$B.eof -and $A.links-eq$B.links -and $A.attributes-eq$B.attributes -and
        $A.root-eq$B.root)
}

function FL11-AclSid([byte[]]$B,[int]$At,[int]$Fence) {
    if($At-lt0 -or $At-gt$Fence -or $Fence-gt$B.Length -or
       $Fence-$At-lt8 -or $B[$At]-ne1){return $null}
    $n=[int]$B[$At+1];$size=8+4*$n
    if($n-lt1 -or $n-gt15 -or $size-gt($Fence-$At)){return $null}
    $auth=[uint64]0
    for($i=0;$i-lt6;$i++){$auth=$auth*256+$B[$At+2+$i]}
    $subs=[uint32[]]::new($n)
    for($i=0;$i-lt$n;$i++){$subs[$i]=FL11-U32 $B ($At+8+4*$i)}
    $principal='OTHER'
    if($auth-eq5){
        if($n-eq1 -and $subs[0]-eq18){$principal='SYSTEM'}
        if($n-eq2 -and $subs[0]-eq32 -and $subs[1]-eq544){$principal='ADMINISTRATORS'}
        if($n-eq6){
            $want=[uint32[]]@(80,956008885,3418522649,1831038044,1853292631,2271478464)
            $equal=$true
            for($i=0;$i-lt6;$i++){if($subs[$i]-ne$want[$i]){$equal=$false}}
            if($equal){$principal='TRUSTED_INSTALLER'}
        }
    }
    return @{end=$At+$size;principal=$principal}
}
function FL11-AclFence([int[]]$Starts,[int]$At,[int]$End) {
    foreach($s in $Starts){if($s-gt$At -and $s-lt$End){$End=$s}}
    return $End
}
function FL11-AclFail([string]$Reason) {
    return @{status=$Reason;owner='OTHER';group='OTHER';aces=[object[]]@();unused=0}
}
function FL11-AclShape($Bytes) {
    if($Bytes-isnot[byte[]] -or $Bytes.Length-lt20 -or $Bytes.Length-gt65536){
        return (FL11-AclFail 'SD_EXTENT')
    }
    if($Bytes[0]-ne1 -or $Bytes[1]-ne0){return (FL11-AclFail 'SD_HEADER')}
    $ctl=FL11-U16 $Bytes 2
    if(($ctl-band0x8004)-ne0x8004 -or ($ctl-band0x6af0)-ne0){
        return (FL11-AclFail 'SD_CONTROL')
    }
    $owner=FL11-U32 $Bytes 4;$group=FL11-U32 $Bytes 8;$acl=FL11-U32 $Bytes 16
    if((FL11-U32 $Bytes 12)-ne0){return (FL11-AclFail 'SD_OFFSET')}
    foreach($at in @($owner,$group,$acl)){
        if($at-lt20 -or $at-ge$Bytes.Length -or $at%4-ne0){return (FL11-AclFail 'SD_OFFSET')}
    }
    if($owner-eq$group -or $owner-eq$acl -or $group-eq$acl){
        return (FL11-AclFail 'SD_OVERLAP')
    }
    if([Math]::Min([Math]::Min($owner,$group),$acl)-ne20){return (FL11-AclFail 'SD_COVER')}
    $starts=[int[]]@($owner,$group,$acl)
    $of=FL11-AclFence $starts $owner $Bytes.Length
    $gf=FL11-AclFence $starts $group $Bytes.Length
    $af=FL11-AclFence $starts $acl $Bytes.Length
    $os=FL11-AclSid $Bytes $owner $of;$gs=FL11-AclSid $Bytes $group $gf
    if($null-eq$os -or $null-eq$gs){return (FL11-AclFail 'SID_SHAPE')}
    if($os.end-ne$of -or $gs.end-ne$gf){return (FL11-AclFail 'SD_COVER')}
    if($af-$acl-lt8){return (FL11-AclFail 'ACL_EXTENT')}
    if(($Bytes[$acl]-ne2 -and $Bytes[$acl]-ne4) -or $Bytes[$acl+1]-ne0 -or
       (FL11-U16 $Bytes ($acl+6))-ne0){return (FL11-AclFail 'ACL_HEADER')}
    $extent=[int](FL11-U16 $Bytes ($acl+2));$count=[int](FL11-U16 $Bytes ($acl+4))
    if($extent-lt8 -or $extent%4-ne0 -or $extent-gt($af-$acl)){return (FL11-AclFail 'ACL_EXTENT')}
    if($count-gt256){return (FL11-AclFail 'ACL_COUNT')}
    $end=[int]$acl+$extent;$cursor=[int]$acl+8
    $aces=[object[]]::new($count)
    for($i=0;$i-lt$count;$i++){
        if($end-$cursor-lt8){return (FL11-AclFail 'ACE_EXTENT')}
        $kind=[int]$Bytes[$cursor];$flags=[int]$Bytes[$cursor+1]
        $size=[int](FL11-U16 $Bytes ($cursor+2));$mask=FL11-U32 $Bytes ($cursor+4)
        if($kind-gt1){return (FL11-AclFail 'ACE_TYPE')}
        if(($flags-band0xe0)-ne0 -or (($flags-band12)-ne0 -and ($flags-band3)-eq0)){
            return (FL11-AclFail 'ACE_FLAGS')
        }
        if($size-lt16 -or $size%4-ne0 -or $size-gt($end-$cursor)){return (FL11-AclFail 'ACE_EXTENT')}
        if(($mask-band0x0fe0fe00)-ne0){return (FL11-AclFail 'ACE_MASK')}
        $principal=FL11-AclSid $Bytes ($cursor+8) ($cursor+$size)
        if($null-eq$principal){return (FL11-AclFail 'SID_SHAPE')}
        if($principal.end-ne$cursor+$size){return (FL11-AclFail 'ACE_EXTENT')}
        $aces[$i]=@{principal=$principal.principal;mask=$mask;flags=$flags;kind=$kind}
        $cursor+=$size
    }
    if($end-ne$af){return (FL11-AclFail 'SD_COVER')}
    return @{status='METADATA';owner=$os.principal;group=$gs.principal;aces=$aces;unused=$end-$cursor}
}
function FL11-AclRole($Shape,[string]$Role,[bool]$Joined) {
    if($null-eq$Shape -or !(FL11-Exact $Shape.status 'METADATA')){return 'SHAPE'}
    if(!(@('VOLUME','WINDOWS','SYSTEM32','LEAF') -ccontains $Role)){return 'SHAPE'}
    if(!(@('SYSTEM','ADMINISTRATORS','TRUSTED_INSTALLER') -ccontains $Shape.owner)){return 'OWNER'}
    foreach($ace in $Shape.aces){
        if($ace.kind-ne0 -or !(FL11-Exact $ace.principal 'OTHER') -or ($ace.flags-band8)-ne0){continue}
        $mutation=[uint32]($ace.mask-band0x500d0156)
        if($mutation-eq0){continue}
        if(!(FL11-Exact $Role 'VOLUME') -or ($ace.flags-band16)-ne0 -or
           ($mutation-band0xfffffff9L)-ne0){return 'DIRECT_MUTATION'}
    }
    if(!$Joined){return 'CHAIN_UNJOINED'}
    return 'ADMIT'
}

function FK-Record($r,[bool]$root,[uint64]$cap) {
    $id=[Convert]::FromHexString($r.fileId)
    $standard=[Convert]::FromHexString($r.standard)
    $attribute=[Convert]::FromHexString($r.attribute)
    return (FL11-RecordShape $id $standard $attribute $root $cap)
}
function FK-AclBody($r,$known) {
    if($r.Contains('hex')){return ,([Convert]::FromHexString($r.hex))}
    $recipe=$r.recipe
    if($recipe.Contains('copy')){
        FK-Need ($known.ContainsKey($recipe.copy))
        $old=$known[$recipe.copy];$append=[Convert]::FromHexString($recipe.appendHex)
        $out=[byte[]]::new($old.Length+$append.Length)
        [Array]::Copy($old,0,$out,0,$old.Length);[Array]::Copy($append,0,$out,$old.Length,$append.Length)
        return ,$out
    }
    $owner=[Convert]::FromHexString($recipe.ownerHex);$group=[Convert]::FromHexString($recipe.groupHex)
    $ace=[Convert]::FromHexString($recipe.aceRepeatHex);$count=[int]$recipe.aceCount
    $unused=[int]$recipe.unusedZeroBytes;$extent=8+$count*$ace.Length+$unused
    FK-Need ($count-ge0 -and $count-le256 -and $extent-le65535 -and $unused-ge0)
    $at=20+$owner.Length+$group.Length;$out=[byte[]]::new($at+$extent)
    $out[0]=1;[BitConverter]::GetBytes([uint16]$recipe.control).CopyTo($out,2)
    [BitConverter]::GetBytes([uint32]20).CopyTo($out,4)
    [BitConverter]::GetBytes([uint32](20+$owner.Length)).CopyTo($out,8)
    [BitConverter]::GetBytes([uint32]$at).CopyTo($out,16)
    [Array]::Copy($owner,0,$out,20,$owner.Length)
    [Array]::Copy($group,0,$out,20+$owner.Length,$group.Length)
    $out[$at]=[byte]$recipe.aclRevision
    [BitConverter]::GetBytes([uint16]$extent).CopyTo($out,$at+2)
    [BitConverter]::GetBytes([uint16]$count).CopyTo($out,$at+4)
    for($i=0;$i-lt$count;$i++){[Array]::Copy($ace,0,$out,$at+8+$i*$ace.Length,$ace.Length)}
    return ,$out
}
FK-Need (FL11-BytesEqual $Frozen $Again)
$j=ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false,$true).GetString($Frozen)) -AsHashtable
FK-Need ($j.acl.rows.Count-eq59 -and $j.geometry.Count-eq27 -and $j.pairs.Count-eq11 -and
    $j.roleGate.Count-eq26 -and $j.stockGeometry.Count-eq4)
$known=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
$ok=0;$bad=0;$total=0
foreach($r in $j.acl.rows){
    $body=FK-AclBody $r $known
    FK-Need ($body.Length-eq$r.bytes -and (FL11-Exact (FK-Hash $body) $r.sha256))
    $known.Add([string]$r.name,$body);$total+=$body.Length
    $got=FL11-AclShape $body;$want=$r.expected
    FK-Need (FL11-Exact $got.status $want.status)
    if(FL11-Exact $got.status 'METADATA'){
        $ok++;$direct=0;$inherited=0;$create=0;$replace=0;$data=0
        foreach($ace in $got.aces){
            if($ace.kind-ne0 -or !(FL11-Exact $ace.principal 'OTHER') -or
               ($ace.mask-band0x500d0156)-eq0){continue}
            if(($ace.flags-band8)-eq0){
                $direct++
                if($r.root -and ($ace.mask-band0x50000006)-ne0){$create++}
                $mask=if($r.root){0x100d0040}else{0x100d0000}
                if(($ace.mask-band$mask)-ne0){$replace++}
                if(!$r.root -and ($ace.mask-band0x50000116)-ne0){$data++}
            }
            if(($ace.flags-band3)-ne0){$inherited++}
        }
        FK-Need ((FL11-Exact $got.owner $want.owner) -and (FL11-Exact $got.group $want.group) -and
          $got.aces.Count-eq$want.aces -and $got.unused-eq$want.unusedAclBytes -and
          $direct-eq$want.otherDirectMutation -and $inherited-eq$want.otherInheritableMutation -and
          $create-eq$want.otherDirectCreateChild -and $replace-eq$want.otherDirectReplaceOrOwner -and
          $data-eq$want.otherDirectFileData)
    }else{$bad++}
}
FK-Need ($ok-eq22 -and $bad-eq37 -and $total-eq142236)
foreach($r in (@($j.geometry)+@($j.stockGeometry))){
    $root=FL11-Exact $r.kind 'root';$cap=if($r.Contains('cap')){[uint64]$r.cap}else{[uint64]8388608}
    $g=FK-Record $r.input $root $cap
    $status=$g.status
    if(FL11-Exact $status 'METADATA'){
        $status=if($root){'METADATA_ROOT'}elseif($g.links-eq1){'METADATA_SINGLE'}else{'METADATA_MULTI'}
    }
    FK-Need (FL11-Exact $status $r.expected)
}
foreach($r in $j.pairs){
    $a=FK-Record $r.first $false 8388608;$b=FK-Record $r.repeat $false 8388608
    $status='SAME_TYPED'
    if(!(FL11-Exact $a.status 'METADATA') -or !(FL11-Exact $b.status 'METADATA')){$status='REPEAT_REFUSED'}
    elseif(!(FL11-SameRecord $a $b)){$status='CHANGED'}
    else{
        $tag=!(FL11-Exact $r.first.attribute.Substring(8) $r.repeat.attribute.Substring(8))
        $pad=!(FL11-Exact $r.first.standard.Substring(44) $r.repeat.standard.Substring(44))
        if($tag -and $pad){$status='SAME_TYPED_UNUSED_UNASSESSED'}
        elseif($tag){$status='SAME_TYPED_TAG_UNASSESSED'}
        elseif($pad){$status='SAME_TYPED_PADDING_UNASSESSED'}
    }
    FK-Need (FL11-Exact $status $r.expected)
}
$admit=0;$refused=0
foreach($r in $j.roleGate){
    $label=if($r.shape){'METADATA'}else{'SD_EXTENT'}
    $shape=@{status=$label;owner=$r.owner;aces=$r.aces}
    $result=FL11-AclRole $shape $r.role $r.joined
    FK-Need (FL11-Exact $result $r.expected)
    if(FL11-Exact $result 'ADMIT'){$admit++}else{$refused++}
}
FK-Need ($admit-eq10 -and $refused-eq16)
return [int]0
