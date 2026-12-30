# Original inert EXTD directory metadata page decoder. No OS, native call,
# filesystem access, module loading, provider, or execution at import.
# Bounded admission, not a general Windows directory-format validator.
function P0-Exact([string]$A,[string]$B) {
    return [String]::Equals($A,$B,[StringComparison]::Ordinal)
}
function P0-U16([byte[]]$B,[int]$At) { return [BitConverter]::ToUInt16($B,$At) }
function P0-U32([byte[]]$B,[int]$At) { return [BitConverter]::ToUInt32($B,$At) }
function P0-I64([byte[]]$B,[int]$At) { return [BitConverter]::ToInt64($B,$At) }
function P0-U64([byte[]]$B,[int]$At) { return [BitConverter]::ToUInt64($B,$At) }
function P0-BytesEqual([byte[]]$A,[byte[]]$B) {
    if($null-eq$A -or $null-eq$B -or $A.Length-ne$B.Length){return $false}
    return [Linq.Enumerable]::SequenceEqual[byte]($A,$B)
}
function P0-PageRefusal([string]$Reason) {
    return @{status=$Reason;rows=[object[]]@();dots=[uint32]0;dotCount=0;nonDot=0;logical=[uint64]0}
}
function P0-NameAllowed([string]$Name) {
    if([String]::IsNullOrEmpty($Name) -or $Name.Length-gt120 -or
       $Name[0]-eq[char]32 -or $Name[$Name.Length-1]-eq[char]32 -or
       $Name[$Name.Length-1]-eq[char]46){return $false}
    foreach($ch in $Name.ToCharArray()){
        $k=[int]$ch
        if($k-lt32 -or $k-gt126 -or
           (@(34,42,47,58,60,62,63,92,124) -contains $k)){return $false}
    }
    $dot=$Name.IndexOf([char]46)
    $stem=if($dot-lt0){$Name}else{$Name.Substring(0,$dot)}
    $stem=$stem.TrimEnd([char[]]@([char]32)).ToUpperInvariant()
    if(@('CON','PRN','AUX','NUL','CONIN$','CONOUT$') -ccontains $stem){return $false}
    if($stem.Length-eq4 -and ($stem.StartsWith('COM',[StringComparison]::Ordinal) -or
       $stem.StartsWith('LPT',[StringComparison]::Ordinal)) -and
       [int]$stem[3]-ge49 -and [int]$stem[3]-le57){return $false}
    return $true
}
function P0-AttrAllowed([uint32]$Attrs,[bool]$Directory) {
    if($Attrs-eq0){return $false}
    if($Directory){return (($Attrs-band16)-ne0 -and ($Attrs-band[uint32]0x37)-eq$Attrs)}
    return ($Attrs-eq128 -or (($Attrs-band16)-eq0 -and ($Attrs-band[uint32]0x27)-eq$Attrs))
}
function P0-ExtdPage($Raw,$Parent) {
    # Caller separately establishes exact eligible absolute parent. This pure
    # page decoder never resolves a path, nor treats unused tail as written.
    if($Raw-isnot[byte[]] -or $Raw.Length-ne65536 -or ![BitConverter]::IsLittleEndian){
        return (P0-PageRefusal 'BUFFER_EXTENT')
    }
    if($Parent-isnot[string] -or $Parent.Length-lt3 -or $Parent.Length-gt240 -or
       !$Parent.StartsWith('C:\',[StringComparison]::Ordinal)){return (P0-PageRefusal 'NAME_PATH')}
    foreach($ch in $Parent.ToCharArray()){
        if([int]$ch-lt32 -or [int]$ch-gt126){return (P0-PageRefusal 'NAME_PATH')}
    }
    $prefix=if($Parent.EndsWith('\',[StringComparison]::Ordinal)){$Parent}else{$Parent+'\'}
    $rows=[Collections.Generic.List[object]]::new(682)
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $at=0;$records=0;$dotBits=[uint32]0;$logical=[uint64]0
    while($true){
        if($at-lt0 -or $at-gt(65536-88) -or $records-ge682){
            return (P0-PageRefusal 'NEXT_OFFSET')
        }
        $records++
        $remaining=65536-$at
        $nameBytes=P0-U32 $Raw ($at+60)
        if($nameBytes-lt2 -or $nameBytes-gt240 -or $nameBytes%2-ne0 -or
           $nameBytes-gt($remaining-88)){return (P0-PageRefusal 'NAME_LENGTH')}
        $next=P0-U32 $Raw $at
        $stride=[int](88+$nameBytes)
        if($stride%8-ne0){$stride+=8-($stride%8)}
        if($next-ne0 -and ($next-ne$stride -or $next-gt($remaining-88))){
            return (P0-PageRefusal 'NEXT_OFFSET')
        }
        $ascii=[char[]]::new([int]($nameBytes/2))
        for($i=0;$i-lt$ascii.Length;$i++){
            $lo=$Raw[$at+88+2*$i];$hi=$Raw[$at+89+2*$i]
            if($hi-ne0 -or $lo-lt32 -or $lo-gt126){return (P0-PageRefusal 'NAME_PATH')}
            $ascii[$i]=[char]$lo
        }
        $name=[string]::new($ascii)
        $dot=if(P0-Exact $name '.') {1}elseif(P0-Exact $name '..'){2}else{0}
        if($dot-eq0 -and (!(P0-NameAllowed $name) -or $name.Length-gt(240-$prefix.Length))){
            return (P0-PageRefusal 'NAME_PATH')
        }
        $attrs=P0-U32 $Raw ($at+56);$ea=P0-U32 $Raw ($at+64);$tag=P0-U32 $Raw ($at+68)
        $directory=($attrs-band16)-ne0
        if($ea-ne0 -or $tag-ne0 -or !(P0-AttrAllowed $attrs $directory)){
            return (P0-PageRefusal 'ATTR_TAG')
        }
        $eof=P0-I64 $Raw ($at+40);$allocation=P0-I64 $Raw ($at+48)
        if($eof-lt0 -or $allocation-lt0){return (P0-PageRefusal 'EXTENT')}
        if($dot-ne0){
            if(!$directory){return (P0-PageRefusal 'DOT_SHAPE')}
            if(($dotBits-band[uint32]$dot)-ne0){return (P0-PageRefusal 'DOT_DUPLICATE')}
            $dotBits=$dotBits-bor[uint32]$dot
        }else{
            $id=[byte[]]::new(16);[Array]::Copy($Raw,$at+72,$id,0,16)
            $any=$false;foreach($value in $id){if($value-ne0){$any=$true}}
            if(!$any){return (P0-PageRefusal 'FILE_ID')}
            $idHex=[Convert]::ToHexString($id).ToLowerInvariant()
            if(!$names.Add($name)){return (P0-PageRefusal 'DUPLICATE_NAME')}
            if(!$ids.Add($idHex)){return (P0-PageRefusal 'DUPLICATE_ID')}
            if(!$directory){
                if([uint64]$eof-gt2097152 -or [uint64]$eof-gt(536870912UL-$logical)){
                    return (P0-PageRefusal 'CAP')
                }
                $logical+=[uint64]$eof
            }
            $rows.Add(@{name=$name;path=$prefix+$name;id=$idHex;directory=$directory;
                attributes=$attrs;ea=$ea;tag=$tag;eof=$eof;allocation=$allocation;
                creation=(P0-I64 $Raw ($at+8));write=(P0-I64 $Raw ($at+24));change=(P0-I64 $Raw ($at+32))})
        }
        if($next-eq0){break}
        $at+=[int]$next
    }
    $dots=0;if(($dotBits-band1)-ne0){$dots++};if(($dotBits-band2)-ne0){$dots++}
    return @{status='PASS';rows=[object[]]$rows.ToArray();dots=$dotBits;dotCount=$dots;
        nonDot=$rows.Count;logical=$logical}
}
function P0-Charge($Before,$Amount,$Cap) {
    # Exact integer primitives only, not PowerShell parameter coercion.
    foreach($v in @($Before,$Amount,$Cap)){
        if(($v-isnot[uint64] -and $v-isnot[int64] -and $v-isnot[int32] -and $v-isnot[uint32]) -or $v-lt0){
            return @{status='REFUSE_BEFORE_CHARGE';value=$Before}
        }
    }
    $a=[uint64]$Before;$n=[uint64]$Amount;$c=[uint64]$Cap
    if($a-gt$c -or $n-gt($c-$a)){return @{status='REFUSE_BEFORE_CHARGE';value=$Before}}
    return @{status='ADMIT_CHARGE_ONLY';value=$a+$n}
}
# Internal exact rows only, each produced by a complete admitted P0-ExtdPage.
# Not a validator for externally supplied or partially decoded row objects.
function P0-RowEqual($A,$B) {
    if($null-eq$A -or $null-eq$B){return $false}
    foreach($k in @('name','path','id')){if(!(P0-Exact $A[$k] $B[$k])){return $false}}
    foreach($k in @('directory','attributes','ea','tag','eof','allocation','creation','write','change')){
        if($A[$k].GetType()-ne$B[$k].GetType() -or $A[$k]-ne$B[$k]){return $false}
    }
    return $true
}
