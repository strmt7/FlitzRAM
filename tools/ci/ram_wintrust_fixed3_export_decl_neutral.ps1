param([byte[]]$katRaw,[byte[]]$katRepeat,$katSource)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Original conservative fixed-three PE export declaration metadata only.
# Pure complete byte array; no path lookup, module, loader, trust or tool.
function Export3-Refusal([string]$Status) {
    return [pscustomobject]@{
        status=$Status; functions=[uint32]0; names=[uint32]0; base=[uint32]0
        selected=[object[]]@()
    }
}
function Export3-U16([byte[]]$Bytes,[int]$At) {
    return [uint32](([uint64]$Bytes[$At])+256*([uint64]$Bytes[$At+1]))
}
function Export3-U32([byte[]]$Bytes,[int]$At) {
    return [uint32](([uint64]$Bytes[$At])+256*([uint64]$Bytes[$At+1])+
        65536*([uint64]$Bytes[$At+2])+16777216*([uint64]$Bytes[$At+3]))
}
function Export3-Power2([uint64]$Value) {
    return ($Value-ne0 -and ($Value-band($Value-1))-eq0)
}
function Export3-Round([uint64]$Value,[uint64]$Alignment) {
    return [uint64]($Value+(($Alignment-($Value%$Alignment))%$Alignment))
}
function Export3-Range([uint64]$First,[uint64]$Last) {
    return [pscustomobject]@{First=$First;Last=$Last}
}
function Export3-Overlap($A,$B) {
    return ($A.First-lt$B.Last -and $B.First-lt$A.Last)
}
function Export3-Map([object[]]$Sections,[uint64]$Rva,[uint64]$Extent) {
    if($Extent-eq0){return $null}
    $found=$null
    foreach($s in $Sections) {
        if($Rva-lt$s.First -or $Rva-ge$s.BackedEnd -or
           $Extent-gt($s.BackedEnd-$Rva)){continue}
        if($null-ne$found){return $null}
        $found=[pscustomobject]@{
            Offset=[int]($s.Raw+$Rva-$s.First)
            Available=[int]($s.BackedEnd-$Rva)
            Flags=[uint32]$s.Flags
        }
    }
    return $found
}
function Export3-Name([byte[]]$Bytes,[object[]]$Sections,[uint32]$Rva,[object[]]$Excluded) {
    $mapped=Export3-Map $Sections $Rva 1
    if($null-eq$mapped){return $null}
    $bound=[Math]::Min(128,$mapped.Available)
    for($i=0;$i-lt$bound;$i++){
        $v=$Bytes[$mapped.Offset+$i]
        if($v-eq0){
            if($i-eq0){return $null}
            $range=Export3-Range $mapped.Offset ($mapped.Offset+$i+1)
            foreach($x in $Excluded){if(Export3-Overlap $range $x){return $null}}
            return [pscustomobject]@{
                Range=$range; Text=[Text.Encoding]::ASCII.GetString($Bytes,$mapped.Offset,$i)
            }
        }
        if($v-lt0x20 -or $v-gt0x7e){return $null}
    }
    return $null
}
function Export3-Inspect([byte[]]$Bytes) {
    if($null-eq$Bytes -or $Bytes.Length-lt512 -or $Bytes.Length-gt4194304){return (Export3-Refusal 'extent')}
    if((Export3-U16 $Bytes 0)-ne0x5a4d){return (Export3-Refusal 'dos')}
    $pe=[uint64](Export3-U32 $Bytes 60)
    if($pe-lt64 -or $pe-gt1048576 -or $pe+24-gt$Bytes.Length){return (Export3-Refusal 'dos')}
    if((Export3-U32 $Bytes ([int]$pe))-ne0x4550){return (Export3-Refusal 'pe')}
    $count=[uint32](Export3-U16 $Bytes ([int]($pe+6)))
    $optionalExtent=[uint32](Export3-U16 $Bytes ([int]($pe+20)))
    $characteristics=Export3-U16 $Bytes ([int]($pe+22))
    if((Export3-U16 $Bytes ([int]($pe+4)))-ne0x8664 -or $count-lt1 -or $count-gt32 -or
       ($characteristics-band0x2002)-ne0x2002){return (Export3-Refusal 'coff')}
    $optional=$pe+24
    if($optionalExtent-lt120 -or $optionalExtent-gt4096 -or
       $optional+$optionalExtent-gt$Bytes.Length -or
       (Export3-U16 $Bytes ([int]$optional))-ne0x20b){return (Export3-Refusal 'optional')}
    $dirs=Export3-U32 $Bytes ([int]($optional+108))
    if($dirs-lt1 -or $dirs-gt16 -or 112+8*$dirs-gt$optionalExtent){return (Export3-Refusal 'optional')}
    $sectionAlign=[uint64](Export3-U32 $Bytes ([int]($optional+32)))
    $fileAlign=[uint64](Export3-U32 $Bytes ([int]($optional+36)))
    $imageExtent=[uint64](Export3-U32 $Bytes ([int]($optional+56)))
    $headerExtent=[uint64](Export3-U32 $Bytes ([int]($optional+60)))
    if(-not(Export3-Power2 $fileAlign) -or $fileAlign-lt512 -or $fileAlign-gt65536 -or
       -not(Export3-Power2 $sectionAlign) -or $sectionAlign-lt4096 -or $sectionAlign-gt1048576 -or
       $sectionAlign-lt$fileAlign -or $imageExtent-lt$sectionAlign -or
       $imageExtent%$sectionAlign-ne0 -or $headerExtent-lt$fileAlign -or
       $headerExtent%$fileAlign-ne0){return (Export3-Refusal 'alignment')}
    $table=$optional+$optionalExtent
    if($table+40*$count-gt$headerExtent -or $headerExtent-gt$Bytes.Length -or
       $headerExtent-gt$imageExtent){return (Export3-Refusal 'section_table')}
    $sections=[object[]]::new([int]$count)
    $firstSection=Export3-Round $headerExtent $sectionAlign
    for($i=0;$i-lt$count;$i++){
        $at=[int]($table+40*$i)
        $vsize=[uint64](Export3-U32 $Bytes ($at+8))
        $rva=[uint64](Export3-U32 $Bytes ($at+12))
        $rawSize=[uint64](Export3-U32 $Bytes ($at+16))
        $raw=[uint64](Export3-U32 $Bytes ($at+20))
        if($rawSize-eq0){
            if($raw-ne0){return (Export3-Refusal 'section_raw')}
        }elseif($raw-lt$headerExtent -or $raw%$fileAlign-ne0 -or $rawSize%$fileAlign-ne0 -or
                 $raw+$rawSize-gt$Bytes.Length){return (Export3-Refusal 'section_raw')}
        if($vsize-eq0 -or $rva-lt$firstSection -or $rva%$sectionAlign-ne0){
            return (Export3-Refusal 'section_virtual')
        }
        $mappedEnd=$rva+(Export3-Round ([Math]::Max($vsize,$rawSize)) $sectionAlign)
        if($mappedEnd-gt$imageExtent){return (Export3-Refusal 'section_virtual')}
        $sections[$i]=[pscustomobject]@{
            First=$rva; BackedEnd=$rva+[Math]::Min($vsize,$rawSize); MappedEnd=$mappedEnd
            Raw=$raw; RawSize=$rawSize; Flags=(Export3-U32 $Bytes ($at+36))
        }
    }
    for($i=0;$i-lt$count;$i++){
        for($j=0;$j-lt$i;$j++){
            $a=$sections[$i];$b=$sections[$j]
            if(($a.First-lt$b.MappedEnd -and $b.First-lt$a.MappedEnd) -or
               ($a.RawSize-ne0 -and $b.RawSize-ne0 -and
                $a.Raw-lt($b.Raw+$b.RawSize) -and $b.Raw-lt($a.Raw+$a.RawSize))){
                return (Export3-Refusal 'section_alias')
            }
        }
    }
    $exportRva=[uint64](Export3-U32 $Bytes ([int]($optional+112)))
    $exportExtent=[uint64](Export3-U32 $Bytes ([int]($optional+116)))
    if($exportRva-eq0 -or $exportRva%4-ne0 -or $exportExtent-lt40 -or $exportExtent-gt1048576){
        return (Export3-Refusal 'export_extent')
    }
    $directory=Export3-Map $sections $exportRva $exportExtent
    if($null-eq$directory){return (Export3-Refusal 'export_extent')}
    $at=$directory.Offset;$moduleRva=Export3-U32 $Bytes ($at+12)
    if((Export3-U32 $Bytes $at)-ne0 -or $moduleRva-eq0){return (Export3-Refusal 'export_header')}
    $base=Export3-U32 $Bytes ($at+16);$functions=Export3-U32 $Bytes ($at+20)
    $names=Export3-U32 $Bytes ($at+24)
    if($functions-lt1 -or $functions-gt4096 -or $names-lt3 -or $names-gt4096 -or
       ([uint64]$base)+$functions-1-gt4294967295){return (Export3-Refusal 'counts')}
    $eatRva=Export3-U32 $Bytes ($at+28);$pointersRva=Export3-U32 $Bytes ($at+32)
    $ordinalsRva=Export3-U32 $Bytes ($at+36)
    if($eatRva%4-ne0 -or $pointersRva%4-ne0 -or $ordinalsRva%2-ne0){
        return (Export3-Refusal 'table_extent')
    }
    $eat=Export3-Map $sections $eatRva (4*$functions)
    $pointers=Export3-Map $sections $pointersRva (4*$names)
    $ordinals=Export3-Map $sections $ordinalsRva (2*$names)
    if($null-eq$eat -or $null-eq$pointers -or $null-eq$ordinals){return (Export3-Refusal 'table_extent')}
    $structural=[object[]]@(
        (Export3-Range $at ($at+40))
        (Export3-Range $eat.Offset ($eat.Offset+4*$functions))
        (Export3-Range $pointers.Offset ($pointers.Offset+4*$names))
        (Export3-Range $ordinals.Offset ($ordinals.Offset+2*$names))
    )
    for($i=0;$i-lt4;$i++){
        for($j=0;$j-lt$i;$j++){
            if(Export3-Overlap $structural[$i] $structural[$j]){return (Export3-Refusal 'table_alias')}
        }
    }
    $module=Export3-Name $Bytes $sections $moduleRva $structural
    if($null-eq$module){return (Export3-Refusal 'module_name')}
    $excluded=[object[]]($structural+@($module.Range))
    $fixed=[string[]]@('WinVerifyTrustEx','WTHelperProvDataFromStateData','WTHelperGetProvSignerFromChain')
    $selected=[object[]]::new(3);$prior=$null
    for($i=0;$i-lt$names;$i++){
        $nameRva=Export3-U32 $Bytes ($pointers.Offset+4*$i)
        $name=Export3-Name $Bytes $sections $nameRva $excluded
        if($null-eq$name){return (Export3-Refusal 'name_shape')}
        if($i-ne0 -and [string]::CompareOrdinal($prior,$name.Text)-ge0){return (Export3-Refusal 'name_order')}
        $prior=$name.Text
        $index=Export3-U16 $Bytes ($ordinals.Offset+2*$i)
        if($index-ge$functions){return (Export3-Refusal 'name_ordinal')}
        $target=Export3-U32 $Bytes ($eat.Offset+4*$index)
        if($target-eq0){return (Export3-Refusal 'named_hole')}
        for($j=0;$j-lt3;$j++){
            if([string]::Equals($name.Text,$fixed[$j],[StringComparison]::Ordinal)){
                $selected[$j]=[pscustomobject]@{NameIndex=$i;Index=$index;Rva=$target;Range=$name.Range}
            }
        }
    }
    for($i=0;$i-lt3;$i++){if($null-eq$selected[$i]){return (Export3-Refusal 'missing')}}
    $exportEnd=$exportRva+$exportExtent
    foreach($item in $selected){
        if($item.Rva-ge$exportRva -and $item.Rva-lt$exportEnd){return (Export3-Refusal 'selected_forwarder')}
        $mapped=Export3-Map $sections $item.Rva 1
        if($null-eq$mapped -or ($mapped.Flags-band0x20000020)-ne0x20000020){
            return (Export3-Refusal 'selected_target')
        }
    }
    for($i=0;$i-lt3;$i++){
        for($j=0;$j-lt$i;$j++){
            if($selected[$i].Index-eq$selected[$j].Index -or $selected[$i].Rva-eq$selected[$j].Rva){
                return (Export3-Refusal 'selected_alias')
            }
        }
    }
    foreach($item in $selected){
        $rvaCount=0;$ordinalCount=0
        for($i=0;$i-lt$functions;$i++){
            if((Export3-U32 $Bytes ($eat.Offset+4*$i))-eq$item.Rva){$rvaCount++}
        }
        if($rvaCount-ne1){return (Export3-Refusal 'selected_alias')}
        for($i=0;$i-lt$names;$i++){
            if((Export3-U16 $Bytes ($ordinals.Offset+2*$i))-eq$item.Index){$ordinalCount++}
        }
        if($ordinalCount-ne1){return (Export3-Refusal 'selected_alias')}
    }
    for($i=0;$i-lt$names;$i++){
        $name=Export3-Name $Bytes $sections (Export3-U32 $Bytes ($pointers.Offset+4*$i)) $excluded
        if($null-eq$name){return (Export3-Refusal 'name_shape')}
        foreach($item in $selected){
            if($item.NameIndex-ne$i -and (Export3-Overlap $item.Range $name.Range)){
                return (Export3-Refusal 'selected_name_alias')
            }
        }
    }
    $result=[object[]]::new(3)
    for($i=0;$i-lt3;$i++){
        $item=$selected[$i]
        $result[$i]=[pscustomobject]@{index=[uint32]$item.Index;ordinal=[uint32]([uint64]$base+$item.Index);rva=[uint32]$item.Rva}
    }
    return [pscustomobject]@{
        status='ok';functions=[uint32]$functions;names=[uint32]$names;base=[uint32]$base;selected=$result
    }
}

# Independent invented fixture transport: exact fixed preregistration only.
function Export3-KatNeed([bool]$Ok,[string]$Point,[int]$Ordinal) {
    if(-not$Ok){throw ('EXPORT3_KAT_HOLD '+$Point+' '+$Ordinal)}
}
function Export3-KatHash([byte[]]$Bytes) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Export3-KatIdentity([byte[]]$Bytes) {
    $prefix=[Text.Encoding]::ASCII.GetBytes('blob '+$Bytes.Length.ToString([Globalization.CultureInfo]::InvariantCulture)+[char]0)
    $frame=[byte[]]::new($prefix.Length+$Bytes.Length)
    [Array]::Copy($prefix,0,$frame,0,$prefix.Length)
    [Array]::Copy($Bytes,0,$frame,$prefix.Length,$Bytes.Length)
    return [pscustomobject]@{
        bytes=$Bytes.Length
        sha256=(Export3-KatHash $Bytes)
        gitSha1=[Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($frame)).ToLowerInvariant()
        gitSha256=(Export3-KatHash $frame)
    }
}
function Export3-KatTree([System.Text.Json.JsonElement]$Node,$Budget,[int]$Depth) {
    $Budget.Nodes++
    Export3-KatNeed ($Depth-le16 -and $Budget.Nodes-le12000) 'json-bound' -1
    if($Node.ValueKind-eq[System.Text.Json.JsonValueKind]::Object){
        $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($prop in $Node.EnumerateObject()){
            Export3-KatNeed ($keys.Add($prop.Name)) 'json-duplicate' -1
            Export3-KatTree $prop.Value $Budget ($Depth+1)
        }
    }elseif($Node.ValueKind-eq[System.Text.Json.JsonValueKind]::Array){
        foreach($item in $Node.EnumerateArray()){Export3-KatTree $item $Budget ($Depth+1)}
    }
}
function Export3-KatField([System.Text.Json.JsonElement]$Node,[string]$Key,[bool]$Required=$true) {
    foreach($prop in $Node.EnumerateObject()){
        if([string]::Equals($prop.Name,$Key,[StringComparison]::Ordinal)){return $prop.Value}
    }
    Export3-KatNeed (-not$Required) 'json-field' -1
    return $null
}
function Export3-KatUInt([System.Text.Json.JsonElement]$Node,[string]$Key) {
    return (Export3-KatField $Node $Key).GetUInt32()
}
function Export3-KatString([System.Text.Json.JsonElement]$Node,[string]$Key) {
    return (Export3-KatField $Node $Key).GetString()
}
function Export3-KatWrite([byte[]]$Bytes,[int]$At,[int]$Width,[uint32]$Value) {
    Export3-KatNeed ($Width-in@(1,2,4) -and $At-ge0 -and $At+$Width-le$Bytes.Length) 'fixture-write' -1
    for($i=0;$i-lt$Width;$i++){$Bytes[$At+$i]=[byte](($Value-shr(8*$i))-band255)}
}
function Export3-KatName([byte[]]$Bytes,[int]$At,[string]$Name) {
    Export3-KatNeed ($At-ge0 -and $At+$Name.Length-lt$Bytes.Length -and $Name.Length-le127) 'fixture-name' -1
    for($i=0;$i-lt$Name.Length;$i++){
        $v=[int][char]$Name[$i]
        Export3-KatNeed ($v-ge0x20 -and $v-le0x7e) 'fixture-ascii' -1
        $Bytes[$At+$i]=[byte]$v
    }
    $Bytes[$At+$Name.Length]=0
}
function Export3-KatBuild([System.Text.Json.JsonElement]$Spec) {
    $b=[byte[]]::new(3584)
    Export3-KatWrite $b 0 2 0x5a4d
    Export3-KatWrite $b 60 4 128
    Export3-KatWrite $b 128 4 0x4550
    Export3-KatWrite $b 132 2 0x8664
    Export3-KatWrite $b 134 2 3
    Export3-KatWrite $b 148 2 240
    Export3-KatWrite $b 150 2 0x2002
    Export3-KatWrite $b 152 2 0x20b
    Export3-KatWrite $b 184 4 4096
    Export3-KatWrite $b 188 4 512
    Export3-KatWrite $b 208 4 16384
    Export3-KatWrite $b 212 4 512
    Export3-KatWrite $b 260 4 16
    Export3-KatWrite $b 264 4 0x2040
    $dirSize=Export3-KatField $Spec 'dirSize' $false
    $directoryExtent=if($null-eq$dirSize){[uint32]0x700}else{$dirSize.GetUInt32()}
    Export3-KatWrite $b 268 4 $directoryExtent
    $sections=[object[]]@(
        [pscustomobject]@{Name='.text';VSize=384;Rva=4096;RawSize=512;Raw=512;Flags=0x60000020}
        [pscustomobject]@{Name='.rdata';VSize=2048;Rva=8192;RawSize=2048;Raw=1024;Flags=0x40000040}
        [pscustomobject]@{Name='.data';VSize=512;Rva=12288;RawSize=512;Raw=3072;Flags=[uint32]3221225536}
    )
    for($i=0;$i-lt3;$i++){
        $s=$sections[$i];$at=392+40*$i
        Export3-KatName $b $at $s.Name
        Export3-KatWrite $b ($at+8) 4 $s.VSize
        Export3-KatWrite $b ($at+12) 4 $s.Rva
        Export3-KatWrite $b ($at+16) 4 $s.RawSize
        Export3-KatWrite $b ($at+20) 4 $s.Raw
        Export3-KatWrite $b ($at+36) 4 $s.Flags
    }
    $functionSpec=Export3-KatField $Spec 'functions' $false
    $functions=[uint32[]]@(0x1010,0x1020,0x1030,0x1040,0x1050)
    if($null-ne$functionSpec){
        Export3-KatNeed ($functionSpec.GetArrayLength()-le8) 'fixture-functions' -1
        $functions=[uint32[]]::new($functionSpec.GetArrayLength());$i=0
        foreach($x in $functionSpec.EnumerateArray()){$functions[$i]=$x.GetUInt32();$i++}
    }
    $nameSpec=Export3-KatField $Spec 'names' $false
    $names=@(
        [pscustomobject]@{Text='Alpha';Index=[uint32]3;Alias=[uint32]0}
        [pscustomobject]@{Text='WTHelperGetProvSignerFromChain';Index=[uint32]2;Alias=[uint32]0}
        [pscustomobject]@{Text='WTHelperProvDataFromStateData';Index=[uint32]0;Alias=[uint32]0}
        [pscustomobject]@{Text='WinVerifyTrustEx';Index=[uint32]1;Alias=[uint32]0}
        [pscustomobject]@{Text='Zeta';Index=[uint32]4;Alias=[uint32]0}
    )
    if($null-ne$nameSpec){
        Export3-KatNeed ($nameSpec.GetArrayLength()-le8) 'fixture-names' -1
        $names=[object[]]::new($nameSpec.GetArrayLength());$i=0
        foreach($entry in $nameSpec.EnumerateArray()){
            $n=$entry.GetArrayLength()
            Export3-KatNeed ($n-eq2 -or $n-eq3) 'fixture-name-row' -1
            $items=@($entry.EnumerateArray())
            $alias=if($n-eq3){$items[2].GetUInt32()}else{[uint32]0}
            $names[$i]=[pscustomobject]@{Text=$items[0].GetString();Index=$items[1].GetUInt32();Alias=$alias}
            $i++
        }
    }
    $baseSpec=Export3-KatField $Spec 'base' $false
    $base=if($null-eq$baseSpec){[uint32]1}else{$baseSpec.GetUInt32()}
    Export3-KatWrite $b 1100 4 0x2080
    Export3-KatWrite $b 1104 4 $base
    Export3-KatWrite $b 1108 4 $functions.Length
    Export3-KatWrite $b 1112 4 $names.Length
    Export3-KatWrite $b 1116 4 0x20a0
    Export3-KatWrite $b 1120 4 0x20e0
    Export3-KatWrite $b 1124 4 0x2120
    Export3-KatName $b 1152 'Fixture.dll'
    for($i=0;$i-lt$functions.Length;$i++){Export3-KatWrite $b (1184+4*$i) 4 $functions[$i]}
    for($i=0;$i-lt$names.Length;$i++){
        $n=$names[$i];$rva=if($n.Alias-eq0){0x2180+128*$i}else{$n.Alias}
        Export3-KatWrite $b (1248+4*$i) 4 $rva
        Export3-KatWrite $b (1312+2*$i) 2 $n.Index
        if($n.Alias-eq0){Export3-KatName $b (1408+128*$i) $n.Text}
    }
    $patches=Export3-KatField $Spec 'patch' $false
    if($null-ne$patches){
        Export3-KatNeed ($patches.GetArrayLength()-le8) 'fixture-patch-count' -1
        foreach($patch in $patches.EnumerateArray()){
            $items=@($patch.EnumerateArray());Export3-KatNeed ($items.Length-eq3) 'fixture-patch-row' -1
            $at=$items[0].GetInt32()
            if($items[1].ValueKind-eq[System.Text.Json.JsonValueKind]::String){
                Export3-KatNeed ([string]::Equals($items[1].GetString(),'fill',[StringComparison]::Ordinal)) 'fixture-fill-kind' -1
                $pair=@($items[2].EnumerateArray());Export3-KatNeed ($pair.Length-eq2) 'fixture-fill-row' -1
                $n=$pair[0].GetInt32();$v=$pair[1].GetUInt32()
                Export3-KatNeed ($at-ge0 -and $n-ge0 -and $at+$n-le$b.Length -and $v-le255) 'fixture-fill-extent' -1
                for($i=0;$i-lt$n;$i++){$b[$at+$i]=[byte]$v}
            }else{
                Export3-KatWrite $b $at $items[1].GetInt32() $items[2].GetUInt32()
            }
        }
    }
    $takeSpec=Export3-KatField $Spec 'take' $false
    if($null-ne$takeSpec){
        $take=$takeSpec.GetInt32()
        Export3-KatNeed ($take-ge0 -and $take-le$b.Length) 'fixture-take' -1
        $small=[byte[]]::new($take);[Array]::Copy($b,0,$small,0,$take)
        return ,$small
    }
    return ,$b
}
function Export3-KatCheckResult($Actual,[System.Text.Json.JsonElement]$Expected,[int]$Ordinal) {
    Export3-KatNeed ([string]::Equals([string]$Actual.status,(Export3-KatString $Expected 'status'),[StringComparison]::Ordinal)) 'result-status' $Ordinal
    Export3-KatNeed ($Actual.functions-eq(Export3-KatUInt $Expected 'functions') -and
        $Actual.names-eq(Export3-KatUInt $Expected 'names') -and
        $Actual.base-eq(Export3-KatUInt $Expected 'base')) 'result-count' $Ordinal
    $selection=Export3-KatField $Expected 'selected'
    Export3-KatNeed ($Actual.selected.Length-eq$selection.GetArrayLength()) 'result-selection' $Ordinal
    $i=0
    foreach($row in $selection.EnumerateArray()){
        $actualRow=$Actual.selected[$i]
        Export3-KatNeed ($actualRow.index-eq(Export3-KatUInt $row 'index') -and
            $actualRow.ordinal-eq(Export3-KatUInt $row 'ordinal') -and
            $actualRow.rva-eq(Export3-KatUInt $row 'rva')) 'result-role' $Ordinal
        $i++
    }
}
# Source bytes are already exact held fixed-role arrays supplied by outer transport.
# The caller retains the auxiliary graph on any uncertain document retirement.
Export3-KatNeed ($null-ne$katSource -and $null-eq$katSource.Document -and
    -not$katSource.DocumentReserved -and -not$katSource.DocumentUnknown -and -not$katSource.DocumentRetired) 'aux-initial' -1
Export3-KatNeed ($null-ne$katRaw -and $null-ne$katRepeat -and
    $katRaw.Length-eq42040 -and $katRepeat.Length-eq42040) 'source-extent' -1
for($i=0;$i-lt$katRaw.Length;$i++){
    Export3-KatNeed ($katRaw[$i]-eq$katRepeat[$i]) 'source-repeat' -1
}
Export3-KatNeed ([string]::Equals((Export3-KatHash $katRaw),'d9bfec020666fac99fc6fc3d830840e723cd85ddd0cbd81aa59c4ac03012bd9b',[StringComparison]::Ordinal) -and
    [string]::Equals((Export3-KatHash $katRepeat),'d9bfec020666fac99fc6fc3d830840e723cd85ddd0cbd81aa59c4ac03012bd9b',[StringComparison]::Ordinal)) 'source-identity' -1
$katCount=0;$katAccept=0;$katRefuse=0;$katBytes=0;$katObserved=0
try{
    $options=[System.Text.Json.JsonDocumentOptions]::new()
    $options.AllowTrailingCommas=$false;$options.CommentHandling=[System.Text.Json.JsonCommentHandling]::Disallow;$options.MaxDepth=16
    $katSource.DocumentReserved=$true
    $katSource.Document=[System.Text.Json.JsonDocument]::Parse([System.ReadOnlyMemory[byte]]::new($katRaw),$options)
    Export3-KatNeed ($null-ne$katSource.Document) 'aux-acquire' -1
    $katSource.DocumentReserved=$false
    $root=$katSource.Document.RootElement;$budget=[pscustomobject]@{Nodes=0}
    Export3-KatTree $root $budget 0
    $fixed=Export3-KatField $root 'fixedNames'
    $expectedNames=[string[]]@('WinVerifyTrustEx','WTHelperProvDataFromStateData','WTHelperGetProvSignerFromChain')
    Export3-KatNeed ($fixed.GetArrayLength()-eq3) 'fixed-count' -1
    $i=0;foreach($n in $fixed.EnumerateArray()){
        Export3-KatNeed ([string]::Equals($n.GetString(),$expectedNames[$i],[StringComparison]::Ordinal)) 'fixed-name' -1
        $i++
    }
    $rows=Export3-KatField $root 'rows'
    Export3-KatNeed ($rows.GetArrayLength()-eq100) 'fixture-count' -1
    foreach($row in $rows.EnumerateArray()){
        $fixture=Export3-KatBuild (Export3-KatField $row 'spec')
        $identity=Export3-KatIdentity $fixture;$expectedPin=Export3-KatField $row 'identity'
        Export3-KatNeed ($identity.bytes-eq(Export3-KatUInt $expectedPin 'bytes') -and
            [string]::Equals($identity.sha256,(Export3-KatString $expectedPin 'sha256'),[StringComparison]::Ordinal) -and
            [string]::Equals($identity.gitSha1,(Export3-KatString $expectedPin 'gitSha1'),[StringComparison]::Ordinal) -and
            [string]::Equals($identity.gitSha256,(Export3-KatString $expectedPin 'gitSha256'),[StringComparison]::Ordinal)) 'fixture-pin' $katCount
        $expected=Export3-KatField $row 'result'
        $first=Export3-Inspect $fixture;$second=Export3-Inspect $fixture
        Export3-KatCheckResult $first $expected $katCount
        Export3-KatCheckResult $second $expected $katCount
        $katObserved+=2;$katBytes+=$fixture.Length
        if([string]::Equals($first.status,'ok',[StringComparison]::Ordinal)){$katAccept++}else{$katRefuse++}
        $katCount++
    }
    Export3-KatNeed ($katCount-eq100 -and $katAccept-eq13 -and $katRefuse-eq87 -and
        $katBytes-eq355327 -and $katObserved-eq200) 'summary' -1
}finally{
    if(-not$katSource.DocumentReserved -and -not$katSource.DocumentUnknown -and $null-ne$katSource.Document){
        try{$katSource.Document.Dispose();$katSource.DocumentRetired=$true;$katSource.Document=$null}
        catch{$katSource.DocumentUnknown=$true;throw 'EXPORT3_KAT_DOCUMENT_RETIRE_UNKNOWN'}
    }
}
Export3-KatNeed (-not$katSource.DocumentUnknown -and -not$katSource.DocumentReserved -and
    $katSource.DocumentRetired -and $null-eq$katSource.Document) 'document-retire' -1
[Console]::WriteLine('WINTRUST_EXPORT_FIXED3_PS_NEUTRAL cases=100 accept=13 refuse=87 observations=200 fixture_bytes=355327 source_repeat=YES known_retire=YES stock=NO loader=NO trust=NO device=NO')
return [int]0
