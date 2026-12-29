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
