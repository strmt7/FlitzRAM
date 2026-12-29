param([byte[]]$Primary,[byte[]]$Supplement,[byte[]]$Virtual,[byte[]]$PrimaryAgain,[byte[]]$SupplementAgain,[byte[]]$VirtualAgain)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function FP-Need([bool]$condition){if(!$condition){throw [InvalidOperationException]::new('FL11_PE_KAT')}}
function FP-Hash([byte[]]$b){return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()}
function FP-Same([string]$a,[string]$b){return [String]::Equals($a,$b,[StringComparison]::Ordinal)}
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
# Original fixed two loader bootstrap PE declaration, using the existing
# immutable original Export3 checked geometry functions in the held closure.
# No file lookup, module loading, GetExport, trust, arbitrary symbol or path.
function FL11-PeRefusal([string]$Status) {
    return [pscustomobject]@{
        status=$Status; image=[uint64]0; functions=[uint32]0
        names=[uint32]0; base=[uint32]0; selected=[object[]]@()
    }
}
function FL11-PeInspect([byte[]]$Bytes,[int]$Role) {
    if($Role-lt0 -or $Role-gt5){return (FL11-PeRefusal 'role')}
    $cap=@(8388608,8388608,4194304,8388608,4194304,4194304)[$Role]
    [string[]]$fixed=@()
    switch($Role){
        0{$fixed=@('CreateDXGIFactory1')}
        1{$fixed=@('D3D12CreateDevice')}
        2{$fixed=@('LoadLibraryExW','FreeLibrary')}
        3{$fixed=@('LoadLibraryExW','FreeLibrary')}
        4{$fixed=@('WinVerifyTrustEx','WTHelperProvDataFromStateData','WTHelperGetProvSignerFromChain')}
        5{$fixed=@('CertVerifyCertificateChainPolicy')}
    }
    if($null-eq$Bytes -or $Bytes.Length-lt512 -or $Bytes.Length-gt$cap){return (FL11-PeRefusal 'extent')}
    if((Export3-U16 $Bytes 0)-ne0x5a4d){return (FL11-PeRefusal 'dos')}
    $pe=[uint64](Export3-U32 $Bytes 60)
    if($pe-lt64 -or $pe-gt1048576 -or $pe+24-gt$Bytes.Length){return (FL11-PeRefusal 'dos')}
    if((Export3-U32 $Bytes ([int]$pe))-ne0x4550){return (FL11-PeRefusal 'pe')}
    $count=[uint32](Export3-U16 $Bytes ([int]($pe+6)))
    $optionalExtent=[uint32](Export3-U16 $Bytes ([int]($pe+20)))
    $characteristics=Export3-U16 $Bytes ([int]($pe+22))
    if((Export3-U16 $Bytes ([int]($pe+4)))-ne0x8664 -or $count-lt1 -or $count-gt32 -or
       ($characteristics-band0x2002)-ne0x2002){return (FL11-PeRefusal 'coff')}
    $optional=$pe+24
    if($optionalExtent-lt120 -or $optionalExtent-gt4096 -or
       $optional+$optionalExtent-gt$Bytes.Length -or
       (Export3-U16 $Bytes ([int]$optional))-ne0x20b){return (FL11-PeRefusal 'optional')}
    $dirs=Export3-U32 $Bytes ([int]($optional+108))
    if($dirs-lt1 -or $dirs-gt16 -or 112+8*$dirs-gt$optionalExtent){return (FL11-PeRefusal 'optional')}
    $sectionAlign=[uint64](Export3-U32 $Bytes ([int]($optional+32)))
    $fileAlign=[uint64](Export3-U32 $Bytes ([int]($optional+36)))
    $imageExtent=[uint64](Export3-U32 $Bytes ([int]($optional+56)))
    # Static experimental image admission only: 64 MiB per exact leaf,
    # at most 384 MiB across six. Not a mapping/RSS or dependency promise.
    if($imageExtent-gt67108864){return (FL11-PeRefusal 'image_cap')}
    $headerExtent=[uint64](Export3-U32 $Bytes ([int]($optional+60)))
    if(-not(Export3-Power2 $fileAlign) -or $fileAlign-lt512 -or $fileAlign-gt65536 -or
       -not(Export3-Power2 $sectionAlign) -or $sectionAlign-lt4096 -or $sectionAlign-gt1048576 -or
       $sectionAlign-lt$fileAlign -or $imageExtent-lt$sectionAlign -or
       $imageExtent%$sectionAlign-ne0 -or $headerExtent-lt$fileAlign -or
       $headerExtent%$fileAlign-ne0){return (FL11-PeRefusal 'alignment')}
    $table=$optional+$optionalExtent
    if($table+40*$count-gt$headerExtent -or $headerExtent-gt$Bytes.Length -or
       $headerExtent-gt$imageExtent){return (FL11-PeRefusal 'section_table')}
    $sections=[object[]]::new([int]$count)
    $firstSection=Export3-Round $headerExtent $sectionAlign
    for($i=0;$i-lt$count;$i++){
        $at=[int]($table+40*$i)
        $vsize=[uint64](Export3-U32 $Bytes ($at+8))
        $rva=[uint64](Export3-U32 $Bytes ($at+12))
        $rawSize=[uint64](Export3-U32 $Bytes ($at+16))
        $raw=[uint64](Export3-U32 $Bytes ($at+20))
        if($rawSize-eq0){
            if($raw-ne0){return (FL11-PeRefusal 'section_raw')}
        }elseif($raw-lt$headerExtent -or $raw%$fileAlign-ne0 -or $rawSize%$fileAlign-ne0 -or
                 $raw+$rawSize-gt$Bytes.Length){return (FL11-PeRefusal 'section_raw')}
        if($vsize-eq0 -or $rva-lt$firstSection -or $rva%$sectionAlign-ne0){
            return (FL11-PeRefusal 'section_virtual')
        }
        $mappedEnd=$rva+(Export3-Round ([Math]::Max($vsize,$rawSize)) $sectionAlign)
        if($mappedEnd-gt$imageExtent){return (FL11-PeRefusal 'section_virtual')}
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
                return (FL11-PeRefusal 'section_alias')
            }
        }
    }
    # Security directory uses the FILE offset, never RVA. In this selected
    # embedded profile, each complete finalized WIN_CERTIFICATE record is
    # 8-byte aligned, nonempty PKCS SignedData revision2 metadata only.
    # No ASN.1 interpretation, signature, chain or trust claim here.
    $certCount=[uint32]0
    $certAt=[uint64]0;$certSize=[uint64]0
    if($dirs-ge5){
        $certAt=[uint64](Export3-U32 $Bytes ([int]($optional+144)))
        $certSize=[uint64](Export3-U32 $Bytes ([int]($optional+148)))
    }
    if($certAt-eq0 -and $certSize-eq0){
        if($Role-lt2){return (FL11-PeRefusal 'cert_required')}
    }else{
        if($certAt-lt$headerExtent -or $certAt%8-ne0 -or $certSize-lt16 -or
           $certSize%8-ne0 -or $certAt-gt$Bytes.Length -or
           $certSize-gt($Bytes.Length-$certAt)){return (FL11-PeRefusal 'cert_extent')}
        $certEnd=$certAt+$certSize
        foreach($section in $sections){
            if($section.RawSize-ne0 -and $certAt-lt($section.Raw+$section.RawSize) -and
               $section.Raw-lt$certEnd){return (FL11-PeRefusal 'cert_alias')}
        }
        $cursor=$certAt
        while($cursor-lt$certEnd){
            if($certCount-ge16 -or $certEnd-$cursor-lt8){return (FL11-PeRefusal 'cert_record')}
            $length=[uint64](Export3-U32 $Bytes ([int]$cursor))
            if($length-lt16 -or $length%8-ne0 -or $length-gt($certEnd-$cursor) -or
               (Export3-U16 $Bytes ([int]($cursor+4)))-ne0x0200 -or
               (Export3-U16 $Bytes ([int]($cursor+6)))-ne2){return (FL11-PeRefusal 'cert_record')}
            $cursor+=$length;$certCount++
        }
        if($cursor-ne$certEnd -or $certCount-eq0){return (FL11-PeRefusal 'cert_record')}
    }
    $exportRva=[uint64](Export3-U32 $Bytes ([int]($optional+112)))
    $exportExtent=[uint64](Export3-U32 $Bytes ([int]($optional+116)))
    if($exportRva-eq0 -or $exportRva%4-ne0 -or $exportExtent-lt40 -or $exportExtent-gt1048576){
        return (FL11-PeRefusal 'export_extent')
    }
    $directory=Export3-Map $sections $exportRva $exportExtent
    if($null-eq$directory){return (FL11-PeRefusal 'export_extent')}
    $at=$directory.Offset;$moduleRva=Export3-U32 $Bytes ($at+12)
    if((Export3-U32 $Bytes $at)-ne0 -or $moduleRva-eq0){return (FL11-PeRefusal 'export_header')}
    $base=Export3-U32 $Bytes ($at+16);$functions=Export3-U32 $Bytes ($at+20)
    $names=Export3-U32 $Bytes ($at+24)
    if($functions-lt1 -or $functions-gt4096 -or $names-lt$fixed.Length -or $names-gt4096 -or
       ([uint64]$base)+$functions-1-gt4294967295){return (FL11-PeRefusal 'counts')}
    $eatRva=Export3-U32 $Bytes ($at+28);$pointersRva=Export3-U32 $Bytes ($at+32)
    $ordinalsRva=Export3-U32 $Bytes ($at+36)
    if($eatRva%4-ne0 -or $pointersRva%4-ne0 -or $ordinalsRva%2-ne0){
        return (FL11-PeRefusal 'table_extent')
    }
    $eat=Export3-Map $sections $eatRva (4*$functions)
    $pointers=Export3-Map $sections $pointersRva (4*$names)
    $ordinals=Export3-Map $sections $ordinalsRva (2*$names)
    if($null-eq$eat -or $null-eq$pointers -or $null-eq$ordinals){return (FL11-PeRefusal 'table_extent')}
    $structural=[object[]]@(
        (Export3-Range $at ($at+40))
        (Export3-Range $eat.Offset ($eat.Offset+4*$functions))
        (Export3-Range $pointers.Offset ($pointers.Offset+4*$names))
        (Export3-Range $ordinals.Offset ($ordinals.Offset+2*$names))
    )
    for($i=0;$i-lt4;$i++){
        for($j=0;$j-lt$i;$j++){
            if(Export3-Overlap $structural[$i] $structural[$j]){return (FL11-PeRefusal 'table_alias')}
        }
    }
    $module=Export3-Name $Bytes $sections $moduleRva $structural
    if($null-eq$module){return (FL11-PeRefusal 'module_name')}
    $moduleName=@('dxgi.dll','d3d12.dll','kernel32.dll','kernelbase.dll','wintrust.dll','crypt32.dll')[$Role]
    if(-not[string]::Equals($module.Text,$moduleName,[StringComparison]::OrdinalIgnoreCase)){
        return (FL11-PeRefusal 'module_role')
    }
    $excluded=[object[]]($structural+@($module.Range))
    $selected=[object[]]::new($fixed.Length);$prior=$null
    for($i=0;$i-lt$names;$i++){
        $nameRva=Export3-U32 $Bytes ($pointers.Offset+4*$i)
        $name=Export3-Name $Bytes $sections $nameRva $excluded
        if($null-eq$name){return (FL11-PeRefusal 'name_shape')}
        if($i-ne0 -and [string]::CompareOrdinal($prior,$name.Text)-ge0){return (FL11-PeRefusal 'name_order')}
        $prior=$name.Text
        $index=Export3-U16 $Bytes ($ordinals.Offset+2*$i)
        if($index-ge$functions){return (FL11-PeRefusal 'name_ordinal')}
        $target=Export3-U32 $Bytes ($eat.Offset+4*$index)
        if($target-eq0){return (FL11-PeRefusal 'named_hole')}
        for($j=0;$j-lt$fixed.Length;$j++){
            if([string]::Equals($name.Text,$fixed[$j],[StringComparison]::Ordinal)){
                $selected[$j]=[pscustomobject]@{
                    NameIndex=$i;Index=$index;Rva=$target;Range=$name.Range
                    Forward=$false;ForwardRange=$null;Ordinal=$j
                }
            }
        }
    }
    for($i=0;$i-lt$fixed.Length;$i++){if($null-eq$selected[$i]){return (FL11-PeRefusal 'missing')}}
    $exportEnd=$exportRva+$exportExtent
    $forwardRanges=[Collections.Generic.List[object]]::new($fixed.Length)
    foreach($item in $selected){
        if($item.Rva-ge$exportRva -and $item.Rva-lt$exportEnd){
            # Only the bootstrap role may declare the same fixed export in
            # the separately held exact KernelBase role. Never resolve a
            # discovered DLL or symbol string, and never recurse.
            if($Role-ne2){return (FL11-PeRefusal 'selected_forwarder')}
            $forwardName=Export3-Name $Bytes $sections $item.Rva $excluded
            if($null-eq$forwardName -or
                $forwardName.Range.Last-$forwardName.Range.First-gt$exportEnd-$item.Rva){
                return (FL11-PeRefusal 'forward_extent')
            }
            $dot=$forwardName.Text.IndexOf('.')
            if($dot-le0 -or $dot-ne$forwardName.Text.LastIndexOf('.')){
                return (FL11-PeRefusal 'forward_name')
            }
            $forwardModule=$forwardName.Text.Substring(0,$dot)
            $forwardSymbol=$forwardName.Text.Substring($dot+1)
            if(-not[string]::Equals($forwardModule,'KERNELBASE',[StringComparison]::OrdinalIgnoreCase) -or
                -not[string]::Equals($forwardSymbol,$fixed[$item.Ordinal],[StringComparison]::Ordinal)){
                return (FL11-PeRefusal 'forward_name')
            }
            foreach($range in $forwardRanges){
                if(Export3-Overlap $range $forwardName.Range){return (FL11-PeRefusal 'forward_alias')}
            }
            $forwardRanges.Add($forwardName.Range)
            $item.Forward=$true;$item.ForwardRange=$forwardName.Range
        }else{
            $mapped=Export3-Map $sections $item.Rva 1
            if($null-eq$mapped -or ($mapped.Flags-band0x20000020)-ne0x20000020 -or
               ($mapped.Flags-band0x80000000L)-ne0){
                return (FL11-PeRefusal 'selected_target')
            }
        }
    }
    for($i=0;$i-lt$fixed.Length;$i++){
        for($j=0;$j-lt$i;$j++){
            if($selected[$i].Index-eq$selected[$j].Index -or $selected[$i].Rva-eq$selected[$j].Rva){
                return (FL11-PeRefusal 'selected_alias')
            }
        }
    }
    foreach($item in $selected){
        $rvaCount=0;$ordinalCount=0
        for($i=0;$i-lt$functions;$i++){
            if((Export3-U32 $Bytes ($eat.Offset+4*$i))-eq$item.Rva){$rvaCount++}
        }
        if($rvaCount-ne1){return (FL11-PeRefusal 'selected_alias')}
        for($i=0;$i-lt$names;$i++){
            if((Export3-U16 $Bytes ($ordinals.Offset+2*$i))-eq$item.Index){$ordinalCount++}
        }
        if($ordinalCount-ne1){return (FL11-PeRefusal 'selected_alias')}
    }
    for($i=0;$i-lt$names;$i++){
        $name=Export3-Name $Bytes $sections (Export3-U32 $Bytes ($pointers.Offset+4*$i)) $excluded
        if($null-eq$name){return (FL11-PeRefusal 'name_shape')}
        foreach($item in $selected){
            if($item.NameIndex-ne$i -and (Export3-Overlap $item.Range $name.Range)){
                return (FL11-PeRefusal 'selected_name_alias')
            }
            if($item.Forward -and (Export3-Overlap $item.ForwardRange $name.Range)){
                return (FL11-PeRefusal 'forward_alias')
            }
        }
    }
    $result=[object[]]::new($fixed.Length)
    for($i=0;$i-lt$fixed.Length;$i++){
        $item=$selected[$i]
        $result[$i]=[pscustomobject]@{
            name=$fixed[$i];index=[uint32]$item.Index;ordinal=[uint32]([uint64]$base+$item.Index)
            rva=[uint32]$item.Rva;forward=[bool]$item.Forward
        }
    }
    return [pscustomobject]@{
        status='ok';image=[uint64]$imageExtent;functions=[uint32]$functions
        names=[uint32]$names;base=[uint32]$base;selected=$result;certCount=$certCount
        sections=$sections
    }
}

$utf=[Text.UTF8Encoding]::new($false,$true)
FP-Need ([Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($Primary,$PrimaryAgain) -and
    [Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($Supplement,$SupplementAgain) -and
    [Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($Virtual,$VirtualAgain))
$a=ConvertFrom-Json -InputObject ($utf.GetString($Primary)) -AsHashtable
$b=ConvertFrom-Json -InputObject ($utf.GetString($Supplement)) -AsHashtable
$c=ConvertFrom-Json -InputObject ($utf.GetString($Virtual)) -AsHashtable
FP-Need ($a.bases.Count-eq7 -and $a.cases.Count-eq25 -and $b.cases.Count-eq3 -and $c.cases.Count-eq3 -and
    $c.cap-eq67108864 -and $c.sixCap-eq402653184)
$cases=@($a.cases)+@($b.cases)+@($c.cases)
$good=0;$bad=0;$bytes=[uint64]0;$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$ordinal=0
foreach($case in $cases){
    if($ordinal-eq28){FP-Need ($good-eq8 -and $bad-eq20 -and $bytes-eq57704)}
    $ordinal++
    FP-Need ($seen.Add([string]$case.id) -and $case.base-ge0 -and $case.base-lt7)
    $base=$a.bases[[int]$case.base];$raw=[Convert]::FromHexString($base.hex)
    FP-Need ($raw.Length-eq$base.pins[0] -and (FP-Same (FP-Hash $raw) $base.pins[1]))
    foreach($patch in $case.patches){
        $old=[Convert]::FromHexString($patch.old);$new=[Convert]::FromHexString($patch.new);$at=[int]$patch.at
        FP-Need ($old.Length-ne0 -and $old.Length-eq$new.Length -and $at-ge0 -and
            $at-le$raw.Length -and $old.Length-le$raw.Length-$at)
        for($i=0;$i-lt$old.Length;$i++){FP-Need ($raw[$at+$i]-eq$old[$i]);$raw[$at+$i]=$new[$i]}
    }
    if($case.Contains('appendHex')){
        $append=[Convert]::FromHexString($case.appendHex)
        if($append.Length-ne0){$joined=[byte[]]::new($raw.Length+$append.Length)
            [Array]::Copy($raw,0,$joined,0,$raw.Length)
            [Array]::Copy($append,0,$joined,$raw.Length,$append.Length);$raw=$joined}
    }
    FP-Need ($raw.Length-eq$case.pins[0] -and (FP-Same (FP-Hash $raw) $case.pins[1]))
    $bytes+=$raw.Length
    $got=FL11-PeInspect $raw ([int]$base.role);$want=$case.expected
    FP-Need (FP-Same $got.status $want.status)
    if(FP-Same $want.status 'ok'){
        $good++
        FP-Need ($got.image-eq$want.image -and $got.functions-eq$want.functions -and
            $got.names-eq$want.names -and $got.base-eq$want.base -and
            $got.certCount-eq$want.certCount -and $got.selected.Count-eq$want.selected.Count -and
            $got.sections.Count-eq2)
        for($i=0;$i-lt$want.selected.Count;$i++){
            $g=$got.selected[$i];$w=$want.selected[$i]
            FP-Need ((FP-Same $g.name $w.name) -and $g.index-eq$w.index -and $g.ordinal-eq$w.ordinal -and
                $g.rva-eq$w.rva -and $g.forward-eq$w.forward)
        }
        $x=$got.sections[0];$y=$got.sections[1]
        FP-Need ($x.First-eq4096 -and $x.BackedEnd-eq4608 -and $x.MappedEnd-eq8192 -and
            $x.Raw-eq512 -and $x.RawSize-eq512 -and $x.Flags-eq0x60000020 -and
            $y.First-eq8192 -and $y.BackedEnd-eq9216 -and $y.MappedEnd-eq12288 -and
            $y.Raw-eq1024 -and $y.RawSize-eq1024 -and $y.Flags-eq0x40000040)
    }else{$bad++}
}
FP-Need ($ordinal-eq31 -and $good-eq9 -and $bad-eq22 -and $bytes-eq63896)
return [int]0
