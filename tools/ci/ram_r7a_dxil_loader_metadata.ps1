# Original fixed R7a N0 provider export and nominal import metadata.
# Pure inert bytes only. No LoadLibrary/GetProcAddress, target, file IO,
# supplier acquisition, full PE/loader validation or rights claim.
Set-StrictMode -Version Latest
function N0-Need([bool]$ok,[string]$code) {
    if (!$ok) { throw [InvalidOperationException]::new($code) }
}
function N0-Range([byte[]]$b,[long]$at,[long]$n) {
    N0-Need ($at-ge0 -and $n-ge0 -and $at-le$b.LongLength -and $n-le$b.LongLength-$at) 'N0_FILE_RANGE'
}
function N0-U16([byte[]]$b,[long]$at) {
    N0-Range $b $at 2
    return [long][BitConverter]::ToUInt16($b,[int]$at)
}
function N0-U32([byte[]]$b,[long]$at) {
    N0-Range $b $at 4
    return [long][BitConverter]::ToUInt32($b,[int]$at)
}
function N0-Interval([long]$at,[long]$n) {
    N0-Need ($at-ge0 -and $at-le4294967296L -and $n-gt0 -and $n-le4294967296L-$at) 'N0_INTERVAL'
    return [ordered]@{start=$at;end=$at+$n}
}
function N0-Disjoint($ranges) {
    N0-Need ($ranges.Count-le16389) 'N0_INTERVAL_COUNT'
    $starts=[long[]]::new($ranges.Count);$ends=[long[]]::new($ranges.Count)
    for ($i=0;$i-lt$ranges.Count;$i++) {
        $starts[$i]=$ranges[$i].start;$ends[$i]=$ranges[$i].end
    }
    [Array]::Sort($starts,$ends)
    for ($i=1;$i-lt$starts.Length;$i++) { N0-Need ($starts[$i]-ge$ends[$i-1]) 'N0_INTERVAL_OVERLAP' }
}
function N0-Spec([string]$role) {
    if ($role-ceq'DXCOMPILER') {
        return [ordered]@{dll='dxcompiler.dll';bytes=14261232L;certificate=10736L;
            imports=[string[]]@('kernel32.dll','ole32.dll','oleaut32.dll','advapi32.dll',
                'api-ms-win-crt-heap-l1-1-0.dll','api-ms-win-crt-runtime-l1-1-0.dll',
                'api-ms-win-crt-string-l1-1-0.dll','api-ms-win-crt-math-l1-1-0.dll',
                'api-ms-win-crt-stdio-l1-1-0.dll','api-ms-win-crt-utility-l1-1-0.dll',
                'api-ms-win-crt-convert-l1-1-0.dll','api-ms-win-crt-environment-l1-1-0.dll',
                'api-ms-win-crt-time-l1-1-0.dll','api-ms-win-crt-locale-l1-1-0.dll')}
    }
    if ($role-ceq'DXIL') {
        return [ordered]@{dll='dxil.dll';bytes=1503656L;certificate=10664L;
            imports=[string[]]@('kernel32.dll','ole32.dll','advapi32.dll',
                'api-ms-win-crt-heap-l1-1-0.dll','api-ms-win-crt-string-l1-1-0.dll',
                'api-ms-win-crt-runtime-l1-1-0.dll','api-ms-win-crt-stdio-l1-1-0.dll',
                'api-ms-win-crt-utility-l1-1-0.dll','api-ms-win-crt-math-l1-1-0.dll',
                'api-ms-win-crt-convert-l1-1-0.dll')}
    }
    N0-Need $false 'N0_FIXED_ROLE'
}
function N0-Map($pe,[long]$rva,[long]$n) {
    N0-Need ($rva-gt0 -and $rva-le4294967295L -and $n-gt0 -and $n-le4294967296L-$rva) 'N0_RVA'
    $found=$null
    foreach ($section in $pe.sections) {
        if ($rva-ge$section.va -and $rva-$section.va-lt$section.backed) {
            $delta=$rva-$section.va
            N0-Need ($null-eq$found -and $n-le$section.backed-$delta) 'N0_RVA_ALIAS'
            $found=[ordered]@{at=$section.raw+$delta;remain=$section.backed-$delta;flags=$section.flags}
        }
    }
    N0-Need ($null-ne$found) 'N0_RVA_MISSING'
    N0-Range $pe.raw $found.at $n
    return $found
}
function N0-Within($pe,$dir,[long]$rva,[long]$n) {
    N0-Need ($rva-ge$dir.rva -and $rva-$dir.rva-le$dir.size -and
        $n-gt0 -and $n-le$dir.size-($rva-$dir.rva)) 'N0_DIRECTORY_RANGE'
    return (N0-Map $pe $rva $n)
}
function N0-Pe([byte[]]$b,$spec,[bool]$synthetic) {
    $expected=if($synthetic){4096L}else{$spec.bytes}
    N0-Need ($null-ne$b -and [BitConverter]::IsLittleEndian -and $b.LongLength-eq$expected -and
        $b[0]-eq77 -and $b[1]-eq90) 'N0_PE_EXTENT_MZ'
    $o=N0-U32 $b 60
    N0-Need ($o-ge64 -and $o-le4096 -and (N0-U32 $b $o)-eq17744 -and
        (N0-U16 $b ($o+4))-eq34404 -and (N0-U16 $b ($o+20))-eq240) 'N0_PE_HEADER'
    $n=N0-U16 $b ($o+6);$chars=N0-U16 $b ($o+22);$op=$o+24
    $expectedSections=if($synthetic){3L}else{6L}
    N0-Need ($n-eq$expectedSections -and ($chars-band8194L)-eq8194L -and
        (N0-U16 $b $op)-eq523 -and (N0-U32 $b ($op+108))-eq16) 'N0_PE_DLL_CLASS'
    N0-Range $b $op 240
    $heads=N0-U32 $b ($op+60);$sectionsAt=$op+240
    N0-Need ($sectionsAt+40*$n-le$heads -and $heads-le$b.LongLength) 'N0_PE_HEADER_EXTENT'
    $sections=[Collections.Generic.List[object]]::new()
    $physical=[Collections.Generic.List[object]]::new();$virtual=[Collections.Generic.List[object]]::new()
    for ($i=0;$i-lt$n;$i++) {
        $p=$sectionsAt+40*$i
        $vs=N0-U32 $b ($p+8);$va=N0-U32 $b ($p+12);$rs=N0-U32 $b ($p+16);$rp=N0-U32 $b ($p+20)
        $flags=N0-U32 $b ($p+36);$vspan=[Math]::Max($vs,$rs)
        N0-Need ($va-gt0 -and $vspan-gt0 -and $vspan-le4294967296L-$va) 'N0_PE_VIRTUAL'
        $virtual.Add((N0-Interval $va $vspan))
        if ($rs-gt0) {
            N0-Need ($rp-ge$heads) 'N0_PE_RAW_HEADER';N0-Range $b $rp $rs
            $physical.Add((N0-Interval $rp $rs))
        }
        $backed=if($vs-gt0){[Math]::Min($vs,$rs)}else{$rs}
        $sections.Add([ordered]@{va=$va;raw=$rp;backed=$backed;flags=$flags})
    }
    N0-Disjoint $physical;N0-Disjoint $virtual
    $exp=[ordered]@{rva=(N0-U32 $b ($op+112));size=(N0-U32 $b ($op+116))}
    $imp=[ordered]@{rva=(N0-U32 $b ($op+120));size=(N0-U32 $b ($op+124))}
    $certAt=N0-U32 $b ($op+144);$certBytes=N0-U32 $b ($op+148)
    $delayRva=N0-U32 $b ($op+216);$delaySize=N0-U32 $b ($op+220)
    $expectedCert=if($synthetic){0L}else{$spec.certificate}
    N0-Need ($delayRva-eq0 -and $delaySize-eq0 -and $certBytes-eq$expectedCert) 'N0_DELAY_CERT_GEOMETRY'
    if ($synthetic) { N0-Need ($certAt-eq0) 'N0_SYNTHETIC_CERT' }
    else {
        N0-Need ($certAt-ge$heads) 'N0_CERT_OFFSET';N0-Range $b $certAt $certBytes
        $physical.Add((N0-Interval $certAt $certBytes));N0-Disjoint $physical
    }
    N0-Need ($exp.rva-gt0 -and $exp.size-ge40 -and $exp.size-le2097152L -and
        $imp.rva-gt0 -and $imp.size-ge40 -and $imp.size-le1048576L) 'N0_PE_DIRECTORY'
    $pe=[ordered]@{raw=$b;sections=$sections.ToArray();export=$exp;import=$imp;certificate=$certBytes}
    $null=N0-Map $pe $exp.rva $exp.size;$null=N0-Map $pe $imp.rva $imp.size
    N0-Disjoint @((N0-Interval $exp.rva $exp.size),(N0-Interval $imp.rva $imp.size))
    return $pe
}
function N0-String($pe,[long]$rva,[long]$maximum,$directory) {
    $p=if($null-eq$directory){N0-Map $pe $rva 1}else{N0-Within $pe $directory $rva 1}
    $cap=[Math]::Min($maximum+1L,$p.remain)
    if($null-ne$directory){$cap=[Math]::Min($cap,$directory.size-($rva-$directory.rva))}
    $n=0
    while($n-lt$cap -and $pe.raw[$p.at+$n]-ne0) {
        $v=$pe.raw[$p.at+$n];N0-Need ($v-ge33 -and $v-le126) 'N0_STRING_ASCII';$n++
    }
    N0-Need ($n-ge1 -and $n-le$maximum -and $n-lt$cap) 'N0_STRING_TERMINATOR'
    return [ordered]@{value=[Text.Encoding]::ASCII.GetString($pe.raw,[int]$p.at,[int]$n);range=(N0-Interval $rva ($n+1))}
}
function N0-Imports($pe,$spec) {
    $dir=$pe.import;$p=N0-Within $pe $dir $dir.rva (20L*($spec.imports.Count+1))
    for($i=0;$i-le$spec.imports.Count;$i++){
        $at=$p.at+20L*$i
        $oft=N0-U32 $pe.raw $at;$stamp=N0-U32 $pe.raw ($at+4);$forward=N0-U32 $pe.raw ($at+8)
        $nameRva=N0-U32 $pe.raw ($at+12);$iat=N0-U32 $pe.raw ($at+16)
        if($i-eq$spec.imports.Count){
            N0-Need ($oft-eq0 -and $stamp-eq0 -and $forward-eq0 -and $nameRva-eq0 -and $iat-eq0) 'N0_IMPORT_TERMINAL'
            break
        }
        N0-Need ($nameRva-gt0 -and $iat-gt0) 'N0_IMPORT_DESCRIPTOR'
        $null=N0-Map $pe $iat 8
        if($oft-gt0){$null=N0-Map $pe $oft 8}
        $name=N0-String $pe $nameRva 128L $null
        N0-Need ([StringComparer]::OrdinalIgnoreCase.Equals($name.value,$spec.imports[$i])) 'N0_IMPORT_FIXED_ORDER'
    }
    return $spec.imports.Count
}
function N0-Export($pe,$spec) {
    $dir=$pe.export;$p=N0-Within $pe $dir $dir.rva 40
    N0-Need ((N0-U32 $pe.raw $p.at)-eq0) 'N0_EXPORT_FLAGS'
    $base=N0-U32 $pe.raw ($p.at+16);$func=N0-U32 $pe.raw ($p.at+20);$names=N0-U32 $pe.raw ($p.at+24)
    N0-Need ($base-ge1 -and $base-le65535 -and $func-ge1 -and $func-le16384 -and
        $names-ge1 -and $names-le16384 -and $func-1-le65535-$base) 'N0_EXPORT_COUNT'
    $eatRva=N0-U32 $pe.raw ($p.at+28);$nameRva=N0-U32 $pe.raw ($p.at+32);$ordRva=N0-U32 $pe.raw ($p.at+36)
    $eat=N0-Within $pe $dir $eatRva (4L*$func)
    $ptrs=N0-Within $pe $dir $nameRva (4L*$names)
    $ords=N0-Within $pe $dir $ordRva (2L*$names)
    $ranges=[Collections.Generic.List[object]]::new()
    foreach($r in @((N0-Interval $dir.rva 40),(N0-Interval $eatRva (4L*$func)),
        (N0-Interval $nameRva (4L*$names)),(N0-Interval $ordRva (2L*$names)))){$ranges.Add($r)}
    $dll=N0-String $pe (N0-U32 $pe.raw ($p.at+12)) 128L $dir
    N0-Need ([StringComparer]::OrdinalIgnoreCase.Equals($dll.value,$spec.dll)) 'N0_EXPORT_DLL'
    $ranges.Add($dll.range)
    $previous=$null;$selected=-1L;$nameIndex=-1L;$usage=[int[]]::new([int]$func)
    for($i=0;$i-lt$names;$i++){
        $name=N0-String $pe (N0-U32 $pe.raw ($ptrs.at+4L*$i)) 512L $dir
        N0-Need ($null-eq$previous -or [StringComparer]::Ordinal.Compare($previous,$name.value)-lt0) 'N0_EXPORT_NAME_ORDER'
        $previous=$name.value;$ranges.Add($name.range)
        $index=N0-U16 $pe.raw ($ords.at+2L*$i)
        N0-Need ($index-lt$func) 'N0_EXPORT_ORDINAL';$usage[[int]$index]++
        if($name.value-ceq'DxcCreateInstance'){
            N0-Need ($selected-lt0) 'N0_EXPORT_DUPLICATE'
            $selected=$index;$nameIndex=$i
        }
    }
    N0-Disjoint $ranges
    N0-Need ($selected-ge0 -and $nameIndex-ge0 -and $usage[[int]$selected]-eq1) 'N0_EXPORT_UNIQUE_TARGET'
    $target=N0-U32 $pe.raw ($eat.at+4L*$selected)
    N0-Need ($target-gt0 -and !($target-ge$dir.rva -and $target-$dir.rva-lt$dir.size)) 'N0_EXPORT_NO_FORWARDER'
    # Distinct EAT slot cannot alias the one requested direct RVA, even if unnamed.
    for($i=0;$i-lt$func;$i++){
        if($i-ne$selected){N0-Need ((N0-U32 $pe.raw ($eat.at+4L*$i))-ne$target) 'N0_EXPORT_RVA_ALIAS'}
    }
    $mapped=N0-Map $pe $target 1
    N0-Need (($mapped.flags-band536870944L)-eq536870944L) 'N0_EXPORT_EXECUTABLE_CODE'
    return [ordered]@{functions=$func;names=$names;nameIndex=$nameIndex;eatIndex=$selected;
        ordinal=$base+$selected;rva=$target;direct=$true}
}
function N0-Inspect([byte[]]$b,[string]$role,[bool]$synthetic) {
    $spec=N0-Spec $role;$pe=N0-Pe $b $spec $synthetic
    $imports=N0-Imports $pe $spec;$export=N0-Export $pe $spec
    return [ordered]@{role=$role;bytes=$b.LongLength;sections=$pe.sections.Count;nominalImports=$imports;
        delay=0;certificateBytes=$pe.certificate;export=$export;synthetic=$synthetic;
        fullLoader='UNASSESSED';rights='UNASSESSED'}
}
