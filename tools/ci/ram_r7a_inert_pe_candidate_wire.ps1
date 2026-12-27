# Original R7a N1 inert PE32+ dependency candidate metadata.
# Requires exact original N0 bounded primitive module, not a loaded PE image.
# No file IO, PInvoke, loading, resolution by the Windows loader, target or network.
# A static candidate graph cannot establish API-set hosts, dynamic DllMain/TLS
# behavior, KnownDLL/redirection/SxS, commercial rights, or full PE validity.
Set-StrictMode -Version Latest
function N1P-Need([bool]$ok,[string]$reason) {
    if (!$ok) { throw [InvalidOperationException]::new($reason) }
}
function N1P-ModuleName([string]$name) {
    N1P-Need ($null-ne$name -and $name.Length-ge5 -and $name.Length-le96 -and
        $name-cmatch'\A[A-Za-z0-9][A-Za-z0-9._-]*[.][Dd][Ll][Ll]\z' -and !$name.Contains('..')) 'N1_MODULE_NAME'
    $value=$name.ToLowerInvariant()
    $contract=$value.StartsWith('api-ms-win-',[StringComparison]::Ordinal) -or
        $value.StartsWith('ext-ms-win-',[StringComparison]::Ordinal)
    if($contract){
        N1P-Need ($value-cmatch'\A(api|ext)-ms-win-[a-z0-9]+(?:-[a-z0-9]+)*[.]dll\z') 'N1_API_CONTRACT'
    }
    return [ordered]@{name=$value;contract=$contract}
}
function N1P-SymbolName([string]$name) {
    N1P-Need ($null-ne$name -and $name.Length-ge1 -and $name.Length-le512 -and
        $name-cmatch'\A[!-~]+\z' -and !$name.StartsWith('#',[StringComparison]::Ordinal)) 'N1_SYMBOL_NAME'
    return ('N:'+ $name)
}
function N1P-Ordinal([long]$ordinal) {
    N1P-Need ($ordinal-ge1 -and $ordinal-le65535) 'N1_ORDINAL'
    return ('O:'+ $ordinal.ToString([Globalization.CultureInfo]::InvariantCulture))
}
function N1P-Symbol([string]$symbol) {
    N1P-Need ($null-ne$symbol -and $symbol.Length-ge3 -and $symbol.Length-le514) 'N1_SYMBOL_KEY'
    if($symbol.StartsWith('N:',[StringComparison]::Ordinal)){
        return (N1P-SymbolName $symbol.Substring(2))
    }
    N1P-Need ($symbol-cmatch'\AO:[1-9][0-9]{0,4}\z') 'N1_SYMBOL_KEY'
    return (N1P-Ordinal ([long]$symbol.Substring(2)))
}
function N1P-Intervals($ranges,[long]$cap) {
    N1P-Need ($ranges.Count-le$cap) 'N1_RANGE_COUNT'
    $starts=[long[]]::new($ranges.Count);$ends=[long[]]::new($ranges.Count)
    for($i=0;$i-lt$ranges.Count;$i++){
        $starts[$i]=$ranges[$i].start;$ends[$i]=$ranges[$i].end
    }
    [Array]::Sort($starts,$ends)
    for($i=1;$i-lt$starts.Length;$i++){
        N1P-Need ($starts[$i]-ge$ends[$i-1]) 'N1_RANGE_ALIAS'
    }
}
function N1P-UniqueRanges($ranges,[long]$cap) {
    N1P-Need ($ranges.Count-le$cap) 'N1_RANGE_COUNT'
    # Exact shared read-only name/thunk interval is allowed only when it has
    # identical semantic kind and extent. Distinct or partial overlaps HOLD.
    $seen=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $unique=[Collections.Generic.List[object]]::new()
    foreach($r in $ranges){
        $key=$r.start.ToString([Globalization.CultureInfo]::InvariantCulture)+':'+
            $r.end.ToString([Globalization.CultureInfo]::InvariantCulture)
        if($seen.ContainsKey($key)){
            N1P-Need ($seen[$key]-ceq$r.kind -and $r.kind-cin@('import-symbol','import-thunks','export-forwarder')) 'N1_EXACT_ALIAS'
        }else{
            $seen.Add($key,$r.kind);$unique.Add($r)
        }
    }
    N1P-Intervals $unique $cap
}
function N1P-Ranged($ranges,[long]$rva,[long]$extent,[string]$kind) {
    $q=N0-Interval $rva $extent
    $ranges.Add([ordered]@{start=$q.start;end=$q.end;kind=$kind})
}
function N1P-Virtual($pe,[long]$rva,[long]$extent) {
    N1P-Need ($rva-gt0 -and $rva-lt$pe.image -and $extent-gt0 -and $extent-le$pe.image-$rva) 'N1_VIRTUAL_RANGE'
    $found=$null
    foreach($section in $pe.sections){
        if($rva-ge$section.va -and $rva-$section.va-lt$section.logical){
            $delta=$rva-$section.va
            N1P-Need ($null-eq$found -and $extent-le$section.logical-$delta) 'N1_VIRTUAL_ALIAS'
            $found=[ordered]@{backed=($delta-lt$section.backed -and $extent-le$section.backed-$delta);flags=$section.flags}
        }
    }
    N1P-Need ($null-ne$found) 'N1_VIRTUAL_MISSING'
    return $found
}
function N1P-Pe([byte[]]$b,[bool]$dll) {
    N1P-Need ($null-ne$b -and [BitConverter]::IsLittleEndian -and
        $b.LongLength-ge512 -and $b.LongLength-le33554432L -and $b[0]-eq77 -and $b[1]-eq90) 'N1_PE_MZ'
    $o=N0-U32 $b 60
    N1P-Need ($o-ge64 -and $o-le4096 -and (N0-U32 $b $o)-eq17744 -and
        (N0-U16 $b ($o+4))-eq34404 -and (N0-U16 $b ($o+20))-eq240) 'N1_PE_HEADER'
    $n=N0-U16 $b ($o+6);$chars=N0-U16 $b ($o+22);$op=$o+24
    N0-Range $b $op 240
    N1P-Need ($n-ge1 -and $n-le96 -and ($chars-band2L)-eq2L -and
        (($chars-band8192L)-eq8192L)-eq$dll -and (N0-U16 $b $op)-eq523 -and
        (N0-U32 $b ($op+108))-eq16) 'N1_PE_CLASS'
    $image=N0-U32 $b ($op+56);$heads=N0-U32 $b ($op+60);$sectionsAt=$op+240
    N1P-Need ($heads-ge$sectionsAt+40L*$n -and $heads-le$b.LongLength -and
        $image-ge$heads -and $image-le536870912L) 'N1_PE_HEADER_EXTENT'
    $sections=[Collections.Generic.List[object]]::new()
    $raw=[Collections.Generic.List[object]]::new();$virtual=[Collections.Generic.List[object]]::new()
    $virtual.Add((N0-Interval 0 $heads))
    for($i=0;$i-lt$n;$i++){
        $p=$sectionsAt+40L*$i
        $vs=N0-U32 $b ($p+8);$va=N0-U32 $b ($p+12);$rs=N0-U32 $b ($p+16);$rp=N0-U32 $b ($p+20)
        $span=[Math]::Max($vs,$rs);$flags=N0-U32 $b ($p+36)
        N1P-Need ($va-ge$heads -and $va-lt$image -and $span-gt0 -and $span-le$image-$va) 'N1_PE_SECTION'
        $virtual.Add((N0-Interval $va $span))
        if($rs-gt0){
            N1P-Need ($rp-ge$heads) 'N1_RAW_HEADER';N0-Range $b $rp $rs
            $raw.Add((N0-Interval $rp $rs))
        }
        $backed=if($vs-gt0){[Math]::Min($vs,$rs)}else{$rs}
        $logical=if($vs-gt0){$vs}else{$rs}
        $sections.Add([ordered]@{va=$va;span=$span;logical=$logical;raw=$rp;backed=$backed;flags=$flags})
    }
    $dirs=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt16;$i++){
        $r=N0-U32 $b ($op+112+8L*$i);$z=N0-U32 $b ($op+116+8L*$i)
        # Global pointer (index 8) has a documented zero Size; reserved
        # architecture and final directory fields must be zero in this profile.
        if($i-eq8){N1P-Need ($z-eq0) 'N1_GLOBALPTR_SIZE'}
        elseif($i-eq7 -or $i-eq15){N1P-Need ($r-eq0 -and $z-eq0) 'N1_RESERVED_DIRECTORY'}
        else{N1P-Need (($r-eq0)-eq($z-eq0)) 'N1_DIRECTORY_PAIR'}
        $dirs.Add([ordered]@{rva=$r;size=$z})
    }
    $cert=$dirs[4]
    if($cert.size-gt0){
        N1P-Need ($cert.rva-ge$heads -and $cert.rva%8-eq0) 'N1_CERT_OFFSET'
        N0-Range $b $cert.rva $cert.size
        $raw.Add((N0-Interval $cert.rva $cert.size))
    }
    N1P-Intervals $raw 97;N1P-Intervals $virtual 97
    $pe=[ordered]@{raw=$b;image=$image;sections=$sections.ToArray();export=$dirs[0];
        import=$dirs[1];delay=$dirs[13];certificate=$cert.size;roleDll=$dll}
    $used=[Collections.Generic.List[object]]::new()
    foreach($dir in @($pe.export,$pe.import,$pe.delay)){
        if($dir.size-gt0){
            N1P-Need ($dir.size-le2097152L) 'N1_DIRECTORY_CAP'
            $null=N0-Map $pe $dir.rva $dir.size
            $used.Add((N0-Interval $dir.rva $dir.size))
        }
    }
    N1P-Intervals $used 3
    return $pe
}
function N1P-Thunks($pe,[long]$int,[long]$iat,$ranges,[long]$remaining) {
    N1P-Need ($remaining-ge1 -and $remaining-le16384L) 'N1_THUNK_BUDGET'
    N1P-Need ($int-gt0 -and $iat-gt0 -and $int%8-eq0 -and $iat%8-eq0) 'N1_THUNK_BASE'
    $a=N0-Map $pe $int 8;$q=N0-Map $pe $iat 8
    $symbols=[Collections.Generic.List[string]]::new()
    # Exact ILT source. Bound IAT body values are merely observed for extent
    # and corresponding nonzero slots; this does not treat addresses as names.
    $cap=[Math]::Min($remaining+1L,[Math]::Min([long][Math]::Floor($a.remain/8.0),[long][Math]::Floor($q.remain/8.0)))
    $terminal=$false
    for($i=0;$i-lt$cap;$i++){
        $lo=N0-U32 $pe.raw ($a.at+8L*$i);$hi=N0-U32 $pe.raw ($a.at+8L*$i+4)
        $il=N0-U32 $pe.raw ($q.at+8L*$i);$ih=N0-U32 $pe.raw ($q.at+8L*$i+4)
        if($lo-eq0 -and $hi-eq0){
            N1P-Need ($il-eq0 -and $ih-eq0) 'N1_IAT_TERMINAL'
            $terminal=$true;break
        }
        N1P-Need ($i-lt$remaining -and ($il-ne0 -or $ih-ne0)) 'N1_THUNK_CAP_IAT'
        if($hi-eq2147483648L){$key=N1P-Ordinal $lo}
        else {
            N1P-Need ($hi-eq0 -and $lo-gt0) 'N1_THUNK_RESERVED'
            $null=N0-Map $pe $lo 2
            $name=N0-String $pe ($lo+2L) 512L $null
            $full=N0-Map $pe $lo (2L+$name.range.end-$name.range.start)
            N1P-Need ($full.at+2L-eq(N0-Map $pe ($lo+2L) 1).at) 'N1_IMPORT_NAME_MAP'
            N1P-Ranged $ranges $lo (2L+$name.range.end-$name.range.start) 'import-symbol'
            $key=N1P-SymbolName $name.value
        }
        $symbols.Add($key)
    }
    N1P-Need ($terminal -and $symbols.Count-gt0) 'N1_THUNK_TERMINAL'
    $extent=8L*($symbols.Count+1)
    N1P-Ranged $ranges $int $extent 'import-thunks'
    if($int-ne$iat){N1P-Ranged $ranges $iat $extent 'import-iat'}
    return [ordered]@{symbols=[string[]]$symbols.ToArray();extent=$extent}
}
function N1P-Imports($pe) {
    $ranges=[Collections.Generic.List[object]]::new()
    $out=[Collections.Generic.List[object]]::new()
    $total=0L
    # Import references may reside outside their descriptor directory, but
    # cannot overlap the selected complete export directory.
    if($pe.export.size-gt0){N1P-Ranged $ranges $pe.export.rva $pe.export.size 'other-directory'}
    foreach($lane in @('import','delay')){
        $dir=$pe[$lane]
        if($dir.size-eq0){continue}
        $width=if($lane-ceq'import'){20L}else{32L}
        N1P-Need ($dir.size-ge2L*$width) 'N1_IMPORT_DIRECTORY'
        $base=N0-Map $pe $dir.rva $dir.size
        $cap=[Math]::Min(257L,[long][Math]::Floor($dir.size/[double]$width));$ended=$false
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        for($i=0;$i-lt$cap;$i++){
            $at=$base.at+$width*$i;$fields=[long[]]::new([int]($width/4))
            $nonzero=$false
            for($j=0;$j-lt$fields.Length;$j++){
                $fields[$j]=N0-U32 $pe.raw ($at+4L*$j)
                if($fields[$j]-ne0){$nonzero=$true}
            }
            if(!$nonzero){
                N1P-Ranged $ranges $dir.rva ($width*($i+1)) 'import-descriptors'
                $ended=$true;break
            }
            N1P-Need ($i-lt256 -and $out.Count-lt512) 'N1_IMPORT_CAP'
            if($lane-ceq'import'){
                $nameRva=$fields[3];$iat=$fields[4]
                $int=if($fields[0]-gt0){$fields[0]}else{$iat}
                # Bound FirstThunk without a separate ILT lacks static names.
                N1P-Need ($fields[0]-gt0 -or $fields[1]-eq0) 'N1_BOUND_WITHOUT_ILT'
            }else{
                N1P-Need ($fields[0]-eq1 -and $fields[2]-gt0 -and $fields[4]-gt0) 'N1_DELAY_RVA_CLASS'
                $nameRva=$fields[1];$iat=$fields[3];$int=$fields[4]
                $null=N1P-Virtual $pe $fields[2] 8
                N1P-Ranged $ranges $fields[2] 8 'delay-module'
            }
            $name=N0-String $pe $nameRva 96L $null
            N1P-Ranged $ranges $nameRva ($name.range.end-$name.range.start) 'import-module'
            $mod=N1P-ModuleName $name.value
            N1P-Need ($seen.Add($mod.name)) 'N1_IMPORT_DUPLICATE'
            $th=N1P-Thunks $pe $int $iat $ranges (16384L-$total)
            if($lane-ceq'delay'){
                foreach($j in @(5,6)){
                    if($fields[$j]-gt0){
                        N1P-Need ($fields[$j]%8-eq0) 'N1_DELAY_IAT_ALIGNMENT'
                        $m=N0-Map $pe $fields[$j] $th.extent
                        N1P-Need ((N0-U32 $pe.raw ($m.at+$th.extent-8))-eq0 -and
                            (N0-U32 $pe.raw ($m.at+$th.extent-4))-eq0) 'N1_DELAY_IAT_TERMINAL'
                        N1P-Ranged $ranges $fields[$j] $th.extent 'delay-iat'
                    }
                }
            }
            N1P-Need ($th.symbols.Count-le16384L-$total) 'N1_IMPORT_SYMBOL_CAP'
            $total += $th.symbols.Count
            $out.Add([ordered]@{lane=$lane;module=$mod.name;contract=$mod.contract;symbols=$th.symbols})
        }
        N1P-Need ($ended) 'N1_IMPORT_TERMINAL'
    }
    N1P-UniqueRanges $ranges 33792L
    return [ordered]@{rows=$out.ToArray();symbols=$total}
}
function N1P-Forwarder([string]$value) {
    $split=$value.IndexOf('.',[StringComparison]::Ordinal)
    N1P-Need ($split-ge1 -and $split-le92 -and $split-lt$value.Length-1) 'N1_FORWARDER_SHAPE'
    # Closed observed grammar DLL-basename.symbol, where basename omits
    # extension. Multi-dot symbol suffix remains part of its exact name.
    $module=N1P-ModuleName ($value.Substring(0,$split)+'.dll')
    $target=$value.Substring($split+1)
    N1P-Need (!$target.StartsWith('dll.',[StringComparison]::OrdinalIgnoreCase)) 'N1_FORWARDER_EXTENSION_ALIAS'
    if($target.StartsWith('#',[StringComparison]::Ordinal)){
        N1P-Need ($target-cmatch'\A#[1-9][0-9]{0,4}\z') 'N1_FORWARDER_ORDINAL'
        $symbol=N1P-Ordinal ([long]$target.Substring(1))
    }else{
        $symbol=N1P-SymbolName $target
    }
    return [ordered]@{module=$module.name;contract=$module.contract;symbol=$symbol}
}
function N1P-Exports($pe,[string]$expectedModule) {
    $dir=$pe.export
    if($dir.size-eq0){return [ordered]@{slots=@();names=@();forwarders=0}}
    N1P-Need ($dir.size-ge40) 'N1_EXPORT_DIRECTORY'
    $p=N0-Within $pe $dir $dir.rva 40
    N1P-Need ((N0-U32 $pe.raw $p.at)-eq0) 'N1_EXPORT_FLAGS'
    $base=N0-U32 $pe.raw ($p.at+16);$func=N0-U32 $pe.raw ($p.at+20);$n=N0-U32 $pe.raw ($p.at+24)
    N1P-Need ($base-ge1 -and $base-le65535 -and $func-ge1 -and $func-le16384 -and
        $func-1-le65535-$base -and $n-le16384) 'N1_EXPORT_COUNT'
    $eatRva=N0-U32 $pe.raw ($p.at+28);$namesRva=N0-U32 $pe.raw ($p.at+32);$ordsRva=N0-U32 $pe.raw ($p.at+36)
    $eat=N0-Within $pe $dir $eatRva (4L*$func)
    $ranges=[Collections.Generic.List[object]]::new()
    N1P-Ranged $ranges $dir.rva 40 'export-header'
    N1P-Ranged $ranges $eatRva (4L*$func) 'export-eat'
    $name=N0-String $pe (N0-U32 $pe.raw ($p.at+12)) 96L $dir
    $mod=N1P-ModuleName $name.value
    N1P-Need (!$mod.contract -and $mod.name-ceq$expectedModule) 'N1_EXPORT_MODULE'
    N1P-Ranged $ranges $name.range.start ($name.range.end-$name.range.start) 'export-module'
    $slots=[Collections.Generic.List[object]]::new();$forwarders=0L
    for($i=0;$i-lt$func;$i++){
        $r=N0-U32 $pe.raw ($eat.at+4L*$i)
        $ordinal=$base+$i
        if($r-eq0){
            $slots.Add([ordered]@{ordinal=$ordinal;kind='HOLE';target=$null});continue
        }
        if($r-ge$dir.rva -and $r-$dir.rva-lt$dir.size){
            $forward=N0-String $pe $r 512L $dir
            N1P-Ranged $ranges $r ($forward.range.end-$forward.range.start) 'export-forwarder'
            $target=N1P-Forwarder $forward.value
            $slots.Add([ordered]@{ordinal=$ordinal;kind='FORWARD';target=$target})
            $forwarders++
        }else{
            $m=N1P-Virtual $pe $r 1
            $kind=if($m.backed){'DIRECT_RAW'}else{'DIRECT_VIRTUAL'}
            $slots.Add([ordered]@{ordinal=$ordinal;kind=$kind;target=$null})
        }
    }
    $names=[Collections.Generic.List[object]]::new()
    if($n-gt0){
        $ptr=N0-Within $pe $dir $namesRva (4L*$n);$ord=N0-Within $pe $dir $ordsRva (2L*$n)
        N1P-Ranged $ranges $namesRva (4L*$n) 'export-names'
        N1P-Ranged $ranges $ordsRva (2L*$n) 'export-ordinals'
        $previous=$null
        for($i=0;$i-lt$n;$i++){
            $x=N0-String $pe (N0-U32 $pe.raw ($ptr.at+4L*$i)) 512L $dir
            $symbol=N1P-SymbolName $x.value
            N1P-Need ($null-eq$previous -or [StringComparer]::Ordinal.Compare($previous,$x.value)-lt0) 'N1_EXPORT_NAME_ORDER'
            $previous=$x.value
            $idx=N0-U16 $pe.raw ($ord.at+2L*$i)
            N1P-Need ($idx-lt$func -and $slots[[int]$idx].kind-cne'HOLE') 'N1_EXPORT_NAME_SLOT'
            N1P-Ranged $ranges $x.range.start ($x.range.end-$x.range.start) 'export-name'
            $names.Add([ordered]@{symbol=$symbol;ordinal=$base+$idx})
        }
    }else{N1P-Need ($namesRva-eq0 -and $ordsRva-eq0) 'N1_EXPORT_NO_NAMES'}
    N1P-UniqueRanges $ranges 32773L
    return [ordered]@{slots=$slots.ToArray();names=$names.ToArray();forwarders=$forwarders}
}
function N1P-Inspect([byte[]]$body,[string]$role,[string]$expectedModule) {
    $dll=$role-cne'SELF'
    if($dll){
        $m=N1P-ModuleName $expectedModule
        N1P-Need (!$m.contract -and $m.name-ceq$expectedModule -and
            ($role-ceq('system32/'+$m.name) -or
            ($role-ceq'sdk-bin/dxcompiler.dll' -and $m.name-ceq'dxcompiler.dll') -or
            ($role-ceq'sdk-bin/dxil.dll' -and $m.name-ceq'dxil.dll'))) 'N1_FIXED_ROLE'
    }else{N1P-Need ($expectedModule-ceq'') 'N1_SELF_MODULE'}
    $pe=N1P-Pe $body $dll
    $imports=N1P-Imports $pe
    # The helper is an EXE with no exported symbols, not a dependency vertex.
    if(!$dll){N1P-Need ($pe.export.size-eq0) 'N1_SELF_EXPORT'}
    $exports=N1P-Exports $pe $expectedModule
    return [ordered]@{role=$role;bytes=$body.LongLength;sections=$pe.sections.Count;
        certificate=$pe.certificate;imports=$imports.rows;importSymbols=$imports.symbols;
        slots=$exports.slots;names=$exports.names;forwarders=$exports.forwarders;
        scope='INERT_STATIC_CANDIDATE_METADATA'}
}
