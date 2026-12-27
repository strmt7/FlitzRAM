# Original previously actual-qualified targeted metadata functions extracted
# byte-for-byte from ram_private_cpu_exe_engineering.ps1, not a generic PE/COFF
# parser, archive member/loader or rights gate. No top-level work.
function Link-Trace($receipt,$libs){
    Require ($receipt.code-eq0 -and $receipt.errBytes-eq0 -and
             $receipt.stdout-cnotmatch'[^\x09\x0a\x0d\x20-\x7e]' -and
             $receipt.stdout.Length-le8388608) 'LINK_TEXT'
    $lines=$receipt.stdout -split '\r?\n'
    Require ($lines.Length-le65536 -and $libs.Count-in@(6,7)) 'LINK_TRACE_CAP'
    $full=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $bare=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($r in $libs){
        $full.Add($r.path,$r.name);$bare.Add([IO.Path]::GetFileName($r.path),$r.name)
    }
    $searched=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $selected=[Collections.Generic.List[object]]::new()
    $searchRole='';$found='';$unknown=0;$unknownFirst=-1;$firstSha='';$firstBytes=0
    for($i=0;$i-lt$lines.Length;$i++){
        $line=$lines[$i].Trim([char[]]@([char]32,[char]9))
        if($line-ceq'' -or $line-ceq'Searching libraries' -or $line-ceq'Finished searching libraries'){continue}
        $m=[regex]::Match($line,'\ASearching (.+):\z')
        if($m.Success){
            $p=$m.Groups[1].Value
            if($full.ContainsKey($p)){$searchRole=$full[$p]}
            elseif($bare.ContainsKey($p)){$searchRole=$bare[$p]}
            else{throw 'LINK_UNBOUND_SEARCH'}
            $null=$searched.Add($searchRole);$found='';continue
        }
        $m=[regex]::Match($line,'\AFound ([\x21-\x7e]{1,512})\z')
        if($m.Success -and $searchRole-cne''){
            $found=$m.Groups[1].Value;continue
        }
        $m=[regex]::Match($line,'\AReferenced in [\x20-\x7e]{1,1024}\z')
        if($m.Success -and $found-cne''){continue}
        $m=[regex]::Match($line,'\ALoaded (.+[.]lib)[(]([\x21-\x7e]{1,512})[)]\z',
                         [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if($m.Success -and $searchRole-cne'' -and $found-cne''){
            $p=$m.Groups[1].Value;$member=$m.Groups[2].Value
            if($full.ContainsKey($p)){$role=$full[$p]}
            elseif($bare.ContainsKey($p)){$role=$bare[$p]}
            else{throw 'LINK_UNBOUND_MEMBER'}
            Require ($role-ceq$searchRole -and $selected.Count-lt4096 -and
                     $member-cnotmatch'[/\\:]') 'LINK_MEMBER_CLASS'
            $selected.Add([pscustomobject]@{role=$role;member=$member;symbol=$found})
            $found='';continue
        }
        # Exact safe first diagnostic summary, not an arbitrary message waiver:
        # unknown human trace shape remains unqualified for member rights.
        $unknown++
        if($unknownFirst-eq -1){
            $unknownFirst=$i;$firstBytes=$script:utf8.GetByteCount($line);$firstSha=Sha ($script:utf8.GetBytes($line))
        }
    }
    [pscustomobject]@{searched=$searched;selected=$selected.ToArray();unknown=$unknown;
        unknownFirst=$unknownFirst;unknownFirstBytes=$firstBytes;unknownFirstSha=$firstSha}
}

function W-Range([byte[]]$raw,[long]$at,[long]$n){
    Require ($at-ge0 -and $n-ge0 -and $at-le$raw.LongLength -and $n-le$raw.LongLength-$at) 'WIRE_RANGE'
}
function W-U16([byte[]]$raw,[long]$at){W-Range $raw $at 2;return [long][BitConverter]::ToUInt16($raw,[int]$at)}
function W-U32([byte[]]$raw,[long]$at){W-Range $raw $at 4;return [long][BitConverter]::ToUInt32($raw,[int]$at)}
function W-U64([byte[]]$raw,[long]$at){W-Range $raw $at 8;return [UInt64][BitConverter]::ToUInt64($raw,[int]$at)}
function W-Bytes([byte[]]$raw,[long]$at,[int]$n){
    W-Range $raw $at $n;$b=[byte[]]::new($n);[Array]::Copy($raw,[int]$at,$b,0,$n);return ,$b
}
function W-Ascii([byte[]]$raw,[long]$at,[int]$n){
    W-Range $raw $at $n
    for($i=0;$i-lt$n;$i++){Require ($raw[$at+$i]-le127) 'WIRE_ASCII'}
    return [Text.Encoding]::ASCII.GetString($raw,[int]$at,$n)
}
function W-Intervals($ranges){
    # Same nonoverlap predicate without a new PowerShell Utility module.
    # Start ties are necessarily overlapping or invalid regardless of order.
    Require ($ranges.Count-ge0 -and $ranges.Count-le8192) 'WIRE_INTERVAL_CAP'
    $starts=[long[]]::new($ranges.Count);$ends=[long[]]::new($ranges.Count)
    for($i=0;$i-lt$ranges.Count;$i++){
        $starts[$i]=[long]$ranges[$i].start;$ends[$i]=[long]$ranges[$i].end
    }
    [Array]::Sort($starts,$ends)
    $prev=0L
    for($i=0;$i-lt$starts.Length;$i++){
        Require ($starts[$i]-ge$prev -and $ends[$i]-gt$starts[$i]) 'WIRE_OVERLAP'
        $prev=$ends[$i]
    }
}
function Read-Coff([byte[]]$raw){
    Require ([BitConverter]::IsLittleEndian -and $raw.LongLength-ge60 -and $raw.LongLength-le33554432 -and
             (W-U16 $raw 0)-eq34404 -and (W-U16 $raw 16)-eq0) 'COFF_HEADER'
    $count=W-U16 $raw 2
    Require ($count-ge1 -and $count-le8192 -and 20+40*$count-le$raw.LongLength) 'COFF_SECTIONS'
    $headerEnd=20+40*$count;$ranges=[Collections.Generic.List[object]]::new()
    $directive=$null
    for($i=0;$i-lt$count;$i++){
        $o=20+40*$i;$name=(W-Ascii $raw $o 8).TrimEnd([char]0)
        $size=W-U32 $raw ($o+16);$ptr=W-U32 $raw ($o+20);$flags=W-U32 $raw ($o+36)
        if($ptr-eq0){Require ($size-eq0 -or ($flags-band128L)-ne0) 'COFF_NO_RAW'}
        elseif($size-gt0){
            Require ($ptr-ge$headerEnd) 'COFF_RAW_HEADER';W-Range $raw $ptr $size
            $ranges.Add([pscustomobject]@{start=$ptr;end=$ptr+$size})
        }
        if($name-ceq'.drectve'){
            Require ($null-eq$directive -and $ptr-ge$headerEnd -and $size-gt0 -and $size-le65536) 'COFF_DIRECTIVE'
            $directive=(W-Ascii $raw $ptr ([int]$size)).TrimEnd([char]0)
        }
    }
    W-Intervals $ranges
    Require ($null-ne$directive -and $directive.Length-gt0 -and
             $directive-cnotmatch'[^\x09\x20-\x7e]') 'COFF_DIRECTIVE_TEXT'
    # Exact measured inert directive body only; no UUID archive is admitted.
    # The same bytes must independently appear in the separately compiled anchor.
    $directiveSha=(Sha ($script:utf8.GetBytes($directive)))
    $measuredUuidBody=($script:ordinal-in@(1,2) -and $directive.Length-eq459 -and
                       $directiveSha-ceq'e19a731012593ca7323d95fcec65815592386e639b8eaec56ca843e8101a4b04')
    $measuredUuidSeen=0
    $tokens=[Collections.Generic.List[object]]::new();$pos=0
    $pattern='\G[ \t]*[/\-]([A-Za-z]+):(?:"([^"]+)"|([^ \t"]+))'
    while($pos-lt$directive.Length){
        if($directive.Substring($pos).Trim([char[]]@([char]32,[char]9)).Length-eq0){break}
        # Each iteration starts at zero in the exact remaining suffix.
        $suffix=$directive.Substring($pos)
        $m=[regex]::Match($suffix,$pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,
            [TimeSpan]::FromMilliseconds(100))
        Require ($m.Success -and $m.Index-eq0 -and $m.Length-gt0 -and $tokens.Count-lt1024) 'COFF_DIRECTIVE_TOKEN'
        $kind=$m.Groups[1].Value.ToUpperInvariant()
        $value=if($m.Groups[2].Success){$m.Groups[2].Value}else{$m.Groups[3].Value}
        Require ($value.Length-gt0 -and $value.Length-le512) 'COFF_DIRECTIVE_VALUE'
        $measuredUuid=$false
        if($kind-ceq'DEFAULTLIB'){
            $lib=$value.ToLowerInvariant()
            $hasLib=$lib.EndsWith('.lib',[StringComparison]::Ordinal)
            if($hasLib){$lib=$lib.Substring(0,$lib.Length-4)}
            $measuredUuid=($measuredUuidBody -and $tokens.Count-in@(9,10) -and $lib-ceq'uuid' -and
                           $value.Length-eq8 -and $hasLib -and $m.Groups[2].Success)
            if($measuredUuid){$measuredUuidSeen++}
            # Failure-only replay: generic seven-name list retained, with only
            # the exact measured inert UUID body above. Diagnostic labels never admit a library.
            if($lib-cnotin@('msvcprt','msvcrt','vcruntime','oldnames','ucrt','kernel32','user32') -and !$measuredUuid){
                $script:defaultlibCandidate=$null
                try{
                    $classes=@{
                        'msvcprt'='VC_MD_STL';'msvcrt'='VC_MD_STARTUP';'vcruntime'='VC_MD_VCRUNTIME';
                        'oldnames'='VC_OLDNAMES';'ucrt'='SDK_UCRT';'kernel32'='SDK_KERNEL32';'user32'='SDK_USER32';
                        'libcmt'='VC_MT_STARTUP';'libcmtd'='VC_MTD_STARTUP';'msvcrtd'='VC_MDD_STARTUP';
                        'msvcmrt'='VC_CLR_STARTUP';'msvcmrtd'='VC_CLR_DEBUG_STARTUP';
                        'libcpmt'='VC_MT_STL';'libcpmtd'='VC_MTD_STL';'msvcprtd'='VC_MDD_STL';
                        'libvcruntime'='VC_MT_VCRUNTIME';'libvcruntimed'='VC_MTD_VCRUNTIME';'vcruntimed'='VC_MDD_VCRUNTIME';
                        'libucrt'='SDK_STATIC_UCRT';'libucrtd'='SDK_STATIC_DEBUG_UCRT';'ucrtd'='SDK_DEBUG_UCRT';
                        'legacy_stdio_definitions'='VC_LEGACY_STDIO';'legacy_stdio_wide_specifiers'='VC_LEGACY_WIDE';
                        'comsupp'='VC_COMSUPP';'comsuppd'='VC_COMSUPP_DEBUG';'comsuppw'='VC_COMSUPP_WIDE';'comsuppwd'='VC_COMSUPP_WIDE_DEBUG';
                        'delayimp'='VC_DELAYIMP';'guardcfw'='VC_GUARDCFW';'guardcf'='VC_GUARDCF';
                        'uuid'='SDK_UUID';'dxguid'='SDK_DXGUID';'d3d12'='SDK_D3D12';'dxgi'='SDK_DXGI';
                        'd3dcompiler'='SDK_D3DCOMPILER';'dxcompiler'='DXC_IMPORT';'dxil'='DXIL_IMPORT';
                        'runtimeobject'='SDK_RUNTIMEOBJECT';'ole32'='SDK_OLE32';'oleaut32'='SDK_OLEAUT32';
                        'onecore'='SDK_ONECORE';'onecoreuap'='SDK_ONECOREUAP';'windowsapp'='SDK_WINDOWSAPP';
                        'advapi32'='SDK_ADVAPI32';'shell32'='SDK_SHELL32';'shlwapi'='SDK_SHLWAPI';
                        'bcrypt'='SDK_BCRYPT';'ntdll'='SDK_NTDLL';'kernelbase'='SDK_KERNELBASE';
                        'version'='SDK_VERSION';'synchronization'='SDK_SYNCHRONIZATION';'windowscodecs'='SDK_WINDOWSCODECS'
                    }
                    $generic=@('msvcprt','msvcrt','vcruntime','oldnames','ucrt','kernel32','user32')
                    $fixed=@('msvcprt','msvcrt','vcruntime','oldnames','ucrt','kernel32')
                    $dRows=[Collections.Generic.List[object]]::new()
                    $dWatch=[Diagnostics.Stopwatch]::StartNew()
                    $dPos=0;$dCount=0;$dMismatch=0;$dInclude=0;$dAlternate=0
                    $dFirst=-1;$dFirstNorm=''
                    while($dPos-lt$directive.Length){
                        if($directive.Substring($dPos).Trim([char[]]@([char]32,[char]9)).Length-eq0){break}
                        if($dCount-ge128 -or $dWatch.ElapsedMilliseconds-ge2000){throw 'fixed diagnostic cap'}
                        $dm=[regex]::Match($directive.Substring($dPos),$pattern,
                           [Text.RegularExpressions.RegexOptions]::CultureInvariant,[TimeSpan]::FromMilliseconds(100))
                        if(!$dm.Success -or $dm.Index-ne0 -or $dm.Length-le0){throw 'fixed diagnostic grammar'}
                        $dk=$dm.Groups[1].Value.ToUpperInvariant()
                        $dv=if($dm.Groups[2].Success){$dm.Groups[2].Value}else{$dm.Groups[3].Value}
                        if($dv.Length-le0 -or $dv.Length-gt512){throw 'fixed diagnostic value'}
                        if($dk-ceq'DEFAULTLIB'){
                            if($dRows.Count-ge32){throw 'fixed diagnostic row cap'}
                            $dn=$dv.ToLowerInvariant();$hadLib=$dn.EndsWith('.lib',[StringComparison]::Ordinal)
                            if($hadLib){$dn=$dn.Substring(0,$dn.Length-4)}
                            $ga=$dn-cin$generic;$fa=$dn-cin$fixed
                            $dc=if($classes.ContainsKey($dn)){$classes[$dn]}else{'UNKNOWN'}
                            if(!$ga -and $dFirst-lt0){$dFirst=$dCount;$dFirstNorm=$dn}
                            $dRows.Add([ordered]@{ordinal=$dCount;relation=$dc;genericAllowed=$ga;validatorFixedAllowed=$fa;
                                valueBytes=$dv.Length;normalizedBytes=$dn.Length;normalizedSha256=(Sha ($script:utf8.GetBytes($dn)));
                                quoted=$dm.Groups[2].Success;libSuffix=$hadLib;plainName=($dn-cmatch'\A[a-z0-9_+-]{1,64}\z')})
                        }elseif($dk-ceq'FAILIFMISMATCH'){
                            if($dv-cnotmatch'\A[A-Za-z0-9_]+=[A-Za-z0-9_+.-]+\z'){throw 'fixed diagnostic mismatch'}
                            $dMismatch++
                        }elseif($dk-ceq'INCLUDE'){
                            if($dv-cnotmatch'\A[A-Za-z0-9_@$?.-]+\z'){throw 'fixed diagnostic include'}
                            $dInclude++
                        }elseif($dk-ceq'ALTERNATENAME'){
                            if($dv-cnotmatch'\A[A-Za-z0-9_@$?.-]+=[A-Za-z0-9_@$?.-]+\z'){throw 'fixed diagnostic alternate'}
                            $dAlternate++
                        }else{throw 'fixed diagnostic class'}
                        $dCount++;$dPos+=$dm.Length
                    }
                    if($dWatch.ElapsedMilliseconds-ge2000 -or $dFirst-ne$tokens.Count -or $dFirstNorm-cne$lib -or
                       $dCount-ne($dRows.Count+$dMismatch+$dInclude+$dAlternate)){throw 'fixed diagnostic join'}
                    $script:defaultlibCandidate=[ordered]@{known=$true;scope='FAILURE_ONLY_NO_ACCEPTANCE';ordinal=$script:ordinal;
                        directiveBytes=$directive.Length;directiveSha256=(Sha ($script:utf8.GetBytes($directive)));
                        firstUnexpectedToken=$dFirst;totalTokens=$dCount;defaultlibCount=$dRows.Count;
                        mismatchCount=$dMismatch;includeCount=$dInclude;alternateCount=$dAlternate;rows=$dRows.ToArray();
                        heldRepeat=$false;objectCloseKnown=$false;objectPostClose=$false;objectRole='NONE';objectBytes=0L;objectSha256=''}
                }catch{$script:defaultlibCandidate=$null}
            }
            Require (($lib-cin@('msvcprt','msvcrt','vcruntime','oldnames','ucrt','kernel32','user32')) -or $measuredUuid) 'COFF_DEFAULTLIB'
        }elseif($kind-ceq'FAILIFMISMATCH'){
            Require ($value-cmatch'\A[A-Za-z0-9_]+=[A-Za-z0-9_+.-]+\z') 'COFF_MISMATCH'
        }elseif($kind-ceq'INCLUDE'){
            Require ($value-cmatch'\A[A-Za-z0-9_@$?.-]+\z') 'COFF_INCLUDE'
        }elseif($kind-ceq'ALTERNATENAME'){
            Require ($value-cmatch'\A[A-Za-z0-9_@$?.-]+=[A-Za-z0-9_@$?.-]+\z') 'COFF_ALTERNATE'
        }else{throw 'COFF_DIRECTIVE_CLASS'}
        $tokens.Add([pscustomobject]@{kind=$kind;value=$value;quoted=$m.Groups[2].Success;measuredUuid=$measuredUuid});$pos+=$m.Length
    }
    Require ($tokens.Count-gt0) 'COFF_DIRECTIVE_EMPTY'
    if($measuredUuidBody){
        Require ($tokens.Count-eq13 -and $measuredUuidSeen-eq2) 'COFF_MEASURED_UUID_COUNT'
        $expected=@{3=@('msvcprt',7,$false);9=@('uuid',8,$true);10=@('uuid',8,$true);
                    11=@('msvcrt',6,$false);12=@('oldnames',8,$false)}
        $defaultCount=0;$mismatchCount=0;$alternateCount=0
        for($i=0;$i-lt$tokens.Count;$i++){
            $t=$tokens[$i]
            if($t.kind-ceq'DEFAULTLIB'){
                Require ($expected.ContainsKey($i)) 'COFF_MEASURED_UUID_ORDINAL'
                $spec=$expected[$i];$name=$t.value.ToLowerInvariant()
                $suffix=$name.EndsWith('.lib',[StringComparison]::Ordinal)
                if($suffix){$name=$name.Substring(0,$name.Length-4)}
                Require ($name-ceq$spec[0] -and $t.value.Length-eq$spec[1] -and $suffix-eq$spec[2] -and
                         $t.quoted -and $t.measuredUuid-eq($i-in@(9,10))) 'COFF_MEASURED_UUID_ROW'
                $defaultCount++
            }elseif($t.kind-ceq'FAILIFMISMATCH'){$mismatchCount++}
            elseif($t.kind-ceq'ALTERNATENAME'){$alternateCount++}
            else{throw 'COFF_MEASURED_UUID_CLASS'}
        }
        Require ($defaultCount-eq5 -and $mismatchCount-eq7 -and $alternateCount-eq1) 'COFF_MEASURED_UUID_ROSTER'
    }else{Require ($measuredUuidSeen-eq0) 'COFF_MEASURED_UUID_SCOPE'}
    [pscustomobject]@{sections=$count;directiveBytes=$directive.Length;directiveSha=$directiveSha;
        inertUuidCount=$measuredUuidSeen;directives=$tokens.ToArray()}
}
function Pe-Map($pe,[long]$rva,[long]$n){
    Require ($rva-gt0 -and $rva-le4294967295L -and $n-gt0 -and $n-le4294967296L-$rva) 'PE_RVA_EXTENT'
    $found=$null
    foreach($s in $pe.sections){
        if($rva-ge$s.va -and $rva-$s.va-lt$s.fileBacked){
            Require ($null-eq$found -and $n-le$s.fileBacked-($rva-$s.va)) 'PE_RVA_ALIAS'
            $found=[pscustomobject]@{at=$s.raw+($rva-$s.va);remain=$s.fileBacked-($rva-$s.va)}
        }
    }
    Require ($null-ne$found) 'PE_RVA_MISSING'
    return $found
}
function Pe-String($pe,[long]$rva,[int]$cap,[long]$skip=0){
    Require ($cap-ge1 -and $cap-le512 -and $skip-ge0 -and $skip-le2) 'PE_STRING_CAP'
    $p=Pe-Map $pe $rva ($skip+1)
    $n=0;$max=[Math]::Min([long]$cap+1,$p.remain-$skip)
    while($n-lt$max -and $pe.raw[$p.at+$skip+$n]-ne0){
        $v=$pe.raw[$p.at+$skip+$n];Require ($v-ge33 -and $v-le126) 'PE_STRING_ASCII';$n++
    }
    Require ($n-gt0 -and $n-le$cap -and $n-lt$max) 'PE_STRING_END'
    return (W-Ascii $pe.raw ($p.at+$skip) $n)
}
function Pe-Headers([byte[]]$raw,[int]$subsystem){
    Require ([BitConverter]::IsLittleEndian -and $raw.LongLength-ge512 -and $raw.LongLength-le16777216 -and
             $raw[0]-eq77 -and $raw[1]-eq90) 'PE_MZ'
    $o=W-U32 $raw 60
    Require ($o-ge64 -and $o-le4096 -and (W-U32 $raw $o)-eq17744 -and
             (W-U16 $raw ($o+4))-eq34404 -and (W-U16 $raw ($o+20))-eq240) 'PE_HEADER'
    $n=W-U16 $raw ($o+6);$character=W-U16 $raw ($o+22);$op=$o+24
    Require ($n-ge1 -and $n-le96 -and ($character-band2L)-ne0 -and ($character-band8192L)-eq0 -and
             (W-U16 $raw $op)-eq523 -and (W-U16 $raw ($op+68))-eq$subsystem -and
             (W-U32 $raw ($op+108))-eq16) 'PE_IMAGE_CLASS'
    $dll=W-U16 $raw ($op+70)
    Require (($dll-band0x4160L)-eq0x4160L) 'PE_MITIGATION_BITS'
    $headBytes=W-U32 $raw ($op+60);$sectionAt=$op+240
    Require ($sectionAt+40*$n-le$headBytes -and $headBytes-le$raw.LongLength) 'PE_HEADER_EXTENT'
    $sections=[Collections.Generic.List[object]]::new()
    $fileRanges=[Collections.Generic.List[object]]::new();$virtualRanges=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$n;$i++){
        $p=$sectionAt+40*$i;$vs=W-U32 $raw ($p+8);$va=W-U32 $raw ($p+12)
        $rs=W-U32 $raw ($p+16);$rp=W-U32 $raw ($p+20)
        $vspan=[Math]::Max($vs,$rs)
        Require ($va-gt0 -and $vspan-gt0 -and $vspan-le4294967296L-$va) 'PE_VIRTUAL_EXTENT'
        $virtualRanges.Add([pscustomobject]@{start=$va;end=$va+$vspan})
        if($rs-gt0){
            Require ($rp-ge$headBytes) 'PE_RAW_HEADER';W-Range $raw $rp $rs
            $fileRanges.Add([pscustomobject]@{start=$rp;end=$rp+$rs})
        }
        $backed=if($vs-gt0){[Math]::Min($vs,$rs)}else{$rs}
        $sections.Add([pscustomobject]@{va=$va;raw=$rp;fileBacked=$backed})
    }
    W-Intervals $fileRanges;W-Intervals $virtualRanges
    $dirs=[object[]]::new(16)
    for($i=0;$i-lt16;$i++){
        $va=W-U32 $raw ($op+112+8*$i);$size=W-U32 $raw ($op+116+8*$i)
        Require (($va-eq0 -and $size-eq0) -or ($va-gt0 -and $size-gt0)) 'PE_DIRECTORY_PAIR'
        $dirs[$i]=[pscustomobject]@{rva=$va;size=$size}
    }
    foreach($i in @(4,11,13,14)){Require ($dirs[$i].rva-eq0) 'PE_UNEXPECTED_DIRECTORY'}
    [pscustomobject]@{raw=$raw;sections=$sections.ToArray();dirs=$dirs;subsystem=$subsystem;mitigations=$dll}
}
function Read-PeImports($pe){
    $dir=$pe.dirs[1]
    Require ($dir.rva-gt0 -and $dir.size-ge40 -and $dir.size-le1048576) 'PE_IMPORT_DIRECTORY'
    $mapped=Pe-Map $pe $dir.rva $dir.size
    $rows=[Collections.Generic.List[object]]::new();$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $done=$false;$allSymbols=0
    for($k=0;$k-lt256;$k++){
        $at=$mapped.at+20*$k
        Require (20*($k+1)-le$dir.size) 'PE_IMPORT_END'
        $oft=W-U32 $pe.raw $at;$stamp=W-U32 $pe.raw ($at+4);$forward=W-U32 $pe.raw ($at+8)
        $nameRva=W-U32 $pe.raw ($at+12);$iat=W-U32 $pe.raw ($at+16)
        if($oft-eq0 -and $stamp-eq0 -and $forward-eq0 -and $nameRva-eq0 -and $iat-eq0){
            $done=$true;break
        }
        Require ($stamp-eq0 -and $forward-in@(0L,4294967295L) -and $nameRva-gt0 -and $iat-gt0) 'PE_IMPORT_DESCRIPTOR'
        $name=Pe-String $pe $nameRva 128
        Require ($name-match'\A[A-Za-z0-9_.-]+[.]dll\z' -and $names.Add($name)) 'PE_IMPORT_DLL'
        $lookup=if($oft-gt0){$oft}else{$iat}
        $symbols=[Collections.Generic.List[string]]::new();$symbolSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $term=$false
        for($i=0;$i-lt2049;$i++){
            $l=Pe-Map $pe ($lookup+8L*$i) 8;$m=Pe-Map $pe ($iat+8L*$i) 8
            $u=W-U64 $pe.raw $l.at;$v=W-U64 $pe.raw $m.at
            Require ($u-eq$v) 'PE_IAT_UNBOUND'
            if($u-eq0){$term=$true;break}
            Require ($allSymbols-lt2048) 'PE_SYMBOL_CAP'
            if(($u-shr63)-eq1){
                $ordinal=$u-band[UInt64]0x7fffffffffffffffL
                Require ($ordinal-ge1 -and $ordinal-le65535) 'PE_ORDINAL'
                $key='O:'+([long]$ordinal).ToString([Globalization.CultureInfo]::InvariantCulture)
            }else{
                Require ($u-gt0 -and $u-le4294967295L) 'PE_IMPORT_NAME_RVA'
                $s=Pe-String $pe ([long]$u) 512 2
                $key='N:'+([Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes($s)).ToLowerInvariant())
            }
            Require ($symbolSet.Add($key)) 'PE_SYMBOL_DUPLICATE'
            $symbols.Add($key);$allSymbols++
        }
        Require ($term -and $symbols.Count-gt0) 'PE_THUNK_END'
        $rows.Add([pscustomobject]@{dll=$name;symbols=$symbols.ToArray()})
    }
    Require ($done -and $rows.Count-gt0 -and $allSymbols-gt0) 'PE_IMPORT_EMPTY'
    [pscustomobject]@{rows=$rows.ToArray();symbols=$allSymbols;delay=0}
}
function Pe-ResourceDirectory($pe,$resource,[long]$relative){
    Require ($relative-ge0 -and $relative-le$resource.size-16) 'PE_RESOURCE_OFFSET'
    $header=Pe-Map $pe ($resource.rva+$relative) 16
    $named=W-U16 $pe.raw ($header.at+12);$ids=W-U16 $pe.raw ($header.at+14)
    $count=$named+$ids
    Require ($count-ge1 -and $count-le128 -and 16+8*$count-le$resource.size-$relative) 'PE_RESOURCE_COUNT'
    $whole=Pe-Map $pe ($resource.rva+$relative) (16+8*$count)
    $rows=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$count;$i++){
        $name=W-U32 $pe.raw ($whole.at+16+8*$i);$target=W-U32 $pe.raw ($whole.at+20+8*$i)
        $isNamed=($name-band2147483648L)-ne0;$directory=($target-band2147483648L)-ne0
        Require ($isNamed-eq($i-lt$named)) 'PE_RESOURCE_NAME_ORDER'
        $rows.Add([pscustomobject]@{named=$isNamed;id=$name-band2147483647L;directory=$directory;offset=$target-band2147483647L})
    }
    return $rows.ToArray()
}
function Read-PeManifest($pe){
    $r=$pe.dirs[2]
    Require ($r.rva-gt0 -and $r.size-ge48 -and $r.size-le1048576) 'PE_RESOURCE_DIRECTORY'
    # Entire declared resource extent must be file-backed in one mapped section.
    $null=Pe-Map $pe $r.rva $r.size
    $root=@(Pe-ResourceDirectory $pe $r 0)
    $manifest=@(foreach($entry in $root){if(!$entry.named -and $entry.id-eq24){$entry}})
    Require ($manifest.Count-eq1 -and $manifest[0].directory -and $manifest[0].offset-gt0) 'PE_MANIFEST_TYPE'
    $id=@(Pe-ResourceDirectory $pe $r $manifest[0].offset)
    Require ($id.Count-eq1 -and -not$id[0].named -and $id[0].id-eq1 -and $id[0].directory -and
             $id[0].offset-gt0 -and $id[0].offset-ne$manifest[0].offset) 'PE_MANIFEST_ID'
    $lang=@(Pe-ResourceDirectory $pe $r $id[0].offset)
    Require ($lang.Count-eq1 -and -not$lang[0].named -and -not$lang[0].directory -and
             $lang[0].id-le65535 -and $lang[0].offset-ge16 -and $lang[0].offset-le$r.size-16 -and
             $lang[0].offset-ne$manifest[0].offset -and $lang[0].offset-ne$id[0].offset) 'PE_MANIFEST_LANG'
    $data=Pe-Map $pe ($r.rva+$lang[0].offset) 16
    $vr=W-U32 $pe.raw $data.at;$n=W-U32 $pe.raw ($data.at+4)
    Require ($n-gt0 -and $n-le65536 -and (W-U32 $pe.raw ($data.at+12))-eq0 -and
             $vr-ge$r.rva -and $vr-$r.rva-le$r.size -and
             $n-le$r.size-($vr-$r.rva)) 'PE_MANIFEST_DATA'
    # Selected directory records, selected data-entry record and manifest payload
    # are entirely in this resource span and may not alias each other.
    # This is not a validation of unrelated named or ID resource subtrees.
    $ranges=@(
        [pscustomobject]@{start=0L;end=16L+8L*$root.Count}
        [pscustomobject]@{start=$manifest[0].offset;end=$manifest[0].offset+16L+8L*$id.Count}
        [pscustomobject]@{start=$id[0].offset;end=$id[0].offset+16L+8L*$lang.Count}
        [pscustomobject]@{start=$lang[0].offset;end=$lang[0].offset+16L}
        [pscustomobject]@{start=$vr-$r.rva;end=$vr-$r.rva+$n}
    )
    W-Intervals $ranges
    $p=Pe-Map $pe $vr $n
    $manifestBody=W-Bytes $pe.raw $p.at ([int]$n)
    $hash=Sha $manifestBody
    $stream=$null;$reader=$null
    $script:result.knownWireAuxClose=$false
    $nodes=0;$roots=0;$found=0;$stack=[string[]]::new(17);$stackNs=[string[]]::new(17)
    try{
        $stream=[IO.MemoryStream]::new($manifestBody,$false)
        $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
        $settings.CloseInput=$false;$settings.MaxCharactersInDocument=65536L;$settings.MaxCharactersFromEntities=1L
        $reader=[Xml.XmlReader]::Create($stream,$settings)
        while($reader.Read()){
            $nodes++;Require ($nodes-le4096 -and $reader.Depth-le16) 'PE_MANIFEST_XML_NODES'
            if($reader.NodeType-eq[Xml.XmlNodeType]::Element){
                $d=$reader.Depth;$local=$reader.LocalName;$ns=$reader.NamespaceURI
                $stack[$d]=$local;$stackNs[$d]=$ns
                Require ($reader.AttributeCount-le32) 'PE_MANIFEST_XML_ATTRS'
                if($d-eq0){
                    $roots++;Require ($roots-eq1 -and $local-ceq'assembly' -and
                        $ns-ceq'urn:schemas-microsoft-com:asm.v1') 'PE_MANIFEST_ROOT'
                }
                if($local-ceq'requestedExecutionLevel'){
                    $found++;Require ($found-eq1 -and $d-eq4 -and $ns-ceq'urn:schemas-microsoft-com:asm.v3' -and
                        $stack[1]-ceq'trustInfo' -and $stack[2]-ceq'security' -and $stack[3]-ceq'requestedPrivileges' -and
                        $stackNs[1]-ceq'urn:schemas-microsoft-com:asm.v3' -and
                        $stackNs[2]-ceq'urn:schemas-microsoft-com:asm.v3' -and
                        $stackNs[3]-ceq'urn:schemas-microsoft-com:asm.v3' -and $reader.AttributeCount-eq2 -and
                        $reader.GetAttribute('level')-ceq'asInvoker' -and $reader.GetAttribute('uiAccess')-ceq'false') 'PE_MANIFEST_UAC'
                }
            }elseif($reader.NodeType-eq[Xml.XmlNodeType]::DocumentType -or
                $reader.NodeType-eq[Xml.XmlNodeType]::EntityReference -or
                $reader.NodeType-eq[Xml.XmlNodeType]::ProcessingInstruction){throw 'PE_MANIFEST_NODE'}
        }
        Require ($roots-eq1 -and $found-eq1) 'PE_MANIFEST_MISSING_UAC'
    }finally{
        $readerClosed=$false;$streamClosed=$false;$bodyCleared=$false
        try{if($null-ne$reader){$reader.Dispose();$readerClosed=$true}}catch{}
        try{if($null-ne$stream){$stream.Dispose();$streamClosed=$true}}catch{}
        try{[Array]::Clear($manifestBody,0,$manifestBody.Length);$bodyCleared=$true}catch{}
        if($readerClosed -and $streamClosed -and $bodyCleared){$script:result.knownWireAuxClose=$true}
    }
    Require $script:result.knownWireAuxClose 'PE_MANIFEST_RETIRE'
    [pscustomobject]@{bytes=$n;sha=$hash;language=$lang[0].id;asInvoker=$true;uiAccess=$false}
}
function Read-EngineeringPe([byte[]]$raw,[int]$subsystem){
    $pe=Pe-Headers $raw $subsystem
    $imports=Read-PeImports $pe
    $manifest=Read-PeManifest $pe
    if($pe.dirs[9].rva-gt0){$null=Pe-Map $pe $pe.dirs[9].rva $pe.dirs[9].size}
    if($pe.dirs[10].rva-gt0){$null=Pe-Map $pe $pe.dirs[10].rva $pe.dirs[10].size}
    [pscustomobject]@{sections=$pe.sections.Count;subsystem=$subsystem;mitigationBits=$pe.mitigations;
        imports=$imports;manifest=$manifest;tls=($pe.dirs[9].rva-gt0);loadConfig=($pe.dirs[10].rva-gt0)}
}

function Validator-Coff($raw,[bool]$core){
    Require ([BitConverter]::IsLittleEndian -and $raw.LongLength-ge60 -and $raw.LongLength-le33554432) 'VALIDATOR_COFF_EXTENT'
    $machine=W-U16 $raw 0;$sections=W-U16 $raw 2
    $optional=W-U16 $raw 16;$characteristics=W-U16 $raw 18
    $tableEnd=20L+40L*$sections;$ptr=W-U32 $raw 8;$symbols=W-U32 $raw 12;$symbolEnd=$ptr+18L*$symbols
    Require ($machine-eq34404 -and $sections-ge1 -and $sections-le8192 -and (!$core -or $sections-eq616) -and
             $optional-eq0 -and $characteristics-eq0 -and $tableEnd-le$raw.LongLength -and
             $ptr-ge$tableEnd -and $symbols-gt0 -and $ptr-le$raw.LongLength -and
             $symbolEnd-le$raw.LongLength -and ($symbolEnd+4L)-le$raw.LongLength) 'VALIDATOR_COFF_ORDINARY'
    $coff=Read-Coff $raw
    Require ($coff.sections-eq$sections) 'VALIDATOR_COFF_SECTION_JOIN'
    for($i=0;$i-lt$coff.directives.Count;$i++){
        $directive=$coff.directives[$i]
        if($directive.kind-ceq'DEFAULTLIB'){
            $lib=$directive.value.ToLowerInvariant()
            if($lib.EndsWith('.lib',[StringComparison]::Ordinal)){$lib=$lib.Substring(0,$lib.Length-4)}
            $inertUuid=($coff.inertUuidCount-eq2 -and $coff.directiveBytes-eq459 -and
                        $coff.directiveSha-ceq'e19a731012593ca7323d95fcec65815592386e639b8eaec56ca843e8101a4b04' -and $coff.directives.Count-eq13 -and
                        $i-in@(9,10) -and $directive.measuredUuid -and $lib-ceq'uuid')
            Require (($lib-cin@('msvcprt','msvcrt','vcruntime','oldnames','ucrt','kernel32')) -or $inertUuid) 'VALIDATOR_COFF_FIXED_DEFAULTLIB'
        }
    }
    [pscustomobject]@{sections=$sections;optional=$optional;characteristics=$characteristics;sectionEnd=$tableEnd;
        symbolPointer=$ptr;symbolCount=$symbols;symbolEnd=$symbolEnd;stringLengthMinimumWithin=$true;
        directiveBytes=$coff.directiveBytes;directiveSha=$coff.directiveSha;directiveTokens=$coff.directives.Count;
        inertUuidDirectiveCount=$coff.inertUuidCount;
        scope='TARGETED_ORDINARY_COFF_DIRECTIVES_ONLY'}
}
function Validator-Pe([byte[]]$raw){
    $pe=Read-EngineeringPe $raw 3
    $allow=@('MSVCP140.dll','VCRUNTIME140.dll','VCRUNTIME140_1.dll','api-ms-win-crt-stdio-l1-1-0.dll',
       'api-ms-win-crt-string-l1-1-0.dll','api-ms-win-crt-runtime-l1-1-0.dll','api-ms-win-crt-heap-l1-1-0.dll',
       'api-ms-win-crt-math-l1-1-0.dll','api-ms-win-crt-locale-l1-1-0.dll','KERNEL32.dll')
    Require ($pe.imports.delay-eq0 -and $pe.imports.rows.Count-ge1 -and $pe.imports.rows.Count-le$allow.Count) 'VALIDATOR_PE_IMPORT_CARDINALITY'
    foreach($row in $pe.imports.rows){
        Require ($row.dll-in$allow) 'VALIDATOR_PE_FIXED_IMPORT'
    }
    return $pe
}

function Validator-Map([byte[]]$raw){
    Require ($raw.LongLength-ge1 -and $raw.LongLength-le8388608) 'VALIDATOR_MAP_EXTENT'
    $text=$script:utf8.GetString($raw)
    Require ($text-cnotmatch'[^\x09\x0a\x0d\x20-\x7e]') 'VALIDATOR_MAP_ASCII'
    $lines=$text -split '\r?\n';Require ($lines.Length-le65536) 'VALIDATOR_MAP_LINES'
    $anchor=0;$core=0
    foreach($line in $lines){
        # Microsoft MAP public-symbol records give the defining .obj.
        # Count only a bounded public symbol token and exact generated core
        # object leaf, never publish an address or arbitrary map text.
        if($line.Length-gt4096){continue}
        $m=[regex]::Match($line,'\A[ \t]*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8,16}[ \t]+([^ \t]{1,2048})[ \t]+[0-9A-Fa-f]{8,16}[ \t]+[^\r\n]*\bvalidator[.]obj[ \t]*\z')
        if(!$m.Success){continue}
        $symbol=$m.Groups[1].Value
        if($symbol.StartsWith('?native_validation_core_compile_only_anchor@',[StringComparison]::Ordinal)){$anchor++}
        if($symbol.StartsWith('?validate_historical@',[StringComparison]::Ordinal)){$core++}
    }
    Require ($anchor-eq1 -and $core-eq1) 'VALIDATOR_MAP_CORE_SYMBOLS'
    [pscustomobject]@{bytes=$raw.LongLength;sha256=(Sha $raw);anchor=$anchor;validatorCore=$core;scope='PUBLIC_MAP_SYMBOL_NAMES_ONLY'}
}
