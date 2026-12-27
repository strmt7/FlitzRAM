# Original inert R7a N1 PE32+ and static candidate graph controls.
# Synthetic bytes only; no file IO or actual provider body/Windows loader.
Set-StrictMode -Version Latest
function N1T-Need([bool]$ok) { if(!$ok){throw [InvalidOperationException]::new('N1T_CHECK')} }
function N1T-Put16([byte[]]$b,[long]$at,[long]$v) {
    N1T-Need ($at-ge0 -and $at-le$b.LongLength-2 -and $v-ge0 -and $v-le65535)
    [BitConverter]::GetBytes([uint16]$v).CopyTo($b,[int]$at)
}
function N1T-Put32([byte[]]$b,[long]$at,[long]$v) {
    N1T-Need ($at-ge0 -and $at-le$b.LongLength-4 -and $v-ge0 -and $v-le4294967295L)
    [BitConverter]::GetBytes([uint32]$v).CopyTo($b,[int]$at)
}
function N1T-Rva([long]$r) {
    if($r-ge4096 -and $r-lt4608){return (512L+$r-4096L)}
    if($r-ge8192 -and $r-lt12288){return (1024L+$r-8192L)}
    if($r-ge16384 -and $r-lt16896){return (5120L+$r-16384L)}
    throw [InvalidOperationException]::new('N1T_RVA')
}
function N1T-Ascii([byte[]]$b,[long]$at,[string]$s) {
    N1T-Need ($s-cmatch'\A[!-~]+\z' -and $at-ge0 -and $s.Length-lt$b.LongLength-$at)
    [Text.Encoding]::ASCII.GetBytes($s).CopyTo($b,[int]$at);$b[$at+$s.Length]=0
}
function N1T-Import([string]$lane,[string]$module,[object[]]$symbols) {
    return [ordered]@{lane=$lane;module=$module;symbols=$symbols}
}
function N1T-Slot([long]$ordinal,$target,[string]$name='') {
    return [ordered]@{ordinal=$ordinal;target=$target;name=$name}
}
function N1T-Specs {
    return ,@(
       [ordered]@{role='SELF';module='';imports=@(
           (N1T-Import 'import' 'alpha.dll' @('A')),
           (N1T-Import 'import' 'api-ms-win-core-test-l1-1-0.dll' @('C')));exports=@();
           sha='5e6fe6bcf9c2bc56993cc1154061ee64692e053455713471916b5bcfac682402'},
       [ordered]@{role='sdk-bin/dxcompiler.dll';module='dxcompiler.dll';imports=@(
           (N1T-Import 'import' 'alpha.dll' @('F',3)));exports=@(
           (N1T-Slot 1 4096 'DxcCreateInstance'));
           sha='2ae8a4a9860d21e0fb6ef62f95703eab13a91ef8338db2372e403bdb0e40bbe9'},
       [ordered]@{role='sdk-bin/dxil.dll';module='dxil.dll';imports=@(
           (N1T-Import 'delay' 'beta.dll' @('G')));exports=@(
           (N1T-Slot 1 4096 'DxcCreateInstance'));
           sha='dfbba8fede905e6695442d0cf3099c5f4340a44b482827e88e2c5142624db310'},
       [ordered]@{role='system32/alpha.dll';module='alpha.dll';imports=@(
           (N1T-Import 'import' 'beta.dll' @('B')));exports=@(
           (N1T-Slot 1 4096 'A'),(N1T-Slot 2 'beta.#2' 'F'),(N1T-Slot 3 17408 'Data'));
           sha='9d7e328c0f8012d05bd1c212aa02e8fcb49bebaf85ad27b6d12369961edf732b'},
       [ordered]@{role='system32/beta.dll';module='beta.dll';imports=@(
           (N1T-Import 'import' 'alpha.dll' @('A')));exports=@(
           (N1T-Slot 1 4096 'B'),(N1T-Slot 2 4097),
           (N1T-Slot 3 'ext-ms-win-core-test-l1-1-0.X' 'G'),(N1T-Slot 4 0));
           sha='c8e49dd0306ba2a82e6e5212b7e63768f94e84828930f7e4e88a8ed3721965f1'}
    )
}
function N1T-Image($spec) {
    $b=[byte[]]::new(8192)
    $b[0]=77;$b[1]=90;N1T-Put32 $b 60 128;N1T-Put32 $b 128 17744
    N1T-Put16 $b 132 34404;N1T-Put16 $b 134 3;N1T-Put16 $b 148 240
    $chars=if($spec.module-ceq''){2}else{8194}
    N1T-Put16 $b 150 $chars;N1T-Put16 $b 152 523
    N1T-Put32 $b 208 20480;N1T-Put32 $b 212 512;N1T-Put32 $b 260 16
    $sections=@(@(512L,4096L,512L,512L,1610612768L),
        @(4096L,8192L,4096L,1024L,1073741888L),
        @(2048L,16384L,512L,5120L,3221225536L))
    for($i=0;$i-lt$sections.Length;$i++){
        $p=392L+40L*$i;$row=$sections[$i]
        N1T-Put32 $b ($p+8) $row[0];N1T-Put32 $b ($p+12) $row[1]
        N1T-Put32 $b ($p+16) $row[2];N1T-Put32 $b ($p+20) $row[3]
        N1T-Put32 $b ($p+36) $row[4]
    }
    $ordinary=0;$delay=0
    N1T-Need ($spec.imports.Count-le4 -and $spec.exports.Count-le4)
    for($d=0;$d-lt$spec.imports.Count;$d++){
        $row=$spec.imports[$d]
        if($row.lane-ceq'import'){$descriptor=8192L+20L*$ordinary;$ordinary++}
        else {N1T-Need ($row.lane-ceq'delay');$descriptor=8384L+32L*$delay;$delay++}
        N1T-Need ($row.symbols.Count-ge1 -and $row.symbols.Count-le4)
        $name=8960L+64L*$d;$ilt=9472L+128L*$d;$iat=$ilt+64L
        N1T-Ascii $b (N1T-Rva $name) $row.module
        for($j=0;$j-lt$row.symbols.Count;$j++){
            $symbol=$row.symbols[$j]
            if($symbol.GetType()-eq[int] -or $symbol.GetType()-eq[long]){
                $lo=[long]$symbol;$hi=2147483648L
            }else{
                $lo=9984L+128L*$d+32L*$j;$hi=0L
                N1T-Put16 $b (N1T-Rva $lo) 0;N1T-Ascii $b ((N1T-Rva $lo)+2) $symbol
            }
            foreach($thunk in @($ilt,$iat)){
                $p=(N1T-Rva $thunk)+8L*$j
                N1T-Put32 $b $p $lo;N1T-Put32 $b ($p+4) $hi
            }
        }
        $p=N1T-Rva $descriptor
        if($row.lane-ceq'import'){
            N1T-Put32 $b $p $ilt;N1T-Put32 $b ($p+12) $name;N1T-Put32 $b ($p+16) $iat
        }else{
            N1T-Put32 $b $p 1;N1T-Put32 $b ($p+4) $name
            N1T-Put32 $b ($p+8) (17408L+8L*$d)
            N1T-Put32 $b ($p+12) $iat;N1T-Put32 $b ($p+16) $ilt
        }
    }
    if($ordinary-gt0){N1T-Put32 $b 272 8192;N1T-Put32 $b 276 (20L*($ordinary+1))}
    if($delay-gt0){N1T-Put32 $b 368 8384;N1T-Put32 $b 372 (32L*($delay+1))}
    if($spec.exports.Count-gt0){
        $e=10752L;$p=N1T-Rva $e;$eat=$e+96L;$nptr=$e+128L;$ord=$e+160L
        N1T-Put32 $b 264 $e;N1T-Put32 $b 268 1024
        N1T-Put32 $b ($p+12) ($e+192L);N1T-Put32 $b ($p+16) 1
        N1T-Put32 $b ($p+20) $spec.exports.Count;N1T-Put32 $b ($p+28) $eat
        N1T-Ascii $b (N1T-Rva ($e+192L)) $spec.module
        $named=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        for($i=0;$i-lt$spec.exports.Count;$i++){
            $row=$spec.exports[$i];N1T-Need ($row.ordinal-eq$i+1)
            $target=$row.target
            if($target.GetType()-eq[string]){
                $target=$e+576L+96L*$i;N1T-Ascii $b (N1T-Rva $target) $row.target
            }
            N1T-Put32 $b ((N1T-Rva $eat)+4L*$i) $target
            if($row.name-cne''){$named.Add($row.name,$row)}
        }
        $names=[string[]]::new($named.Count);$named.Keys.CopyTo($names,0)
        [Array]::Sort($names,[Collections.IComparer][StringComparer]::Ordinal)
        N1T-Put32 $b ($p+24) $names.Length;N1T-Put32 $b ($p+32) $nptr;N1T-Put32 $b ($p+36) $ord
        for($i=0;$i-lt$names.Length;$i++){
            $n=$e+256L+48L*$i;N1T-Ascii $b (N1T-Rva $n) $names[$i]
            N1T-Put32 $b ((N1T-Rva $nptr)+4L*$i) $n
            N1T-Put16 $b ((N1T-Rva $ord)+2L*$i) ($named[$names[$i]].ordinal-1L)
        }
    }
    return ,$b
}
function N1T-HeldRows {
    $out=[Collections.Generic.List[object]]::new();$i=0
    foreach($spec in (N1T-Specs)){
        $b=N1T-Image $spec
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()
        N1T-Need ($sha-ceq$spec.sha)
        $m=N1P-Inspect $b $spec.role $spec.module
        $i++
        $id=('0000000000000001:{0:x32}'-f$i)
        $out.Add([ordered]@{metadata=$m;sha256=$sha;identity=$id})
        [Array]::Clear($b,0,$b.Length)
    }
    return ,$out.ToArray()
}
function N1T-Refuse([scriptblock]$action,[string]$reason) {
    $observed=''
    try { & $action } catch { $observed=$_.Exception.Message }
    N1T-Need ($observed-ceq$reason)
}
function N1T-PeBad([int]$index,[scriptblock]$mutate,[string]$reason) {
    $spec=(N1T-Specs)[$index];$b=N1T-Image $spec
    & $mutate $b
    N1T-Refuse { $null=N1P-Inspect $b $spec.role $spec.module } $reason
    [Array]::Clear($b,0,$b.Length)
}
function N1T-GraphBad([scriptblock]$mutate,[string]$reason) {
    $r=N1T-HeldRows
    $selected=& $mutate $r
    N1T-Refuse { $null=N1G-CandidateGraph $selected } $reason
}
function N1T-DeepGraph {
    $r=N1T-HeldRows;$out=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt3;$i++) {
        $r[$i].metadata.imports=@();$r[$i].metadata.importSymbols=0L
        $out.Add($r[$i])
    }
    $out[0].metadata.imports=@([ordered]@{lane='import';module='m00.dll';contract=$false;symbols=[string[]]@('N:X')})
    $out[0].metadata.importSymbols=1L
    for($i=0;$i-lt17;$i++){
        $name=('m{0:00}.dll'-f$i);$next=('m{0:00}.dll'-f($i+1))
        $m=[ordered]@{role=('system32/'+$name);bytes=8192L;sections=3;certificate=0L;imports=@();
            importSymbols=0L;slots=@([ordered]@{ordinal=1L;kind='FORWARD';
                target=[ordered]@{module=$next;contract=$false;symbol='N:X'}});
            names=@([ordered]@{symbol='N:X';ordinal=1L});forwarders=1L;scope='INERT_STATIC_CANDIDATE_METADATA'}
        $out.Add([ordered]@{metadata=$m;sha256=('{0:x64}'-f(100+$i));identity=('0000000000000001:{0:x32}'-f(100+$i))})
    }
    return ,$out.ToArray()
}
function N1T-Run {
    $r=N1T-HeldRows;$g=N1G-CandidateGraph $r
    N1T-Need ($g.scope-ceq'INERT_STATIC_CANDIDATE_GRAPH' -and $g.reachable-eq5 -and $g.bodyBytes-eq40960 -and
        $g.importSymbols-eq7 -and $g.exportRows-eq16 -and $g.edgeCount-eq9 -and
        ($g.roles-join'|')-ceq'SELF|sdk-bin/dxcompiler.dll|sdk-bin/dxil.dll|system32/alpha.dll|system32/beta.dll' -and
        ($g.unresolvedContracts-join'|')-ceq'api-ms-win-core-test-l1-1-0.dll|ext-ms-win-core-test-l1-1-0.dll' -and
        $g.physicalClosure-ceq'CANDIDATE_ONLY' -and $g.windowsResolution-ceq'UNASSESSED' -and
        $g.dynamicInitializers-ceq'UNASSESSED' -and $g.loader-ceq'NO')
    $expected=@(
      'SELF|import|0|alpha.dll|N:A|DIRECT_RAW|system32/alpha.dll',
      'SELF|import|0|api-ms-win-core-test-l1-1-0.dll|N:C|API_UNMAPPED|',
      'sdk-bin/dxcompiler.dll|import|0|alpha.dll|N:F|FORWARD|system32/alpha.dll',
      'sdk-bin/dxcompiler.dll|import|1|beta.dll|O:2|DIRECT_RAW|system32/beta.dll',
      'sdk-bin/dxcompiler.dll|import|0|alpha.dll|O:3|DIRECT_VIRTUAL|system32/alpha.dll',
      'sdk-bin/dxil.dll|delay|0|beta.dll|N:G|FORWARD|system32/beta.dll',
      'sdk-bin/dxil.dll|delay|1|ext-ms-win-core-test-l1-1-0.dll|N:X|API_UNMAPPED|',
      'system32/alpha.dll|import|0|beta.dll|N:B|DIRECT_RAW|system32/beta.dll',
      'system32/beta.dll|import|0|alpha.dll|N:A|DIRECT_RAW|system32/alpha.dll')
    for($i=0;$i-lt$expected.Length;$i++){
        $e=$g.edges[$i];N1T-Need ((@($e.from,$e.lane,$e.depth,$e.module,$e.symbol,$e.kind,$e.physical)-join'|')-ceq$expected[$i])
    }
    $peBad=@(
      @(0,{param($b)$b[0]=0},'N1_PE_MZ'),
      @(0,{param($b)N1T-Put32 $b 60 4097},'N1_PE_HEADER'),
      @(0,{param($b)N1T-Put16 $b 132 332},'N1_PE_HEADER'),
      @(0,{param($b)N1T-Put16 $b 134 97},'N1_PE_CLASS'),
      @(0,{param($b)N1T-Put32 $b 452 512},'N1_RANGE_ALIAS'),
      @(0,{param($b)N1T-Put32 $b 444 4096},'N1_RANGE_ALIAS'),
      @(0,{param($b)N1T-Put32 $b 276 0},'N1_DIRECTORY_PAIR'),
      @(0,{param($b)N1T-Put32 $b 296 512;N1T-Put32 $b 300 8},'N1_RANGE_ALIAS'),
      @(0,{param($b)N1T-Put32 $b 276 40},'N1_IMPORT_TERMINAL'),
      @(0,{param($b)N1T-Put32 $b ((N1T-Rva 8212)+12) 8960},'N1_IMPORT_DUPLICATE'),
      @(0,{param($b)N1T-Put32 $b (N1T-Rva 8192) 0;N1T-Put32 $b ((N1T-Rva 8192)+4) 1},'N1_BOUND_WITHOUT_ILT'),
      @(0,{param($b)N1T-Put32 $b ((N1T-Rva 9472)+4) 1},'N1_THUNK_RESERVED'),
      @(0,{param($b)N1T-Put32 $b (N1T-Rva 9472) 65536;N1T-Put32 $b ((N1T-Rva 9472)+4) 2147483648L},'N1_ORDINAL'),
      @(0,{param($b)N1T-Put32 $b (N1T-Rva 9536) 0},'N1_THUNK_CAP_IAT'),
      @(0,{param($b)N1T-Put32 $b ((N1T-Rva 9536)+8) 1},'N1_IAT_TERMINAL'),
      @(0,{param($b)$b[(N1T-Rva 9984)+2]=10},'N0_STRING_ASCII'),
      @(0,{param($b)N1T-Put32 $b (N1T-Rva 9472) 8960},'N1_EXACT_ALIAS'),
      @(2,{param($b)N1T-Put32 $b (N1T-Rva 8384) 2},'N1_DELAY_RVA_CLASS'),
      @(2,{param($b)N1T-Put32 $b ((N1T-Rva 8384)+8) 20480},'N1_VIRTUAL_RANGE'),
      @(3,{param($b)N1T-Put32 $b ((N1T-Rva 10880)+4) 11008},'N1_EXPORT_NAME_ORDER'),
      @(4,{param($b)N1T-Put16 $b ((N1T-Rva 10912)+2) 3},'N1_EXPORT_NAME_SLOT'),
      @(3,{param($b)N1T-Ascii $b (N1T-Rva 11424) 'beta.#0'},'N1_FORWARDER_ORDINAL'),
      @(3,{param($b)N1T-Ascii $b (N1T-Rva 11424) 'beta.dll.X'},'N1_FORWARDER_EXTENSION_ALIAS'),
      @(3,{param($b)N1T-Put32 $b (N1T-Rva 10848) 12288},'N1_VIRTUAL_MISSING'),
      @(3,{param($b)N1T-Ascii $b (N1T-Rva 10944) 'gamma.dll'},'N1_EXPORT_MODULE'),
      @(0,{param($b)N1T-Put32 $b 332 1},'N1_GLOBALPTR_SIZE'),
      @(0,{param($b)N1T-Put32 $b 384 1;N1T-Put32 $b 388 1},'N1_RESERVED_DIRECTORY')
    )
    foreach($bad in $peBad){N1T-PeBad $bad[0] $bad[1] $bad[2]}
    $graphBad=@(
      @({param($r)return ,@($r[0],$r[1],$r[2],$r[3])},'N1G_MISSING_PHYSICAL'),
      @({param($r)$x=N1T-HeldRows;$n=$x[4];$n.metadata.role='system32/gamma.dll';$n.identity='0000000000000001:00000000000000000000000000000006';$n.sha256='f'*64;return ,@($r+$n)},'N1G_EXTRA_UNREACHED'),
      @({param($r)return ,@($r+$r[0])},'N1G_OWNER_ALIAS'),
      @({param($r)$r[1].identity=$r[0].identity;return ,$r},'N1G_OWNER_ALIAS'),
      @({param($r)$r[1].sha256=$r[0].sha256;return ,$r},'N1G_OWNER_ALIAS'),
      @({param($r)$r[0].metadata.imports[1].contract=$false;return ,$r},'N1G_MODULE'),
      @({param($r)$r[1].metadata.imports[0].symbols[1]='O:5';return ,$r},'N1G_MISSING_ORDINAL'),
      @({param($r)$r[0].metadata.imports[0].symbols[0]='N:Missing';return ,$r},'N1G_MISSING_NAME'),
      @({param($r)$r[2].metadata.imports[0].symbols[0]='O:4';return ,$r},'N1G_EXPORT_HOLE'),
      @({param($r)$r[0].metadata.imports[0].module='dxcompiler.dll';return ,$r},'N1G_SDK_DEPENDENCY'),
      @({param($r)$r[3].metadata.slots[1].target.module='alpha.dll';$r[3].metadata.slots[1].target.symbol='N:F';return ,$r},'N1G_FORWARD_CYCLE'),
      @({param($r)$r[1].metadata.imports[0].symbols[0]='N:f';return ,$r},'N1G_MISSING_NAME'),
      @({param($r)$r[0].Add('extra',1);return ,$r},'N1G_MAP'),
      @({param($r)$r[0].metadata.scope='X'*31;return ,$r},'N1G_SCOPE'),
      @({param($r)$r[0].metadata.imports[0].module="alpha.dll"+[char]10;return ,$r},'N1_MODULE_NAME'),
      @({param($r)$r[0].metadata.imports[0].lane='delay';return ,$r},'N1G_LANE'),
      @({param($r)$r[3].metadata.role='external/alpha.dll';return ,$r},'N1G_ROLE'),
      @({param($r)$x=[object[]]::new(129);return ,$x},'N1G_ARRAY'),
      @({param($r)return ,(N1T-DeepGraph)},'N1G_FORWARD_DEPTH'),
      @({param($r)$r[0].metadata.importSymbols=16385L;return ,$r},'N1G_NUMBER'),
      @({param($r)$r[3].metadata.slots[1].ordinal=3L;return ,$r},'N1G_SLOT_ORDER'),
      @({param($r)$r[0].metadata.imports[1]=$r[0].metadata.imports[0];return ,$r},'N1G_IMPORT_DUPLICATE'),
      @({param($r)$r[1].metadata.imports[0].symbols[1]='O:0002';return ,$r},'N1_SYMBOL_KEY'),
      @({param($r)$r[0].metadata.imports[0].symbols=[string[]]@();return ,$r},'N1G_IMPORT_EMPTY'),
      @({param($r)$r[0].metadata.importSymbols=1L;return ,$r},'N1G_IMPORT_SUM'),
      @({param($r)$r[3].metadata.forwarders=0L;return ,$r},'N1G_FORWARD_SUM'),
      @({param($r)$r[3].metadata.role='system32/dxcompiler.dll';return ,$r},'N1G_SDK_ALIAS')
    )
    foreach($bad in $graphBad){N1T-GraphBad $bad[0] $bad[1]}
    [Console]::WriteLine(('RAM_R7A_N1_INERT_PURE PASS images=5 bytes=40960 roles=5 symbols=7 exports=16 edges=9 contracts=2 pe_refused={0} graph_refused={1} loader=NO native=NO factory=NO device=NO dynamic=UNASSESSED rights=UNASSESSED'-f$peBad.Count,$graphBad.Count))
}
