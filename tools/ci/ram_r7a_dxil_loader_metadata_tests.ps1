# Fixed authored N0 synthetic-only PE export geometry controls.
# Source-transport N0 module before this fixture; no loader or executable.
function N0T-Put16([byte[]]$b,[int]$at,[uint16]$v){
    [Array]::Copy([BitConverter]::GetBytes($v),0,$b,$at,2)
}
function N0T-Put32([byte[]]$b,[int]$at,[uint32]$v){
    [Array]::Copy([BitConverter]::GetBytes($v),0,$b,$at,4)
}
function N0T-Ascii([byte[]]$b,[int]$at,[string]$text){
    $v=[Text.Encoding]::ASCII.GetBytes($text)
    [Array]::Copy($v,0,$b,$at,$v.Length);$b[$at+$v.Length]=0
}
function N0T-Fixture([string]$role){
    $spec=N0-Spec $role;$b=[byte[]]::new(4096);$b[0]=77;$b[1]=90
    N0T-Put32 $b 60 128;N0T-Put32 $b 128 17744
    N0T-Put16 $b 132 34404;N0T-Put16 $b 134 3
    N0T-Put16 $b 148 240;N0T-Put16 $b 150 8194
    $op=152
    N0T-Put16 $b $op 523;N0T-Put32 $b ($op+60) 512;N0T-Put32 $b ($op+108) 16
    N0T-Put32 $b ($op+112) 8192;N0T-Put32 $b ($op+116) 512
    N0T-Put32 $b ($op+120) 12288;N0T-Put32 $b ($op+124) (20*($spec.imports.Count+1))
    foreach($row in @(@(0,512,4096,512,1610612768),@(1,512,8192,1024,1073741888),@(2,2048,12288,1536,1073741888))){
        $p=392+40*$row[0]
        N0T-Put32 $b ($p+8) $row[1];N0T-Put32 $b ($p+12) $row[2]
        N0T-Put32 $b ($p+16) $row[1];N0T-Put32 $b ($p+20) $row[3];N0T-Put32 $b ($p+36) $row[4]
    }
    $e=1024
    N0T-Put32 $b ($e+12) 8272;N0T-Put32 $b ($e+16) 1
    N0T-Put32 $b ($e+20) 2;N0T-Put32 $b ($e+24) 2
    N0T-Put32 $b ($e+28) 8232;N0T-Put32 $b ($e+32) 8240;N0T-Put32 $b ($e+36) 8248
    N0T-Put32 $b ($e+40) 4112;N0T-Put32 $b ($e+44) 4128
    N0T-Put32 $b ($e+48) 8304;N0T-Put32 $b ($e+52) 8336
    N0T-Put16 $b ($e+56) 0;N0T-Put16 $b ($e+58) 1
    N0T-Ascii $b ($e+80) $spec.dll
    N0T-Ascii $b ($e+112) 'DxcCreateInstance';N0T-Ascii $b ($e+144) 'DxcCreateInstance2'
    $im=1536
    for($i=0;$i-lt$spec.imports.Count;$i++){
        $p=$im+20*$i;$thunk=14080+8*$i;$nm=12800+64*$i
        N0T-Put32 $b $p $thunk;N0T-Put32 $b ($p+12) $nm;N0T-Put32 $b ($p+16) $thunk
        N0T-Ascii $b ($im+512+64*$i) $spec.imports[$i]
    }
    return ,$b
}
function N0T-Refuse([byte[]]$source,[string]$role,[bool]$synthetic,[scriptblock]$mutation,[string]$code){
    $b=[byte[]]$source.Clone()
    & $mutation $b
    $seen=$false
    try { $null=N0-Inspect $b $role $synthetic }
    catch [InvalidOperationException] { $seen=$_.Exception.Message-ceq$code }
    N0-Need $seen 'N0_TEST_REFUSAL'
}
function Invoke-N0PureFixture {
    $baseCompiler=N0T-Fixture 'DXCOMPILER';$baseIl=N0T-Fixture 'DXIL'
    $positive=0
    foreach($row in @(@('DXCOMPILER',$baseCompiler,14,'be4fec7db470fcdec5897c7482b3c5994d4402efa8a81075ae4c4c593cf2bb70'),
                       @('DXIL',$baseIl,10,'0a7b12468e2d14adba311148580601a4fc58684d7546641ac64edb5b3197738d'))){
        $role=$row[0];$b=$row[1]
        N0-Need ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()-ceq$row[3]) 'N0_TEST_KAT_SHA'
        $x=N0-Inspect $b $role $true
        N0-Need ($x.role-ceq$role -and $x.bytes-eq4096 -and $x.sections-eq3 -and $x.nominalImports-eq$row[2] -and
            $x.delay-eq0 -and $x.certificateBytes-eq0 -and $x.synthetic -and $x.fullLoader-ceq'UNASSESSED' -and
            $x.rights-ceq'UNASSESSED' -and $x.export.functions-eq2 -and $x.export.names-eq2 -and
            $x.export.nameIndex-eq0 -and $x.export.eatIndex-eq0 -and $x.export.ordinal-eq1 -and
            $x.export.rva-eq4112 -and $x.export.direct) 'N0_TEST_POSITIVE'
        $positive++
    }
    $refused=0
    $cases=@(
        @('MZ',{param($b)$b[0]=0},'N0_PE_EXTENT_MZ'),
        @('CLASS',{param($b)N0T-Put16 $b 150 2},'N0_PE_DLL_CLASS'),
        @('VIRTUAL_ALIAS',{param($b)N0T-Put32 $b 444 4096},'N0_INTERVAL_OVERLAP'),
        @('RAW_ALIAS',{param($b)N0T-Put32 $b 452 512},'N0_INTERVAL_OVERLAP'),
        @('DELAY',{param($b)N0T-Put32 $b 368 12288},'N0_DELAY_CERT_GEOMETRY'),
        @('CERT',{param($b)N0T-Put32 $b 296 3500},'N0_SYNTHETIC_CERT'),
        @('DIRECTORY_ALIAS',{param($b)N0T-Put32 $b 272 8192},'N0_INTERVAL_OVERLAP'),
        @('IMPORT_ORDER',{param($b)N0T-Put32 $b 1548 12864},'N0_IMPORT_FIXED_ORDER'),
        @('IMPORT_NO_TERMINAL',{param($b)N0T-Put32 $b 1748 12800},'N0_IMPORT_TERMINAL'),
        @('IMPORT_IAT',{param($b)N0T-Put32 $b 1552 4294967295},'N0_RVA'),
        @('IMPORT_NAME',{param($b)$b[2048]=88},'N0_IMPORT_FIXED_ORDER'),
        @('EXPORT_FLAGS',{param($b)N0T-Put32 $b 1024 1},'N0_EXPORT_FLAGS'),
        @('EXPORT_COUNT',{param($b)N0T-Put32 $b 1040 65535},'N0_EXPORT_COUNT'),
        @('EXPORT_DLL',{param($b)$b[1104]=88},'N0_EXPORT_DLL'),
        @('EXPORT_MISSING',{param($b)$b[1136]=65},'N0_EXPORT_UNIQUE_TARGET'),
        @('EXPORT_DUPLICATE',{param($b)N0T-Put32 $b 1076 8304},'N0_EXPORT_NAME_ORDER'),
        @('EXPORT_ALIAS',{param($b)N0T-Put16 $b 1082 0},'N0_EXPORT_UNIQUE_TARGET'),
        @('EXPORT_RVA_ALIAS',{param($b)N0T-Put32 $b 1068 4112},'N0_EXPORT_RVA_ALIAS'),
        @('EXPORT_ORDINAL',{param($b)N0T-Put16 $b 1080 2},'N0_EXPORT_ORDINAL'),
        @('EXPORT_FORWARD',{param($b)N0T-Put32 $b 1064 8304},'N0_EXPORT_NO_FORWARDER'),
        @('EXPORT_UNMAPPED',{param($b)N0T-Put32 $b 1064 4294967295},'N0_RVA_MISSING'),
        @('EXPORT_NONEXEC',{param($b)N0T-Put32 $b 1064 12288},'N0_EXPORT_EXECUTABLE_CODE'),
        @('EXPORT_OVERLAP',{param($b)N0T-Put32 $b 1076 8305},'N0_INTERVAL_OVERLAP'),
        @('EXPORT_STRING_END',{param($b)N0T-Put32 $b 1072 8703;$b[1535]=65},'N0_STRING_TERMINATOR')
    )
    foreach($row in $cases){
        N0T-Refuse $baseIl 'DXIL' $true $row[1] $row[2]
        $refused++
    }
    N0T-Refuse $baseIl 'OTHER' $true {param($b)} 'N0_FIXED_ROLE';$refused++
    N0T-Refuse $baseIl 'DXIL' $false {param($b)} 'N0_PE_EXTENT_MZ';$refused++
    N0-Need ($positive-eq2 -and $refused-eq26) 'N0_TEST_CENSUS'
    [Console]::WriteLine('RAM_R7A_N0_PURE PASS positive=2 refused=26 exact_bytes=8192 roles=2 exports=2 imports=24 loader=NO native=NO target=NO device=NO rights=UNASSESSED')
}
