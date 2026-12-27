function DF-DecodeRuntimeMember($data,$plainSize) {
    # Private selected full-member path; exact measured caller geometry first.
    # No footprint trace and no installation, loader or body export.
    DF-Need ($data-is[byte[]] -and $data.Length-ge1 -and $data.Length-le187720) 'INPUT_EXTENT'
    DF-Need ($plainSize-is[int] -and $plainSize-ge1 -and $plainSize-le564664) 'OUTPUT_EXTENT'
    $bits=@{data=$data;at=0;limit=$data.Length*8}
    $output=[byte[]]::new($plainSize);$used=0;$blocks=0;$fixed=$null;$pass=$false
    try {
        while($true){
            DF-Need ($blocks-lt256) 'BLOCK_CAP'
            $blocks++
            $final=DF-Read $bits 1
            $kind=DF-Read $bits 2
            if($kind-eq0){
                # Stored block alignment and final unused bits are ignored,
                # not silently widened to an additional complete octet.
                $null=DF-Read $bits ((0-$bits.at)-band7)
                $length=DF-Read $bits 16
                $complement=DF-Read $bits 16
                DF-Need (($length-bxor$complement)-eq65535) 'STORED_COMPLEMENT'
                DF-Need ($length-le$plainSize-$used) 'OUTPUT_CAP'
                DF-Need (($bits.at-band7)-eq0 -and $length-ge0 -and $length-le65535) 'STORED_GEOMETRY'
                DF-Need ($length-le(($bits.limit-$bits.at)-shr3)) 'TRUNCATED'
                [Array]::Copy($data,($bits.at-shr3),$output,$used,$length)
                $bits.at+=8*$length;$used+=$length
            }elseif($kind-eq1 -or $kind-eq2){
                if($kind-eq1){
                    if($null-eq$fixed){$fixed=DF-FixedTrees}
                    $trees=$fixed
                }else{$trees=DF-DynamicTrees $bits}
                while($true){
                    $symbol=DF-Symbol $bits $trees.literal
                    if($symbol-lt256){
                        DF-Need ($used-lt$plainSize) 'OUTPUT_CAP'
                        $output[$used]=[byte]$symbol;$used++
                    }elseif($symbol-eq256){break}
                    else{
                        $length=DF-Length $bits $symbol
                        DF-Need ($null-ne$trees.distance) 'DISTANCE_TREE_EMPTY'
                        $distSymbol=DF-Symbol $bits $trees.distance
                        $distance=DF-Distance $bits $distSymbol
                        DF-Need ($distance-le$used) 'BACK_REFERENCE'
                        DF-Need ($length-le$plainSize-$used) 'OUTPUT_CAP'
                        for($i=0;$i-lt$length;$i++){
                            $output[$used]=$output[$used-$distance];$used++
                        }
                    }
                }
            }else{throw [IO.InvalidDataException]::new('BTYPE')}
            if($final-ne0){break}
        }
        DF-Need ($used-eq$plainSize) 'OUTPUT_EXACT'
        DF-Need ((($bits.at+7)-shr3)-eq$data.Length) 'TRAILING_OCTETS'
        $receipt=@{plain=$output;consumedBits=[int]$bits.at;blocks=[int]$blocks}
        $pass=$true
        return ,$receipt
    }finally{
        # No partial output leaves the function on refusal. The array is
        # managed and bounded; no deterministic allocator/RSS claim.
        if(-not $pass){[Array]::Clear($output,0,$output.Length)}
    }
}
# Original selected runtime member metadata. Scope: inert bytes only.
# No loader, package extraction, signature, installation, rights or target.
function B1-Need([bool]$ok,[string]$reason){
    if(-not$ok){throw [IO.InvalidDataException]::new($reason)}
}
function B1-Sha([byte[]]$data){
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)).ToLowerInvariant()
}
function B1-Range([byte[]]$data,[long]$at,[long]$n){
    B1-Need ($at-ge0 -and $n-ge0 -and $at-le$data.LongLength -and $n-le$data.LongLength-$at) 'B1_RANGE'
}
function B1-U16([byte[]]$data,[long]$at){
    B1-Range $data $at 2
    return [long][BitConverter]::ToUInt16($data,[int]$at)
}
function B1-U32([byte[]]$data,[long]$at){
    B1-Range $data $at 4
    return [long][BitConverter]::ToUInt32($data,[int]$at)
}
function B1-Bytes([byte[]]$data,[long]$at,[int]$n){
    B1-Range $data $at $n
    $copy=[byte[]]::new($n)
    [Array]::Copy($data,[int]$at,$copy,0,$n)
    return ,$copy
}
function B1-Interval([long]$at,[long]$n){
    B1-Need ($at-ge0 -and $n-gt0 -and $at-le4294967296L-$n) 'B1_INTERVAL'
    return [pscustomobject]@{start=$at;end=$at+$n}
}
function B1-Disjoint($ranges){
    $last=0L
    foreach($r in ($ranges|Sort-Object -Property start,end)){
        B1-Need ($r.start-ge$last -and $r.end-gt$r.start) 'B1_OVERLAP'
        $last=$r.end
    }
}
function B1-Outside($range,$others){
    foreach($r in $others){
        B1-Need ($range.end-le$r.start -or $range.start-ge$r.end) 'B1_STRUCTURAL_ALIAS'
    }
}
function B1-Crc32([byte[]]$data){
    B1-Need ($data.Length-ge1 -and $data.Length-le564664) 'B1_CRC_EXTENT'
    $table=[uint32[]]::new(256)
    for($i=0;$i-lt256;$i++){
        $v=[uint32]$i
        for($b=0;$b-lt8;$b++){
            if(($v-band1)-ne0){$v=[uint32](($v-shr1)-bxor[uint32]3988292384)}
            else{$v=[uint32]($v-shr1)}
        }
        $table[$i]=$v
    }
    $crc=[uint32]4294967295
    foreach($byte in $data){
        $crc=[uint32](($crc-shr8)-bxor$table[($crc-bxor[uint32]$byte)-band255])
    }
    return [uint32]($crc-bxor[uint32]4294967295)
}
function B1-VersionParts([string]$text){
    B1-Need ($text-cmatch'\A(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){3}\z') 'B1_VERSION_GRAMMAR'
    $parts=[int[]]::new(4);$i=0
    foreach($value in $text.Split('.')){
        $n=[int]::Parse($value,[Globalization.CultureInfo]::InvariantCulture)
        B1-Need ($n-ge0 -and $n-le65535) 'B1_VERSION_COMPONENT'
        $parts[$i]=$n;$i++
    }
    return ,$parts
}
function B1-VCompare([int[]]$a,[int[]]$b){
    B1-Need ($a.Length-eq4 -and $b.Length-eq4) 'B1_VERSION_SHAPE'
    for($i=0;$i-lt4;$i++){
        if($a[$i]-lt$b[$i]){return -1}
        if($a[$i]-gt$b[$i]){return 1}
    }
    return 0
}
function B1-Manifest([byte[]]$data){
    B1-Need ($data.Length-ge1 -and $data.Length-le4096) 'B1_XML_EXTENT'
    $at=0
    if($data.Length-ge3 -and $data[0]-eq239 -and $data[1]-eq187 -and $data[2]-eq191){$at=3}
    $strict=[Text.UTF8Encoding]::new($false,$true)
    $text=$strict.GetString($data,$at,$data.Length-$at)
    B1-Need ($text.Length-ge1 -and $text[0]-ne[char]0xFEFF) 'B1_XML_BOM'
    foreach($ch in $text.ToCharArray()){
        B1-Need (-not [char]::IsControl($ch) -or $ch-eq[char]9 -or $ch-eq[char]10 -or $ch-eq[char]13) 'B1_XML_CONTROL'
    }
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=16384
    $nodes=0
    # First bounded streaming pass, before building the targeted tree.
    $sr=[IO.StringReader]::new($text)
    $reader=$null
    try{
        $reader=[Xml.XmlReader]::Create($sr,$settings)
        while($reader.Read()){
            $nodes++
            B1-Need ($nodes-le256 -and $reader.Depth-le16 -and $reader.Value.Length-le4096) 'B1_XML_BOUND'
            if($reader.NodeType-eq[Xml.XmlNodeType]::Element){
                B1-Need ($reader.AttributeCount-le24 -and $reader.Name.Length-le256) 'B1_XML_ATTRIBUTE_COUNT'
                $count=$reader.AttributeCount
                for($i=0;$i-lt$count;$i++){
                    $reader.MoveToAttribute($i)
                    B1-Need ($reader.Name.Length-le256 -and $reader.Value.Length-le4096) 'B1_XML_ATTRIBUTE'
                }
                if($count-gt0){$null=$reader.MoveToElement()}
            }
        }
    }finally{
        if($null-ne$reader){$reader.Dispose()}
        $sr.Dispose()
    }
    $sr=[IO.StringReader]::new($text);$reader=$null
    try{
        $reader=[Xml.XmlReader]::Create($sr,$settings)
        $doc=[Xml.Linq.XDocument]::Load($reader,[Xml.Linq.LoadOptions]::PreserveWhitespace)
    }finally{
        if($null-ne$reader){$reader.Dispose()}
        $sr.Dispose()
    }
    if($null-ne$doc.Declaration){
        B1-Need ($doc.Declaration.Version-ceq'1.0' -and ([string]::IsNullOrEmpty($doc.Declaration.Encoding) -or
                 [StringComparer]::OrdinalIgnoreCase.Equals($doc.Declaration.Encoding,'utf-8'))) 'B1_XML_DECLARATION'
    }
    $ns='http://schemas.microsoft.com/appx/manifest/foundation/windows10'
    $root=$doc.Root
    B1-Need ($null-ne$root -and $root.Name.LocalName-ceq'Package' -and $root.Name.NamespaceName-ceq$ns) 'B1_XML_ROOT'
    $ids=@($root.Elements()|Where-Object {$_.Name.LocalName-ceq'Identity'})
    $props=@($root.Elements()|Where-Object {$_.Name.LocalName-ceq'Properties'})
    $apps=@($root.Elements()|Where-Object {$_.Name.LocalName-ceq'Applications'})
    B1-Need ($ids.Count-eq1 -and $props.Count-eq1 -and $apps.Count-eq0 -and
             $ids[0].Name.NamespaceName-ceq$ns -and $props[0].Name.NamespaceName-ceq$ns) 'B1_XML_DIRECT'
    $framework=@($props[0].Elements()|Where-Object {$_.Name.LocalName-ceq'Framework'})
    B1-Need ($framework.Count-eq1 -and $framework[0].Name.NamespaceName-ceq$ns -and
             -not$framework[0].HasElements -and $framework[0].Value-ceq'true') 'B1_XML_FRAMEWORK'
    $kv=@{}
    foreach($key in @('Name','Publisher','ProcessorArchitecture','Version')){
        $attr=$ids[0].Attribute([Xml.Linq.XName]::Get($key))
        B1-Need ($null-ne$attr) 'B1_XML_IDENTITY_ATTRIBUTE'
        $kv.Add($key,$attr.Value)
    }
    B1-Need ($kv.Name-ceq'Microsoft.VCLibs.140.00.UWPDesktop' -and $kv.Publisher-ceq'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -and
             $kv.ProcessorArchitecture-ceq'x64') 'B1_XML_IDENTITY'
    $ver=B1-VersionParts $kv.Version
    B1-Need ((B1-VCompare $ver @(14,0,33728,0))-ge0) 'B1_XML_MIN_VERSION'
    return [pscustomobject]@{version=($ver-join'.');architecture='x64';identity=1;framework=1;nodes=$nodes}
}
function B1-PE($data){
    B1-Need ($data-is[byte[]] -and [BitConverter]::IsLittleEndian -and $data.LongLength-ge512 -and $data.LongLength-le564664 -and
             $data[0]-eq77 -and $data[1]-eq90) 'B1_PE_MZ'
    $o=B1-U32 $data 60
    B1-Need ($o-ge64 -and $o-le4096 -and (B1-U32 $data $o)-eq17744 -and
             (B1-U16 $data ($o+4))-eq34404 -and (B1-U16 $data ($o+20))-eq240) 'B1_PE_HEADER'
    $count=B1-U16 $data ($o+6);$chars=B1-U16 $data ($o+22);$op=$o+24
    B1-Need ($count-ge1 -and $count-le96 -and ($chars-band8194L)-eq8194L -and
             (B1-U16 $data $op)-eq523 -and (B1-U32 $data ($op+108))-eq16) 'B1_PE_CLASS'
    $heads=B1-U32 $data ($op+60);$sectionsAt=$op+240
    B1-Need ($sectionsAt+40*$count-le$heads -and $heads-le$data.LongLength) 'B1_PE_HEADER_EXTENT'
    $sections=[Collections.Generic.List[object]]::new()
    $physical=[Collections.Generic.List[object]]::new();$virtual=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$count;$i++){
        $p=$sectionsAt+40*$i
        $vs=B1-U32 $data ($p+8);$va=B1-U32 $data ($p+12)
        $rs=B1-U32 $data ($p+16);$rp=B1-U32 $data ($p+20)
        $flags=B1-U32 $data ($p+36);$vspan=[Math]::Max($vs,$rs)
        B1-Need ($va-gt0 -and $vspan-gt0 -and $vspan-le4294967296L-$va) 'B1_PE_VIRTUAL'
        $virtual.Add((B1-Interval $va $vspan))
        if($rs-gt0){
            B1-Need ($rp-ge$heads) 'B1_PE_RAW_HEADER';B1-Range $data $rp $rs
            $physical.Add((B1-Interval $rp $rs))
        }
        $backed=if($vs-gt0){[Math]::Min($vs,$rs)}else{$rs}
        $sections.Add([pscustomobject]@{va=$va;raw=$rp;backed=$backed;flags=$flags})
    }
    B1-Disjoint $physical;B1-Disjoint $virtual
    $exp=[pscustomobject]@{rva=(B1-U32 $data ($op+112));size=(B1-U32 $data ($op+116))}
    $res=[pscustomobject]@{rva=(B1-U32 $data ($op+128));size=(B1-U32 $data ($op+132))}
    $pe=[pscustomobject]@{raw=$data;sections=$sections.ToArray();export=$exp;resource=$res}
    B1-Need ($exp.rva-gt0 -and $exp.size-ge40 -and $exp.size-le2097152 -and
             $res.rva-gt0 -and $res.size-ge48 -and $res.size-le2097152) 'B1_PE_DIRECTORY'
    $null=B1-Map $pe $exp.rva $exp.size;$null=B1-Map $pe $res.rva $res.size
    B1-Disjoint @((B1-Interval $exp.rva $exp.size),(B1-Interval $res.rva $res.size))
    return $pe
}
function B1-Map($pe,[long]$rva,[long]$n){
    B1-Need ($rva-gt0 -and $rva-le4294967295L -and $n-gt0 -and $n-le4294967296L-$rva) 'B1_PE_RVA'
    $found=$null
    foreach($section in $pe.sections){
        if($rva-ge$section.va -and $rva-$section.va-lt$section.backed){
            $offset=$rva-$section.va
            B1-Need ($null-eq$found -and $n-le$section.backed-$offset) 'B1_PE_RVA_ALIAS'
            $found=[pscustomobject]@{at=$section.raw+$offset;remain=$section.backed-$offset;flags=$section.flags}
        }
    }
    B1-Need ($null-ne$found) 'B1_PE_RVA_MISSING'
    B1-Range $pe.raw $found.at $n
    return $found
}
function B1-Within($pe,$directory,[long]$rva,[long]$n){
    B1-Need ($rva-ge$directory.rva -and $rva-$directory.rva-le$directory.size -and
             $n-gt0 -and $n-le$directory.size-($rva-$directory.rva)) 'B1_DIRECTORY_RANGE'
    return (B1-Map $pe $rva $n)
}
function B1-ResourceRows($pe,$dir,[long]$relative,$intervals){
    B1-Need ($relative-ge0 -and $relative-le$dir.size-16) 'B1_RESOURCE_OFFSET'
    $rva=$dir.rva+$relative
    $p=B1-Within $pe $dir $rva 16
    $named=B1-U16 $pe.raw ($p.at+12);$ids=B1-U16 $pe.raw ($p.at+14);$count=$named+$ids
    B1-Need ($count-ge1 -and $count-le128 -and 16+8*$count-le$dir.size-$relative) 'B1_RESOURCE_COUNT'
    $whole=B1-Within $pe $dir $rva (16+8*$count)
    $intervals.Add((B1-Interval $rva (16+8*$count)))
    $rows=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$count;$i++){
        $name=B1-U32 $pe.raw ($whole.at+16+8*$i);$target=B1-U32 $pe.raw ($whole.at+20+8*$i)
        $isNamed=($name-band2147483648L)-ne0;$directory=($target-band2147483648L)-ne0
        $id=$name-band2147483647L
        B1-Need ($isNamed-eq($i-lt$named) -and ($isNamed -or $id-le65535)) 'B1_RESOURCE_ORDER'
        $rows.Add([pscustomobject]@{named=$isNamed;id=$id;directory=$directory;offset=$target-band2147483647L})
    }
    return $rows.ToArray()
}
function B1-FixedVersion($pe,$dir,[long]$rva,[long]$size){
    B1-Need ($size-ge92 -and $size-le65536) 'B1_VERSION_LEAF_EXTENT'
    $p=B1-Within $pe $dir $rva $size
    $o=$p.at;$rootLen=B1-U16 $pe.raw $o
    B1-Need ($rootLen-ge92 -and $rootLen-le$size -and $size-$rootLen-le3 -and
             (B1-U16 $pe.raw ($o+2))-eq52 -and (B1-U16 $pe.raw ($o+4))-eq0 -and
             ($rva-band3)-eq0) 'B1_VERSION_ROOT'
    $key='VS_VERSION_INFO'
    for($i=0;$i-lt$key.Length;$i++){
        B1-Need ((B1-U16 $pe.raw ($o+6+2*$i))-eq[int]$key[$i]) 'B1_VERSION_KEY'
    }
    B1-Need ((B1-U16 $pe.raw ($o+36))-eq0 -and (B1-U16 $pe.raw ($o+38))-eq0) 'B1_VERSION_PADDING'
    for($i=$rootLen;$i-lt$size;$i++){B1-Need ($pe.raw[$o+$i]-eq0) 'B1_VERSION_LEAF_PADDING'}
    $fixed=[long[]]::new(13)
    for($i=0;$i-lt13;$i++){$fixed[$i]=B1-U32 $pe.raw ($o+40+4*$i)}
    B1-Need ($fixed[0]-eq4277077181L -and $fixed[1]-eq65536 -and
             $fixed[9]-eq2 -and $fixed[10]-eq0 -and
             ($fixed[7]-band$fixed[6])-eq$fixed[7]) 'B1_VERSION_FIXED'
    $file=[int[]]@(($fixed[2]-shr16),($fixed[2]-band65535),($fixed[3]-shr16),($fixed[3]-band65535))
    $product=[int[]]@(($fixed[4]-shr16),($fixed[4]-band65535),($fixed[5]-shr16),($fixed[5]-band65535))
    return [pscustomobject]@{file=$file;product=$product;fixedSha256=(B1-Sha (B1-Bytes $pe.raw ($o+40) 52))}
}
function B1-ResourceVersion($pe){
    $dir=$pe.resource
    $intervals=[Collections.Generic.List[object]]::new()
    $root=@(B1-ResourceRows $pe $dir 0 $intervals)
    $types=@($root|Where-Object {-not$_.named -and $_.id-eq16})
    B1-Need ($types.Count-eq1 -and $types[0].directory -and $types[0].offset-gt0) 'B1_RESOURCE_TYPE'
    $names=@(B1-ResourceRows $pe $dir $types[0].offset $intervals)
    B1-Need ($names.Count-eq1 -and -not$names[0].named -and $names[0].id-eq1 -and
             $names[0].directory -and $names[0].offset-gt0) 'B1_RESOURCE_ID'
    $langs=@(B1-ResourceRows $pe $dir $names[0].offset $intervals)
    B1-Need ($langs.Count-ge1 -and $langs.Count-le8) 'B1_RESOURCE_LANGS'
    $seen=[Collections.Generic.HashSet[long]]::new();$version=$null
    foreach($lang in $langs){
        B1-Need (-not$lang.named -and -not$lang.directory -and $lang.offset-gt0 -and $seen.Add($lang.id)) 'B1_RESOURCE_LANG'
        $entryRva=$dir.rva+$lang.offset
        $entry=B1-Within $pe $dir $entryRva 16
        $intervals.Add((B1-Interval $entryRva 16))
        $rva=B1-U32 $pe.raw $entry.at;$size=B1-U32 $pe.raw ($entry.at+4)
        B1-Need ((B1-U32 $pe.raw ($entry.at+12))-eq0) 'B1_RESOURCE_RESERVED'
        $fixed=B1-FixedVersion $pe $dir $rva $size
        $intervals.Add((B1-Interval $rva $size))
        if($null-eq$version){$version=$fixed}
        else{B1-Need ($version.fixedSha256-ceq$fixed.fixedSha256) 'B1_VERSION_LANG_MISMATCH'}
    }
    B1-Disjoint $intervals
    return [pscustomobject]@{fileVersion=($version.file-join'.');productVersion=($version.product-join'.');
        fixedSha256=$version.fixedSha256;languages=$langs.Count;
        directoryRelation=(B1-VCompare $version.file @(14,52,37025,0));
        linkRelation=(B1-VCompare $version.file @(14,52,37032,0))}
}
function B1-ImportNames([string]$role){
    switch -CaseSensitive ($role){
        'MSVCP140' {return [pscustomobject]@{dll='MSVCP140.dll';names=@('?_Xlength_error@std@@YAXPEBD@Z')}}
        'VCRUNTIME140' {return [pscustomobject]@{dll='VCRUNTIME140.dll';names=@('__current_exception','__current_exception_context',
            'memcpy','memset','__std_terminate','__std_exception_copy','__std_exception_destroy','_CxxThrowException','__C_specific_handler')}}
        'VCRUNTIME140_1' {return [pscustomobject]@{dll='VCRUNTIME140_1.dll';names=@('__CxxFrameHandler4')}}
        default {throw [IO.InvalidDataException]::new('B1_RUNTIME_ROLE')}
    }
}
function B1-ExportString($pe,$dir,[long]$rva,$structs){
    $p=B1-Within $pe $dir $rva 1
    $cap=[Math]::Min(513L,[Math]::Min($p.remain,$dir.size-($rva-$dir.rva)))
    $n=0
    while($n-lt$cap -and $pe.raw[$p.at+$n]-ne0){
        $value=$pe.raw[$p.at+$n]
        B1-Need ($value-ge33 -and $value-le126) 'B1_EXPORT_ASCII'
        $n++
    }
    B1-Need ($n-ge1 -and $n-le512 -and $n-lt$cap) 'B1_EXPORT_STRING_END'
    B1-Outside (B1-Interval $rva ($n+1)) $structs
    return [Text.Encoding]::ASCII.GetString($pe.raw,[int]$p.at,[int]$n)
}
function B1-Forwarder([string]$text){
    B1-Need ($text.Length-ge3 -and $text.Length-le512) 'B1_FORWARDER_EXTENT'
    foreach($ch in $text.ToCharArray()){
        B1-Need ([int]$ch-ge33 -and [int]$ch-le126) 'B1_FORWARDER_ASCII'
    }
    $split=$text.IndexOf('.')
    B1-Need ($split-ge1 -and $split-eq$text.LastIndexOf('.') -and $split-lt$text.Length-1) 'B1_FORWARDER_SEPARATOR'
    $module=$text.Substring(0,$split);$symbol=$text.Substring($split+1)
    B1-Need ($module-cmatch'\A[A-Za-z0-9_-]{1,128}\z' -and $symbol.Length-ge1 -and
             $symbol.Length-le383 -and $symbol.IndexOfAny([char[]]@('/','\',':'))-lt0) 'B1_FORWARDER_GRAMMAR'
    $kind='FORWARDED_NAMED';$ordinal=0L;$symbolSha='NONE'
    if($symbol.StartsWith('#',[StringComparison]::Ordinal)){
        B1-Need ($symbol-cmatch'\A#[1-9][0-9]{0,4}\z') 'B1_FORWARDER_ORDINAL'
        $ordinal=[long]::Parse($symbol.Substring(1),[Globalization.CultureInfo]::InvariantCulture)
        B1-Need ($ordinal-ge1 -and $ordinal-le65535) 'B1_FORWARDER_ORDINAL'
        $kind='FORWARDED_ORDINAL'
    }else{
        $symbolSha=B1-Sha ([Text.Encoding]::ASCII.GetBytes($symbol))
    }
    return [pscustomobject]@{kind=$kind;forwarderSha256=(B1-Sha ([Text.Encoding]::ASCII.GetBytes($text)));
        moduleSha256=(B1-Sha ([Text.Encoding]::ASCII.GetBytes($module)));symbolSha256=$symbolSha;
        forwarderOrdinal=$ordinal;resolution='UNASSESSED'}
}
function B1-Exports($pe,[string]$role){
    $expected=B1-ImportNames $role
    $wanted=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($name in $expected.names){B1-Need ($wanted.Add($name)) 'B1_IMPORT_DUPLICATE'}
    $dir=$pe.export;$p=B1-Within $pe $dir $dir.rva 40
    B1-Need ((B1-U32 $pe.raw $p.at)-eq0) 'B1_EXPORT_FLAGS'
    $base=B1-U32 $pe.raw ($p.at+16);$functions=B1-U32 $pe.raw ($p.at+20);$names=B1-U32 $pe.raw ($p.at+24)
    B1-Need ($base-ge1 -and $base-le65535 -and $functions-ge1 -and $functions-le16384 -and
             $names-ge1 -and $names-le16384 -and $functions-1-le65535-$base) 'B1_EXPORT_COUNT'
    $eatRva=B1-U32 $pe.raw ($p.at+28);$nameRva=B1-U32 $pe.raw ($p.at+32);$ordRva=B1-U32 $pe.raw ($p.at+36)
    $eat=B1-Within $pe $dir $eatRva (4*$functions)
    $ptrs=B1-Within $pe $dir $nameRva (4*$names)
    $ords=B1-Within $pe $dir $ordRva (2*$names)
    $structs=@((B1-Interval $dir.rva 40),(B1-Interval $eatRva (4*$functions)),
        (B1-Interval $nameRva (4*$names)),(B1-Interval $ordRva (2*$names)))
    B1-Disjoint $structs
    $dll=B1-ExportString $pe $dir (B1-U32 $pe.raw ($p.at+12)) $structs
    B1-Need ([StringComparer]::OrdinalIgnoreCase.Equals($dll,$expected.dll)) 'B1_EXPORT_DLL_NAME'
    $previous=$null;$rows=[Collections.Generic.List[object]]::new()
    $found=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$direct=0;$forwarded=0
    for($i=0;$i-lt$names;$i++){
        $name=B1-ExportString $pe $dir (B1-U32 $pe.raw ($ptrs.at+4*$i)) $structs
        B1-Need ($null-eq$previous -or [StringComparer]::Ordinal.Compare($previous,$name)-lt0) 'B1_EXPORT_NAME_ORDER'
        $previous=$name
        $index=B1-U16 $pe.raw ($ords.at+2*$i)
        B1-Need ($index-lt$functions) 'B1_EXPORT_INDEX'
        if(-not$wanted.Contains($name)){continue}
        B1-Need ($found.Add($name)) 'B1_EXPORT_DUPLICATE'
        $target=B1-U32 $pe.raw ($eat.at+4*$index)
        B1-Need ($target-gt0) 'B1_EXPORT_ZERO'
        $route=$null
        if($target-ge$dir.rva -and $target-$dir.rva-lt$dir.size){
            $text=B1-ExportString $pe $dir $target $structs
            $route=B1-Forwarder $text
            $forwarded++
        }else{
            $mapped=B1-Map $pe $target 1
            B1-Need (($mapped.flags-band536870944L)-eq536870944L) 'B1_EXPORT_DIRECT_FLAGS'
            $route=[pscustomobject]@{kind='DIRECT_FILEBACKED_EXECUTABLE';forwarderSha256='NONE';moduleSha256='NONE';
                symbolSha256='NONE';forwarderOrdinal=0;resolution='UNASSESSED'}
            $direct++
        }
        $rows.Add([pscustomobject]@{nameSha256=(B1-Sha ([Text.Encoding]::ASCII.GetBytes($name)));nameIndex=$i;
            eatIndex=$index;ordinal=$base+$index;rva=$target;route=$route})
    }
    B1-Need ($found.SetEquals($wanted) -and $rows.Count-eq$expected.names.Count -and
             $direct+$forwarded-eq$rows.Count) 'B1_EXPORT_MISSING'
    return [pscustomobject]@{functions=$functions;names=$names;direct=$direct;forwarded=$forwarded;rows=$rows.ToArray()}
}
function B1-RuntimeMetadata([byte[]]$data,[string]$role){
    $pe=B1-PE $data
    $version=B1-ResourceVersion $pe
    $exports=B1-Exports $pe $role
    return [pscustomobject]@{version=$version;exports=$exports;runtime='UNASSESSED';rights='UNASSESSED'}
}
# Exact historic complete raw APPX geometry; all rows required before selected decoding.
function B1-NameClass([string]$name){
    switch -CaseSensitive ($name){
        'AppxManifest.xml' {'MANIFEST';break}
        'AppxBlockMap.xml' {'BLOCKMAP';break}
        'AppxSignature.p7x' {'SIGNATURE';break}
        '[Content_Types].xml' {'CONTENT_TYPES';break}
        'msvcp140.dll' {'MSVCP140';break}
        'msvcp140_1.dll' {'MSVCP140_1';break}
        'msvcp140_2.dll' {'MSVCP140_2';break}
        'msvcp140_atomic_wait.dll' {'MSVCP140_ATOMIC_WAIT';break}
        'msvcp140_codecvt_ids.dll' {'MSVCP140_CODECVT_IDS';break}
        'vcruntime140.dll' {'VCRUNTIME140';break}
        'vcruntime140_1.dll' {'VCRUNTIME140_1';break}
        'concrt140.dll' {'CONCRT140';break}
        'vcomp140.dll' {'VCOMP140';break}
        default {'OTHER'}
    }
}
function B1-ExpectedRows {
    $json=@'
[{"ordinal":0,"role":"CONCRT140","nameSHA256":"d6811995e78471112d15f69cdfc3cac9aa325ac3de79550874f3a9780421cfb3","version":45,"flags":8,"method":8,"plain":312360,"compressed":142145,"crc":"90be4901","local":0,"data":43,"descriptor":24},{"ordinal":1,"role":"OTHER","nameSHA256":"ab211233b6576dbb0f8b5826447eeac61e2a833a99ac5d788fbc1a174c3c6ce5","version":45,"flags":8,"method":0,"plain":426,"compressed":426,"crc":"021c6b0c","local":142212,"data":142250,"descriptor":24},{"ordinal":2,"role":"OTHER","nameSHA256":"9489a379ba2d7820f1296d8176df82bc64c8e1f78d8fb3235c1709c730ec0beb","version":45,"flags":8,"method":8,"plain":5583296,"compressed":2740194,"crc":"75f223a7","local":142700,"data":142740,"descriptor":24},{"ordinal":3,"role":"OTHER","nameSHA256":"a881c627bfd9d7f752c20c166ecf99388e0cab0e0733c9b7fef58e7bd3ae3962","version":45,"flags":8,"method":8,"plain":40992,"compressed":18522,"crc":"096a177b","local":2882958,"data":2883001,"descriptor":24},{"ordinal":4,"role":"OTHER","nameSHA256":"6c119408289b5e585d262a03da97d383e7714a724beabb0aa13e402a18516725","version":45,"flags":8,"method":8,"plain":40888,"compressed":18498,"crc":"2a169357","local":2901547,"data":2901590,"descriptor":24},{"ordinal":5,"role":"OTHER","nameSHA256":"b815858a848925e6e3798e4e2092d46b803e5289b5a9fea06afd741b2b29379a","version":45,"flags":8,"method":8,"plain":69664,"compressed":21776,"crc":"b88674ea","local":2920112,"data":2920155,"descriptor":24},{"ordinal":6,"role":"OTHER","nameSHA256":"5bad549da050e56c0e0a8ad4cdd94b9f04c723dcf099f27325b389c5f330f49e","version":45,"flags":8,"method":8,"plain":59936,"compressed":20276,"crc":"fa398540","local":2941955,"data":2941998,"descriptor":24},{"ordinal":7,"role":"OTHER","nameSHA256":"28bce7df96c9bfcc2a11090f6abf0e20ab1b371f4bcdd16a608f665705fc6b06","version":45,"flags":8,"method":8,"plain":68656,"compressed":21413,"crc":"549b2f8e","local":2962298,"data":2962341,"descriptor":24},{"ordinal":8,"role":"OTHER","nameSHA256":"295b2414808347fbe6e68fda722ea9f4c54c8954c81af3101071a4f89b783655","version":45,"flags":8,"method":8,"plain":69664,"compressed":21853,"crc":"a89b4082","local":2983778,"data":2983821,"descriptor":24},{"ordinal":9,"role":"OTHER","nameSHA256":"b3a519c5bf57322379ca9105923ccbf313138a4a465148e0e1f1225a24012d1d","version":45,"flags":8,"method":8,"plain":67512,"compressed":20965,"crc":"56bb8084","local":3005698,"data":3005741,"descriptor":24},{"ordinal":10,"role":"OTHER","nameSHA256":"3b295c381b8992aa0f9ded61fc35fc78aa6ea035a0c86afd0ac65f213c135016","version":45,"flags":8,"method":8,"plain":48568,"compressed":19193,"crc":"4afdca69","local":3026730,"data":3026773,"descriptor":24},{"ordinal":11,"role":"OTHER","nameSHA256":"6b3af6dac3bd8fb4e31bd97f828532779d3cd2a6b786f8932ac946d986911a43","version":45,"flags":8,"method":8,"plain":48064,"compressed":19361,"crc":"b6eeebb4","local":3045990,"data":3046033,"descriptor":24},{"ordinal":12,"role":"OTHER","nameSHA256":"5539dbd7a410784a0942512d0ede72d158de7f9aef115d528b9dc9d3bb5d41ed","version":45,"flags":8,"method":8,"plain":65464,"compressed":21237,"crc":"ea01597a","local":3065418,"data":3065461,"descriptor":24},{"ordinal":13,"role":"OTHER","nameSHA256":"81ca1388b001d1381340bc76be9d16b4b271d172c9a5f8ad42f7d5a8b7dd4e02","version":45,"flags":8,"method":8,"plain":5617600,"compressed":2759960,"crc":"608005e5","local":3086722,"data":3086763,"descriptor":24},{"ordinal":14,"role":"OTHER","nameSHA256":"42837251e53e5a930cdb2b02b8f3ecc53b6b04100e8b96930bfca8fc102c335a","version":45,"flags":8,"method":8,"plain":87072,"compressed":37847,"crc":"c402f46e","local":5846747,"data":5846788,"descriptor":24},{"ordinal":15,"role":"OTHER","nameSHA256":"df89ec0f8cd06c00c3ad0900e136ea096959f4b7bec7fe0107523e74e91a13c4","version":45,"flags":8,"method":8,"plain":87080,"compressed":37850,"crc":"c330d447","local":5884659,"data":5884701,"descriptor":24},{"ordinal":16,"role":"MSVCP140","nameSHA256":"8f61a449213a5ddeb32c4553c86920d4c7df59849084678ec3adb714be47a956","version":45,"flags":8,"method":8,"plain":564664,"compressed":187720,"crc":"e1199d63","local":5922575,"data":5922617,"descriptor":24},{"ordinal":17,"role":"MSVCP140_1","nameSHA256":"5df489e54e70861b36c37d77eadbd07c792d96653a95143815d818afaf5b53a9","version":45,"flags":8,"method":8,"plain":25536,"compressed":13336,"crc":"af8f8b2b","local":6110361,"data":6110405,"descriptor":24},{"ordinal":18,"role":"MSVCP140_2","nameSHA256":"c7be3b1e1cf4e3429e3b14983130981345af0044d054554512fc0faed0e5b348","version":45,"flags":8,"method":8,"plain":258080,"compressed":104246,"crc":"1b3091b4","local":6123765,"data":6123809,"descriptor":24},{"ordinal":19,"role":"MSVCP140_ATOMIC_WAIT","nameSHA256":"953990862a1b3f3ede491f3ad9a227875bf5e6573262775f8ce1797c41632287","version":45,"flags":8,"method":8,"plain":40480,"compressed":21454,"crc":"e386a2f6","local":6228079,"data":6228133,"descriptor":24},{"ordinal":20,"role":"MSVCP140_CODECVT_IDS","nameSHA256":"a7847babac71e71b78c681dd4e73d520b71f65f927e82aa867137506aea62897","version":45,"flags":8,"method":8,"plain":21432,"compressed":11915,"crc":"c017cd7e","local":6249611,"data":6249665,"descriptor":24},{"ordinal":21,"role":"OTHER","nameSHA256":"a0e17738909d158b48db3f02d768fac446931e6c59466006c59ac83d300cbfdb","version":45,"flags":8,"method":8,"plain":400928,"compressed":182682,"crc":"d848a69b","local":6261604,"data":6261646,"descriptor":24},{"ordinal":22,"role":"OTHER","nameSHA256":"335ca83e2ff840bf53a44ed5aa3f939fa97d1f75a1b3e535043dc0b03a122b19","version":45,"flags":8,"method":8,"plain":338976,"compressed":109194,"crc":"889f4f56","local":6444352,"data":6444397,"descriptor":24},{"ordinal":23,"role":"VCOMP140","nameSHA256":"8a709a5298294cb27c907daa9fb14a31e293b7d6d1ca742ae6aa729b7a28d15e","version":45,"flags":8,"method":8,"plain":187424,"compressed":94695,"crc":"2b1ca9f0","local":6553615,"data":6553657,"descriptor":24},{"ordinal":24,"role":"VCRUNTIME140","nameSHA256":"924161a2b45e0026108e497ee57f24cdc674b41e7ab667636bb8620958ead7d3","version":45,"flags":8,"method":8,"plain":109608,"compressed":55498,"crc":"e62d2ee7","local":6648376,"data":6648422,"descriptor":24},{"ordinal":25,"role":"VCRUNTIME140_1","nameSHA256":"a85e08e606579855aaf4f25fafdf214a550127b3be9733912c691a8f2200be05","version":45,"flags":8,"method":8,"plain":39464,"compressed":21737,"crc":"c891f69f","local":6703944,"data":6703992,"descriptor":24},{"ordinal":26,"role":"MANIFEST","nameSHA256":"827a0667d93148dd7821408725bb04b4991960319898ab53df2e414e00b2c269","version":45,"flags":8,"method":8,"plain":1293,"compressed":646,"crc":"ae3b4655","local":6725753,"data":6725799,"descriptor":24},{"ordinal":27,"role":"BLOCKMAP","nameSHA256":"51fc37064c559ddaeb774e26022602d3c59bf4a408a261f129050403bc6c06ab","version":45,"flags":8,"method":8,"plain":19806,"compressed":10250,"crc":"5df324b1","local":6726469,"data":6726515,"descriptor":24},{"ordinal":28,"role":"CONTENT_TYPES","nameSHA256":"9a9c6af92c146f497fa5ff1669ae16692d7ef6d0762aa0e6ff187be242d87eaf","version":20,"flags":0,"method":8,"plain":610,"compressed":290,"crc":"6ea413a2","local":6736789,"data":6736838,"descriptor":0},{"ordinal":29,"role":"OTHER","nameSHA256":"1516682b5a510549e4747e6d7c7e0b03bcaebf3b5d47754518b605897b40a0b7","version":20,"flags":0,"method":8,"plain":16970,"compressed":9868,"crc":"5fa9ed82","local":6737128,"data":6737188,"descriptor":0},{"ordinal":30,"role":"SIGNATURE","nameSHA256":"c0f26032a75b66cb8cd9d5ce2275346b2e37f24b022ff0aa4674057aec7a5cc9","version":20,"flags":0,"method":8,"plain":12213,"compressed":8384,"crc":"e25fd1e0","local":6747056,"data":6747103,"descriptor":0}]
'@
    return ,(ConvertFrom-Json -InputObject $json -NoEnumerate)
}
function B1-CompareTypedRows($rows){
    $expected=B1-ExpectedRows
    B1-Need ($rows.Count-eq31 -and $expected.Count-eq31) 'B1_LAYOUT_COUNT'
    for($i=0;$i-lt31;$i++){
        $r=$rows[$i];$e=$expected[$i]
        foreach($field in @('ordinal','version','flags','method','plain','compressed','local','data','descriptor')){
            $value=$r.$field
            B1-Need ($value-is[int] -or $value-is[long] -or $value-is[uint32] -or $value-is[uint64]) 'B1_LAYOUT_ROW_SHAPE'
        }
        B1-Need ($r.nameSHA256-is[string] -and $r.role-is[string] -and $r.crc-is[string]) 'B1_LAYOUT_ROW_SHAPE'
        B1-Need ($r.ordinal-eq$i -and $e.ordinal-eq$i) 'B1_LAYOUT_ORDINAL'
        B1-Need ($r.nameSHA256-ceq$e.nameSHA256 -and $r.role-ceq$e.role -and
                 $r.version-eq$e.version -and $r.flags-eq$e.flags -and $r.method-eq$e.method -and
                 $r.plain-eq$e.plain -and $r.compressed-eq$e.compressed -and $r.crc-ceq$e.crc -and
                 $r.local-eq$e.local -and $r.data-eq$e.data -and $r.descriptor-eq$e.descriptor) 'B1_LAYOUT_ROW'
    }
}
function B1-CompareMeasuredLayout($layout){
    B1-Need ($null-ne$layout -and $layout.terminal.zip64-eq$true -and
             $layout.terminal.at-eq6755487 -and $layout.terminal.bytes-eq1880 -and
             $layout.terminal.count-eq31 -and $layout.rows.Count-eq31 -and $layout.stored-eq1 -and
             $layout.deflated-eq30 -and $layout.descriptors-eq28 -and
             $layout.totalPlain-eq14304726 -and $layout.totalCompressed-eq6753431) 'B1_LAYOUT_TOTALS'
    $rows=@($layout.rows.Values|Sort-Object -Property ordinal)
    B1-Need ($rows.Count-eq31) 'B1_LAYOUT_COUNT'
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $typed=[Collections.Generic.List[object]]::new()
    foreach($r in $rows){
        B1-Need ($r.name-is[string] -and $r.name.Length-ge1 -and $r.name.Length-le512 -and
                 $r.crc-ge0 -and $r.crc-le4294967295L) 'B1_LAYOUT_ROW_SHAPE'
        $typed.Add([pscustomobject]@{ordinal=$r.ordinal;nameSHA256=(B1-Sha ($utf8.GetBytes($r.name)));
            role=(B1-NameClass $r.name);version=$r.version;flags=$r.flags;method=$r.method;
            plain=$r.plain;compressed=$r.compressed;crc=('{0:x8}' -f [long]$r.crc);
            local=$r.local;data=$r.data;descriptor=$r.descriptor})
    }
    B1-CompareTypedRows ($typed.ToArray())
    return ,$rows
}
function B1-DecodeChecked($compressed,$plainSize,[long]$expectedCrc){
    B1-Need ($expectedCrc-ge0 -and $expectedCrc-le4294967295L) 'B1_CRC_DECLARATION'
    $decoded=$null;$pass=$false
    try{
        $decoded=DF-DecodeRuntimeMember $compressed $plainSize
        B1-Need ($decoded-is[hashtable] -and $decoded.Count-eq3 -and $decoded.plain-is[byte[]] -and
                 $decoded.plain.Length-eq$plainSize -and
                 (($decoded.consumedBits+7)-shr3)-eq$compressed.Length -and
                 $decoded.blocks-ge1 -and $decoded.blocks-le256) 'B1_DECODE_RECEIPT'
        $crc=B1-Crc32 $decoded.plain
        B1-Need ([long]$crc-eq$expectedCrc) 'B1_DECODED_CRC'
        $pass=$true
        return ,$decoded
    }finally{
        if(-not$pass -and $null-ne$decoded -and $decoded.plain-is[byte[]]){
            [Array]::Clear($decoded.plain,0,$decoded.plain.Length)
        }
    }
}
function B1-ObserveSelectedMembers($raw,$layout){
    # Caller separately holds and rechecks the exact stock raw package, SDK and
    # original complete B0 parser. This does not open a file or load an image.
    B1-Need ($raw-is[byte[]] -and $raw.Length-eq6757465 -and
             (B1-Sha $raw)-ceq'077a3d1a5d0622bd3004dca85f5e192d6e98ec79b83d4aa06766759ea6c09c3d') 'B1_PACKAGE_JOIN'
    $rows=B1-CompareMeasuredLayout $layout
    $receipts=[Collections.Generic.List[object]]::new()
    $plainTotal=0L;$compressedTotal=0L;$direct=0;$forwarded=0
    foreach($ordinal in @(16,24,25,26)){
        $row=$rows[$ordinal];$role=B1-NameClass $row.name
        B1-Need (($ordinal-eq16 -and $role-ceq'MSVCP140') -or ($ordinal-eq24 -and $role-ceq'VCRUNTIME140') -or
                 ($ordinal-eq25 -and $role-ceq'VCRUNTIME140_1') -or ($ordinal-eq26 -and $role-ceq'MANIFEST')) 'B1_SELECTED_ROLE'
        B1-Need ($row.method-eq8 -and $row.compressed-ge1 -and $row.compressed-le187720 -and
                 $row.plain-ge1 -and $row.plain-le564664) 'B1_SELECTED_EXTENT'
        B1-Range $raw $row.data $row.compressed
        $compressed=B1-Bytes $raw $row.data ([int]$row.compressed)
        $decoded=$null
        try{
            $wireSha=B1-Sha $compressed
            $decoded=B1-DecodeChecked $compressed ([int]$row.plain) ([long]$row.crc)
            $crc=[uint32]$row.crc # exact decoded CRC equality already checked
            $plainSha=B1-Sha $decoded.plain
            if($role-ceq'MANIFEST'){
                $metadata=B1-Manifest $decoded.plain
            }else{
                $metadata=B1-RuntimeMetadata $decoded.plain $role
                $direct+=$metadata.exports.direct;$forwarded+=$metadata.exports.forwarded
            }
            $receipts.Add([pscustomobject]@{ordinal=$ordinal;role=$role;compressed=$row.compressed;plain=$row.plain;
                compressedSha256=$wireSha;plainSha256=$plainSha;crc32=('{0:x8}' -f $crc);
                bits=$decoded.consumedBits;blocks=$decoded.blocks;metadata=$metadata})
            $plainTotal+=$row.plain;$compressedTotal+=$row.compressed
        }finally{
            if($null-ne$decoded -and $decoded.plain-is[byte[]]){[Array]::Clear($decoded.plain,0,$decoded.plain.Length)}
            [Array]::Clear($compressed,0,$compressed.Length)
            $decoded=$null;$compressed=$null
        }
    }
    B1-Need ($receipts.Count-eq4 -and $plainTotal-eq715029 -and $compressedTotal-eq265601 -and
             $direct+$forwarded-eq11 -and (B1-Sha $raw)-ceq'077a3d1a5d0622bd3004dca85f5e192d6e98ec79b83d4aa06766759ea6c09c3d') 'B1_COMPLETE'
    return [pscustomobject]@{selected=$receipts.ToArray();unassessed=27;rawRows=31;plain=$plainTotal;compressed=$compressedTotal;
        direct=$direct;forwarded=$forwarded;signature='UNASSESSED';runtime='UNASSESSED';rights='UNASSESSED';store='UNASSESSED'}
}
