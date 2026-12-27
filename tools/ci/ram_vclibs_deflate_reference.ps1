# Original bounded raw DEFLATE reference, PowerShell synthetic-only port.
# RFC 1951 sections 3.1/3.2 and admitted original Python reference.
# No ZIP, installed file, external decoder, loader, or I/O authority.
function DF-Need([bool]$ok,[string]$reason) {
    if(-not $ok){throw [IO.InvalidDataException]::new($reason)}
}
function DF-Read($bits,[int]$width) {
    DF-Need ($width-ge0 -and $width-le16) 'BIT_WIDTH'
    DF-Need ($bits.at-le$bits.limit-$width) 'TRUNCATED'
    $value=0
    for($i=0;$i-lt$width;$i++){
        $p=$bits.at+$i
        $value=$value-bor((($bits.data[$p-shr3]-shr($p-band7))-band1)-shl$i)
    }
    $bits.at+=$width
    return [int]$value
}
function DF-Tree([int[]]$lengths,[int]$maxBits,[bool]$single=$false,[bool]$empty=$false) {
    DF-Need ($lengths.Length-ge1 -and $lengths.Length-le288 -and $maxBits-ge1 -and $maxBits-le15) 'TREE_SHAPE'
    $counts=[int[]]::new($maxBits+1);$used=0
    foreach($length in $lengths){
        DF-Need ($length-ge0 -and $length-le$maxBits) 'TREE_LENGTH'
        if($length-ne0){$counts[$length]++;$used++}
    }
    if($used-eq0){DF-Need $empty 'TREE_EMPTY';return $null}
    $slots=1
    for($width=1;$width-le$maxBits;$width++){
        $slots=2*$slots-$counts[$width]
        DF-Need ($slots-ge0) 'TREE_OVERSUBSCRIBED'
    }
    DF-Need ($slots-eq0 -or ($single -and $used-eq1 -and $counts[1]-eq1)) 'TREE_INCOMPLETE'
    $nextCode=[int[]]::new($maxBits+1);$code=0
    for($width=1;$width-le$maxBits;$width++){
        $code=($code+$counts[$width-1])-shl1
        $nextCode[$width]=$code
    }
    $map=[Collections.Generic.Dictionary[long,int]]::new()
    $actualMax=0
    for($symbol=0;$symbol-lt$lengths.Length;$symbol++){
        $width=$lengths[$symbol]
        if($width-ne0){
            $code=$nextCode[$width];$nextCode[$width]++
            DF-Need ($code-lt(1-shl$width)) 'TREE_OVERSUBSCRIBED'
            $key=[long]$width*65536L+[long]$code
            DF-Need (-not $map.ContainsKey($key)) 'TREE_DUPLICATE'
            $map.Add($key,$symbol)
            if($width-gt$actualMax){$actualMax=$width}
        }
    }
    DF-Need ($map.Count-eq$used) 'TREE_SHAPE'
    return ,@{codes=$map;maxBits=$actualMax}
}
function DF-Symbol($bits,$tree) {
    $value=0
    for($width=1;$width-le$tree.maxBits;$width++){
        # Chronological Huffman code digits are MSB first. This single-bit
        # read is the width-one DF-Read relation without extra function calls.
        if($bits.at-ge$bits.limit){throw [IO.InvalidDataException]::new('TRUNCATED')}
        $p=$bits.at;$bits.at++
        $value=($value-shl1)-bor(($bits.data[$p-shr3]-shr($p-band7))-band1)
        $key=[long]$width*65536L+[long]$value
        if($tree.codes.ContainsKey($key)){return [int]$tree.codes[$key]}
    }
    throw [IO.InvalidDataException]::new('BAD_HUFFMAN')
}
function DF-FixedTrees {
    $literal=[int[]]::new(288);$distance=[int[]]::new(32)
    for($i=0;$i-lt288;$i++){
        $literal[$i]=if($i-lt144){8}elseif($i-lt256){9}elseif($i-lt280){7}else{8}
    }
    for($i=0;$i-lt32;$i++){$distance[$i]=5}
    $lit=DF-Tree $literal 15
    $dist=DF-Tree $distance 15
    DF-Need ($null-ne$lit -and $null-ne$dist) 'TREE_SHAPE'
    return ,@{literal=$lit;distance=$dist}
}
function DF-DynamicTrees($bits) {
    $litCount=(DF-Read $bits 5)+257
    $distCount=(DF-Read $bits 5)+1
    $clCount=(DF-Read $bits 4)+4
    DF-Need ($litCount-ge257 -and $litCount-le286 -and $distCount-ge1 -and $distCount-le32 -and $clCount-ge4 -and $clCount-le19) 'DYNAMIC_COUNTS'
    $order=@(16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15)
    $clLengths=[int[]]::new(19)
    for($i=0;$i-lt$clCount;$i++){$clLengths[$order[$i]]=DF-Read $bits 3}
    $clTree=DF-Tree $clLengths 7
    DF-Need ($null-ne$clTree) 'TREE_EMPTY'
    $total=$litCount+$distCount;$values=[int[]]::new($total);$used=0
    while($used-lt$total){
        $symbol=DF-Symbol $bits $clTree
        if($symbol-le15){$values[$used]=$symbol;$used++;continue}
        if($symbol-eq16){
            DF-Need ($used-gt0) 'REPEAT_FIRST'
            $value=$values[$used-1];$repeat=3+(DF-Read $bits 2)
        }elseif($symbol-eq17){
            $value=0;$repeat=3+(DF-Read $bits 3)
        }elseif($symbol-eq18){
            $value=0;$repeat=11+(DF-Read $bits 7)
        }else{throw [IO.InvalidDataException]::new('CODE_LENGTH_SYMBOL')}
        DF-Need ($repeat-le$total-$used) 'REPEAT_OVERRUN'
        for($i=0;$i-lt$repeat;$i++){$values[$used]=$value;$used++}
    }
    DF-Need ($used-eq$total -and $values[256]-ne0) 'EOB_MISSING'
    $litLengths=[int[]]::new($litCount);$distLengths=[int[]]::new($distCount)
    [Array]::Copy($values,0,$litLengths,0,$litCount)
    [Array]::Copy($values,$litCount,$distLengths,0,$distCount)
    $lit=DF-Tree $litLengths 15 $true
    # Match the bounded model policy: a declared all-zero 1..32 distance
    # array is empty, and any subsequent use is refused. This is not a
    # normative acceptance claim for multiple zero slots or a ZIP profile.
    $dist=DF-Tree $distLengths 15 $true $true
    DF-Need ($null-ne$lit) 'TREE_EMPTY'
    return ,@{literal=$lit;distance=$dist}
}
function DF-Length($bits,[int]$symbol) {
    DF-Need ($symbol-ge257 -and $symbol-le285) 'RESERVED_LITERAL_LENGTH'
    if($symbol-le264){return ($symbol-254)}
    if($symbol-eq285){return 258}
    $index=$symbol-265;$width=($index-shr2)+1;$base=11
    for($k=1;$k-lt$width;$k++){$base+=4-shl$k}
    $base+=($index%4)-shl$width
    $extra=DF-Read $bits $width
    DF-Need ($symbol-ne284 -or $extra-ne31) 'LENGTH_284'
    $value=$base+$extra
    DF-Need ($value-ge3 -and $value-le258) 'LENGTH_RANGE'
    return [int]$value
}
function DF-Distance($bits,[int]$symbol) {
    DF-Need ($symbol-ge0 -and $symbol-le29) 'RESERVED_DISTANCE'
    if($symbol-le3){return ($symbol+1)}
    $width=($symbol-shr1)-1
    $value=1+((2+$symbol%2)-shl$width)+(DF-Read $bits $width)
    DF-Need ($value-ge1 -and $value-le32768) 'DISTANCE_RANGE'
    return [int]$value
}
function DF-DecodeMember($data,$plainSize,$traceRequested=$false) {
    # Exact type before any conversion or allocation. All calls are bounded
    # synthetic bytes. The caller must separately admit the declared extent.
    DF-Need ($traceRequested-is[bool]) 'TRACE_TYPE'
    DF-Need ($data-is[byte[]] -and $data.Length-ge1 -and $data.Length-le65536) 'INPUT_EXTENT'
    DF-Need ($plainSize-is[int] -and $plainSize-ge1 -and $plainSize-le65536) 'OUTPUT_EXTENT'
    $bits=@{data=$data;at=0;limit=$data.Length*8}
    $output=[byte[]]::new($plainSize);$used=0;$blocks=0;$fixed=$null;$pass=$false
    $trace=$null
    if($traceRequested){$trace=[Collections.Generic.List[object]]::new(256)}
    try {
        while($true){
            DF-Need ($blocks-lt256) 'BLOCK_CAP'
            $blocks++
            $startBit=$bits.at;$startPlain=$used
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
            if($traceRequested){
                $trace.Add(@{startBit=[int]$startBit;endBit=[int]$bits.at;startPlain=[int]$startPlain;endPlain=[int]$used;kind=[int]$kind;final=[int]$final})
            }
            if($final-ne0){break}
        }
        DF-Need ($used-eq$plainSize) 'OUTPUT_EXACT'
        DF-Need ((($bits.at+7)-shr3)-eq$data.Length) 'TRAILING_OCTETS'
        $receipt=@{plain=$output;consumedBits=[int]$bits.at;blocks=[int]$blocks}
        if($traceRequested){$receipt.Add('trace',$trace.ToArray())}
        $pass=$true
        return ,$receipt
    }finally{
        # No partial output leaves the function on refusal. The array is
        # managed and bounded; no deterministic allocator/RSS claim.
        if(-not $pass){[Array]::Clear($output,0,$output.Length)}
    }
}
# Match the bounded *observed* single-Block MSIX footprint Size relation.
# Only call with this decoder's complete, exact-member, trace-bearing result.
# No inference of producer or permission to admit another ZIP method/role.
function DF-ClassifyFootprintSize($receipt,$blockSize,$compressedSize) {
    DF-Need ($receipt-is[hashtable] -and $receipt.Count-eq4) 'SIZE_TRACE_SHAPE'
    DF-Need ($receipt.plain-is[byte[]] -and $receipt.plain.Length-ge1 -and $receipt.plain.Length-le65536) 'SIZE_TRACE_SHAPE'
    DF-Need ($receipt.blocks-is[int] -and $receipt.blocks-ge1 -and $receipt.blocks-le256 -and $receipt.trace-is[object[]] -and $receipt.trace.Length-eq$receipt.blocks) 'SIZE_TRACE_SHAPE'
    DF-Need ($blockSize-is[int] -and $compressedSize-is[int] -and $blockSize-ge1 -and $blockSize-le$compressedSize -and $compressedSize-le65536) 'BLOCK_SIZE_EXTENT'
    DF-Need ($receipt.consumedBits-is[int] -and $receipt.consumedBits-ge1 -and $receipt.consumedBits-le($compressedSize*8) -and (($receipt.consumedBits+7)-shr3)-eq$compressedSize) 'SIZE_TRACE_SHAPE'
    $bit=0;$plain=0
    for($i=0;$i-lt$receipt.blocks;$i++){
        $row=$receipt.trace[$i]
        DF-Need ($row-is[hashtable] -and $row.Count-eq6) 'SIZE_TRACE_SHAPE'
        DF-Need ($row.startBit-is[int] -and $row.endBit-is[int] -and $row.startPlain-is[int] -and $row.endPlain-is[int] -and $row.kind-is[int] -and $row.final-is[int]) 'SIZE_TRACE_SHAPE'
        $expectedFinal=[int]($i-eq$receipt.blocks-1)
        DF-Need ($row.startBit-eq$bit -and $row.endBit-gt$bit -and $row.endBit-le$receipt.consumedBits -and $row.startPlain-eq$plain -and $row.endPlain-ge$plain -and $row.endPlain-le$receipt.plain.Length -and $row.kind-ge0 -and $row.kind-le2 -and $row.final-eq$expectedFinal) 'SIZE_TRACE_SHAPE'
        $bit=$row.endBit;$plain=$row.endPlain
    }
    DF-Need ($bit-eq$receipt.consumedBits -and $plain-eq$receipt.plain.Length) 'SIZE_TRACE_SHAPE'
    if($blockSize-eq$compressedSize){return 'ENTIRE'}
    DF-Need ($receipt.blocks-ge3) 'BLOCK_SIZE_RELATION'
    $flush=$receipt.trace[$receipt.blocks-2]
    $finish=$receipt.trace[$receipt.blocks-1]
    DF-Need ($flush.kind-eq0 -and $flush.final-eq0 -and $flush.endBit-eq($blockSize*8) -and $flush.startPlain-eq$receipt.plain.Length -and $flush.endPlain-eq$receipt.plain.Length -and $finish.startBit-eq$flush.endBit -and $finish.startPlain-eq$receipt.plain.Length -and $finish.endPlain-eq$receipt.plain.Length -and ($finish.kind-eq0 -or $finish.kind-eq1) -and $finish.final-eq1) 'BLOCK_SIZE_RELATION'
    return 'FULL_FLUSH_PLUS_FINAL_EMPTY'
}
