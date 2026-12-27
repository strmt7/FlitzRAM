# Original fixed R7a terminal receipt schema; inert source-only proposal.
# No reflection of arbitrary properties, module/autoload, target, or raw diagnostic output.
Set-StrictMode -Version Latest
$script:R7TerminalSchemas=[ordered]@{
    'ROOT'='state S phase S predicate S rows A56:STOCK knownClose B postClose B compiler B compilerAttempted B compilerDirect ?DIRECT compileRows A2:COMPILE directOwnerRetire ?OWNER linkAttempted B linkDirect ?DIRECT generated A4:GENERATED pe ?PE linkTrace ?TRACE mapAnchors ?MAP stockRoles I projectRoles I postHeaderRoles I postHeaderBytes L postHeaderDigest S includeRows I projectEdges I includeRefusal ?ALIAS includeAliasCount I includeAlias ?ALIAS object Z objectRefusal Z coffDefaultlibRefusal ?DEFAULTS link B validator B loader B target B device B rights S accessRole S deniedAccess ?DENIED reservedBytes L hashBytes L hashCalls I knownHashAuxClose B knownWireAuxClose B';
    'STOCK'='role S bytes L sha256 S prior B owner S aclSha256 S version S signer S repeat B retired B';
    'DIRECT'='rc J stdoutBytes I stdoutSha256 S stderrBytes I stderrSha256 S natural B dualEof B stdoutReaderClosed B stderrReaderClosed B processClosed B knownClose B directRetired B diagnosticCodes A16:S';
    'OWNER'='ordinal I naturalSignal B dualEof B exitKnown B stdoutReaderClosed B stderrReaderClosed B processClosed B knownClose B within B';
    'COMPILE'='ordinal I role S direct DIRECT includeRows I projectEdges I aliasCount I alias ?ALIAS stockIncludeRoles I object S bytes L sha256 S coff COFF';
    'COFF'='sections L optional L characteristics L sectionEnd L symbolPointer L symbolCount L symbolEnd L stringLengthMinimumWithin B directiveBytes I directiveSha S directiveTokens I inertUuidDirectiveCount I scope S';
    'GENERATED'='role S bytes L sha256 S';
    'PE'='bytes L sha256 S coffMachine S sections I subsystem I mitigations L importRows A10:IMPORT symbols I delay I manifest MANIFEST tls B loadConfig B scope S';
    'IMPORT'='dll S symbols A2048:S';
    'MANIFEST'='bytes L sha S language L asInvoker B uiAccess B';
    'TRACE'='searched I observedPairs I pairSha256 S unknownLines I memberRelation S';
    'MAP'='bytes L sha256 S anchor I validatorCore I scope S';
    'ALIASSHORT'='diagnosticKnown B scope S';
    'ALIASLONG'='diagnosticKnown B scope S root S rootKnown B rootPrefix B lineOrdinal I acceptedIncludeRows I depth I parentClass S pathLength I tailLength I slashCount I backslashCount I firstForwardSlash J lastForwardSlash J oldForwardSlashAllowed B tailStartsSeparator B tailEndsSeparator B segmentCount I invalidSegments I dotSegments I reservedSegments I normalizedLexicalValid B canonicalLength I canonicalFullPathEqual B knownDeclaration S';
    'ALIASACCEPT'='diagnosticKnown B scope S root S rootKnown B rootPrefix B lineOrdinal I acceptedIncludeRows I depth I parentClass S pathLength I tailLength I slashCount I backslashCount I firstForwardSlash J lastForwardSlash J oldForwardSlashAllowed B tailStartsSeparator B tailEndsSeparator B segmentCount I invalidSegments I dotSegments I reservedSegments I normalizedLexicalValid B canonicalLength I canonicalFullPathEqual B knownDeclaration S acceptedAlias B';
    'DEFAULTS'='known B scope S ordinal I directiveBytes I directiveSha256 S firstUnexpectedToken J totalTokens I defaultlibCount I mismatchCount I includeCount I alternateCount I rows A32:DEFAULTROW heldRepeat B objectCloseKnown B objectPostClose B objectRole S objectBytes L objectSha256 S';
    'DEFAULTROW'='ordinal I relation S genericAllowed B validatorFixedAllowed B valueBytes I normalizedBytes I normalizedSha256 S quoted B libSuffix B plainName B';
    'DENIED'='role S ordinal I ruleCount I category S currentPrincipal B writeLikeMask L inherited B directory B inheritanceFlags I propagationFlags I'
}
function R7-TerminalNeed([bool]$ok){
    if(!$ok){throw [InvalidOperationException]::new('fixed R7a closed terminal schema')}
}
function R7-TerminalPathClass($exceptionValue){
    # Never emit JsonException.Path itself or a raw exception message.
    $e=$exceptionValue
    if($e-is[System.Management.Automation.MethodInvocationException]){$e=$e.InnerException}
    if($e-isnot[System.Text.Json.JsonException]){return 'NON_JSON'}
    return (R7-TerminalPathLabel $e.Path)
}
function R7-TerminalPathLabel([AllowNull()][string]$path){
    if($null-eq$path -or $path.Length-eq0){return 'NO_PATH'}
    if($path.Length-gt4096){return 'PATH_CAP'}
    $m=[regex]::Match($path,'\A\$\.([A-Za-z][A-Za-z0-9]{0,47})(?=\.|\[|\z)')
    if(!$m.Success){if($path-ceq'$'){return 'ROOT'};return 'OTHER_ROOT'}
    $field=[string]$m.Groups[1].Value
    $rootKeys=$script:R7TerminalSchemas['ROOT'].Split(' ')
    $known=$false
    for($i=0;$i-lt$rootKeys.Length;$i+=2){if($rootKeys[$i]-ceq$field){$known=$true}}
    if(!$known){return 'OTHER_FIELD'}
    $role=if($field-ceq'compileRows'){'COMPILE'}elseif($field-ceq'pe'){'PE'}
        elseif($field-ceq'mapAnchors'){'MAP'}elseif($field-ceq'rows'){'STOCK'}else{'OTHER_KNOWN'}
    $kind=if([regex]::IsMatch($path,'(?:\.|\[)(?:Members|Properties|BaseObject|ImmediateBaseObject|TypeNames)(?=\.|\[|\z)')){'ETS'}else{'OTHER'}
    return ($role+'_'+$kind)
}
function R7-TerminalString($v,$budget){
    R7-TerminalNeed ($null-ne$v -and $v-is[string] -and $v.Length-le2048 -and $v-cnotmatch'[^\x20-\x7e]')
    R7-TerminalNeed ($budget.units-le(524288-$v.Length))
    $budget.units+=$v.Length
}
function R7-TerminalNode($writer,$value,[string]$schema,[int]$depth,$budget){
    R7-TerminalNeed ($depth-ge0 -and $depth-le12 -and $budget.nodes-lt8192)
    $budget.nodes++
    if($schema.StartsWith('?',[StringComparison]::Ordinal)){
        if($null-eq$value){$writer.WriteNullValue();return}
        $schema=$schema.Substring(1)
    }
    if($schema-ceq'Z'){
        R7-TerminalNeed ($null-eq$value);$writer.WriteNullValue();return
    }
    R7-TerminalNeed ($null-ne$value)
    if($schema-ceq'S'){
        R7-TerminalString $value $budget;$writer.WriteStringValue([string]$value);return
    }
    if($schema-ceq'B'){
        R7-TerminalNeed ($value-is[bool]);$writer.WriteBooleanValue([bool]$value);return
    }
    if($schema-cin@('I','J','L')){
        R7-TerminalNeed ($value-is[int] -or $value-is[long])
        $n=[long]$value
        if($schema-ceq'I'){
            R7-TerminalNeed ($n-ge0 -and $n-le2147483647L);$writer.WriteNumberValue([int]$n)
        }elseif($schema-ceq'J'){
            R7-TerminalNeed ($n-ge-2147483648L -and $n-le2147483647L);$writer.WriteNumberValue([int]$n)
        }else{
            R7-TerminalNeed ($n-ge0);$writer.WriteNumberValue([long]$n)
        }
        return
    }
    $arrayShape=[regex]::Match($schema,'\AA([0-9]{1,4}):([A-Z]+)\z')
    if($arrayShape.Success){
        $capacity=[int]$arrayShape.Groups[1].Value;$element=[string]$arrayShape.Groups[2].Value
        R7-TerminalNeed (($value.GetType()-eq[object[]] -or $value.GetType()-eq[string[]]) -and $value.Rank-eq1 -and $value.Length-le$capacity)
        $writer.WriteStartArray()
        for($i=0;$i-lt$value.Length;$i++){R7-TerminalNode $writer $value[$i] $element ($depth+1) $budget}
        $writer.WriteEndArray();return
    }
    # The only object type admitted is the exact known source OrderedDictionary.
    # No PSCustomObject adaptation, unknown member enumeration, stringification,
    # arbitrary IEnumerable traversal, or reference-cycle relaxation.
    R7-TerminalNeed ($value-is[Collections.Specialized.OrderedDictionary] -and $value.GetType()-eq[Collections.Specialized.OrderedDictionary])
    if($schema-ceq'ALIAS'){
        $count=$value.psbase.Count
        $shortCount=$script:R7TerminalSchemas['ALIASSHORT'].Split(' ').Length/2
        $fullCount=$script:R7TerminalSchemas['ALIASLONG'].Split(' ').Length/2
        $acceptedCount=$script:R7TerminalSchemas['ALIASACCEPT'].Split(' ').Length/2
        if($count-eq$shortCount){
            R7-TerminalNeed ($value['diagnosticKnown']-is[bool] -and !$value['diagnosticKnown'] -and $value['scope']-ceq'FIXED_METADATA_ONLY')
            $schema='ALIASSHORT'
        }elseif($count-eq$fullCount){
            R7-TerminalNeed ($value['diagnosticKnown']-is[bool] -and $value['diagnosticKnown'] -and $value['scope']-ceq'FAIL_ONLY_NO_ACCEPTANCE')
            $schema='ALIASLONG'
        }elseif($count-eq$acceptedCount){
            R7-TerminalNeed ($value['diagnosticKnown']-is[bool] -and $value['diagnosticKnown'] -and $value['scope']-ceq'MEASURED_FIXED_ALIAS' -and
                $value['acceptedAlias']-is[bool] -and $value['acceptedAlias'])
            $schema='ALIASACCEPT'
        }else{R7-TerminalNeed $false}
    }
    R7-TerminalNeed ($script:R7TerminalSchemas.Contains($schema))
    $fields=$script:R7TerminalSchemas[$schema].Split(' ')
    R7-TerminalNeed (($fields.Length%2)-eq0 -and $value.psbase.Count-eq($fields.Length/2))
    $writer.WriteStartObject()
    $i=0
    foreach($key in $value.psbase.Keys){
        R7-TerminalNeed ($i-lt$fields.Length -and $key-is[string] -and $key-ceq$fields[$i])
        R7-TerminalString $key $budget
        $writer.WritePropertyName([string]$key)
        R7-TerminalNode $writer $value[$key] $fields[$i+1] ($depth+1) $budget
        $i+=2
    }
    R7-TerminalNeed ($i-eq$fields.Length)
    $writer.WriteEndObject()
}
function R7-TerminalEncode($value){
    $stream=$null;$writer=$null;$writerClosed=$false;$streamClosed=$false
    $payload=$null;$text=$null;$bodyCleared=$false
    $script:R7TerminalClosed=$false
    try{
        $stream=[IO.MemoryStream]::new()
        $writer=[System.Text.Json.Utf8JsonWriter]::new($stream,[System.Text.Json.JsonWriterOptions]::new())
        $budget=[ordered]@{nodes=0;units=0}
        R7-TerminalNode $writer $value 'ROOT' 0 $budget
        $writer.Flush()
        R7-TerminalNeed ($stream.Length-gt0 -and $stream.Length-le4194304L)
        $payload=$stream.ToArray()
        R7-TerminalNeed ($payload.LongLength-eq$stream.Length)
        $text=[Text.UTF8Encoding]::new($false,$true).GetString($payload)
        R7-TerminalNeed ([Text.UTF8Encoding]::new($false,$true).GetByteCount($text)-eq$payload.Length)
    }finally{
        # Each acquired owner is attempted once independently; no output
        # until both known closures and the private copy's clear are true.
        try{if($null-ne$writer){$writer.Dispose();$writerClosed=$true}}catch{}
        try{if($null-ne$stream){$stream.Dispose();$streamClosed=$true}}catch{}
        try{if($null-ne$payload){[Array]::Clear($payload,0,$payload.Length);$bodyCleared=$true}}catch{}
        if($writerClosed -and $streamClosed -and $bodyCleared){$script:R7TerminalClosed=$true}
    }
    R7-TerminalNeed $script:R7TerminalClosed
    return $text
}
