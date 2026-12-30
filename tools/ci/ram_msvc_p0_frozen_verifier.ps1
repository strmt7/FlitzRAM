# Exact invented EXTD pages and typed phase/cap contract verifier.
# This role defines functions only, no raw files read and no marker emitted.
function P0-Need([bool]$Ok,[string]$Reason) {
    if(!$Ok){throw [InvalidOperationException]::new($Reason)}
}
function P0-PinRaw($Raw) {
    P0-Need ($Raw-is[byte[]]) 'P0_PIN_TYPE'
    $head=[Text.Encoding]::ASCII.GetBytes('blob '+$Raw.Length+[char]0)
    $blob=[byte[]]::new($head.Length+$Raw.Length)
    [Array]::Copy($head,0,$blob,0,$head.Length)
    [Array]::Copy($Raw,0,$blob,$head.Length,$Raw.Length)
    return ,@($Raw.Length,[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Raw)).ToLowerInvariant(),
        [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($blob)).ToLowerInvariant(),
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($blob)).ToLowerInvariant())
}
function P0-PinEqual($Raw,$Expected) {
    if($Raw-isnot[byte[]] -or $Expected-isnot[object[]] -or $Expected.Count-ne4){return $false}
    $pin=P0-PinRaw $Raw
    if(($Expected[0]-isnot[int32] -and $Expected[0]-isnot[int64]) -or $pin[0]-ne$Expected[0]){return $false}
    for($i=1;$i-lt4;$i++){
        if($Expected[$i]-isnot[string] -or !(P0-Exact $pin[$i] $Expected[$i])){return $false}
    }
    return $true
}
function P0-FrozenJson($Raw,[int]$Size,[string]$Digest) {
    P0-Need ($Raw-is[byte[]] -and $Raw.Length-eq$Size -and
        (P0-Exact ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Raw)).ToLowerInvariant()) $Digest)) 'P0_FROZEN_PIN'
    $utf=[Text.UTF8Encoding]::new($false,$true)
    return ($utf.GetString($Raw) | ConvertFrom-Json -AsHashtable -Depth 100)
}
function P0-PutU32([byte[]]$B,[int]$At,[uint32]$Value) {
    [Array]::Copy([BitConverter]::GetBytes($Value),0,$B,$At,4)
}
function P0-PutI64([byte[]]$B,[int]$At,[int64]$Value) {
    [Array]::Copy([BitConverter]::GetBytes($Value),0,$B,$At,8)
}
function P0-PageFixture($Case) {
    P0-Need ($Case-is[Collections.IDictionary] -and $Case.id-is[string]) 'P0_PAGE_FIXTURE'
    if(P0-Exact $Case.id 'P09'){
        $g=$Case.generator
        P0-Need ($g-is[Collections.IDictionary] -and $g.fullBytes-eq65536 -and
            (P0-Exact $g.alphabet 'abcdefghijklmnopqrstuvwxyz0123456789') -and
            $g.create-eq9 -and $g.access-eq11 -and $g.write-eq13 -and $g.change-eq15 -and
            $g.eof-eq1 -and $g.alloc-eq4096 -and $g.attrs-eq32 -and $g.index-eq0 -and $g.ea-eq0 -and $g.tag-eq0 -and
            (P0-Exact $g.next '96 except terminal0') -and (P0-Exact $g.id 'little-endian16 1024+i')) 'P0_MAX_GENERATOR'
        $raw=[byte[]]::new(65536)
        for($i=0;$i-lt682;$i++){
            $at=$i*96;$next=if($i-eq681){0}else{96}
            P0-PutU32 $raw $at $next
            P0-PutI64 $raw ($at+8) 9
            P0-PutI64 $raw ($at+16) 11
            P0-PutI64 $raw ($at+24) 13
            P0-PutI64 $raw ($at+32) 15
            P0-PutI64 $raw ($at+40) 1
            P0-PutI64 $raw ($at+48) 4096
            P0-PutU32 $raw ($at+56) 32
            P0-PutU32 $raw ($at+60) 4
            P0-PutI64 $raw ($at+72) (1024+$i)
            $first=[int][Math]::Floor($i/36);$second=$i%36
            $raw[$at+88]=[byte][int]$g.alphabet[$first];$raw[$at+90]=[byte][int]$g.alphabet[$second]
        }
        return ,$raw
    }
    P0-Need ($Case.prefixHex-is[string] -and $Case.prefixHex-cmatch'^[0-9a-f]+$' -and
        $Case.prefixHex.Length%2-eq0 -and $Case.zeroPadTo-ge65535 -and $Case.zeroPadTo-le65537) 'P0_PAGE_PREFIX'
    $prefix=[Convert]::FromHexString($Case.prefixHex)
    P0-Need ($prefix.Length-le$Case.zeroPadTo) 'P0_PAGE_PREFIX_EXTENT'
    $raw=[byte[]]::new([int]$Case.zeroPadTo)
    [Array]::Copy($prefix,0,$raw,0,$prefix.Length)
    return ,$raw
}
function P0-VerifyFrozen($PlanRaw,$PageRaw,$PhaseRaw,$ClarifierRaw) {
    # All four are previously frozen exact bytes, supplied by a separate
    # read-only source owner. No self-stated source trust or native claim.
    $plan=P0-FrozenJson $PlanRaw 28602 '499ebc07779864e773c877b343a98bdb0046e27487856553e1e16a481e496d5a'
    $pages=P0-FrozenJson $PageRaw 34764 '9d8ff23fef38665163bf0ebe0c475501b1afc7481996cc8fa1a168a236d79e2d'
    $phase=P0-FrozenJson $PhaseRaw 24464 '0346c365574b2464462537c7de6142673ed83a29030f2ddbe33088433a6a92c7'
    $clarifier=P0-FrozenJson $ClarifierRaw 3286 'ee84a05b52dd7c0e076ad745bfee056bfda00409b8ab0a43cd69645bfe776e4a'
    P0-Need ($pages.cases.Count-eq44 -and $phase.cases.Count-eq44 -and $plan.capControls.Count-eq18 -and
        $clarifier.totals.phaseControls-eq44 -and $clarifier.totals.total-eq106) 'P0_FROZEN_DENOMINATOR'
    $positive=0;$refusals=0;$dots=0;$nonDot=0;$logical=[uint64]0;$rawBytes=[uint64]0
    for($i=0;$i-lt44;$i++){
        $case=$pages.cases[$i]
        $id=if($i-lt9){'P'+($i+1).ToString('D2',[Globalization.CultureInfo]::InvariantCulture)}
            else{'N'+($i-8).ToString('D2',[Globalization.CultureInfo]::InvariantCulture)}
        P0-Need (P0-Exact $case.id $id) 'P0_PAGE_ORDER'
        $raw=P0-PageFixture $case
        P0-Need (P0-PinEqual $raw $case.pin) 'P0_PAGE_RAW_PIN'
        $rawBytes+=[uint64]$raw.Length
        $result=P0-ExtdPage $raw $case.parent
        P0-Need (P0-Exact $result.status $case.expected) ('P0_PAGE_REASON_'+$id)
        if(P0-Exact $result.status 'PASS'){
            $positive++
            P0-Need ($result.nonDot-eq$case.receipt.nonDot -and $result.dotCount-eq$case.receipt.dots -and
                $result.logical-eq$case.receipt.logical -and $result.rows.Count-eq$result.nonDot) ('P0_PAGE_RECEIPT_'+$id)
            $dots+=$result.dotCount;$nonDot+=$result.nonDot;$logical+=$result.logical
        }else{
            $refusals++
            P0-Need ($result.rows.Count-eq0 -and $result.dots-eq0 -and $result.dotCount-eq0 -and
                $result.nonDot-eq0 -and $result.logical-eq0) ('P0_PAGE_PARTIAL_'+$id)
        }
    }
    P0-Need ($positive-eq9 -and $refusals-eq35 -and $dots-eq2 -and $nonDot-eq691 -and
        $logical-eq786 -and $rawBytes-eq2883584) 'P0_PAGE_AGGREGATE'
    $counts=@{'CONTINUE'=0;'REFUSE_KNOWN'=0;'HOLD_UNKNOWN'=0;'OBSERVE_METADATA_ONLY'=0}
    $events=0
    for($i=0;$i-lt44;$i++){
        $case=$phase.cases[$i];$id='A'+($i+1).ToString('D2',[Globalization.CultureInfo]::InvariantCulture)
        P0-Need ((P0-Exact $case.id $id) -and $case.compile-is[bool] -and !$case.compile -and
            $case.publishMetadata-is[bool] -and ($case.publishMetadata-eq(P0-Exact $case.state 'OBSERVE_METADATA_ONLY')) -and
            $counts.ContainsKey($case.state) -and $case.events.Count-ge1) 'P0_PHASE_CASE'
        if($i-lt42){P0-Need ((P0-Exact $case.state $plan.controls[$i].state)) 'P0_PHASE_FROZEN_STATE'}
        foreach($event in $case.events){
            P0-Need (P0-Exact (P0-PhaseDecision $event) $case.state) ('P0_PHASE_'+$id)
            $events++
        }
        $counts[$case.state]++
    }
    P0-Need ($counts.CONTINUE-eq10 -and $counts.REFUSE_KNOWN-eq22 -and $counts.HOLD_UNKNOWN-eq11 -and
        $counts.OBSERVE_METADATA_ONLY-eq1 -and $events-eq71) 'P0_PHASE_AGGREGATE'
    $capAdmit=0;$capRefuse=0
    foreach($case in $plan.capControls){
        $r=P0-Charge $case.before $case.charge $case.cap
        P0-Need (P0-Exact $r.status $case.expected) ('P0_CAP_'+$case.id)
        if(P0-Exact $r.status 'ADMIT_CHARGE_ONLY'){
            $capAdmit++;P0-Need ($r.value-eq($case.before+$case.charge)) 'P0_CAP_VALUE'
        }else{$capRefuse++;P0-Need ($r.value-eq$case.before) 'P0_CAP_PARTIAL'}
    }
    P0-Need ($capAdmit-eq9 -and $capRefuse-eq9) 'P0_CAP_AGGREGATE'
    # Private typed receipt. The outer retained source owner may release a
    # single marker only after every exact repeat/retirement/final gate.
    return @{state='PURE_ONLY';pages=44;positive=$positive;refused=$refusals;rawBytes=$rawBytes;dots=$dots;
        nonDot=$nonDot;logical=$logical;phaseGroups=44;phaseEvents=$events;continueCount=$counts.CONTINUE;
        knownRefuse=$counts.REFUSE_KNOWN;unknown=$counts.HOLD_UNKNOWN;metadataOnly=$counts.OBSERVE_METADATA_ONLY;
        caps=18;capAdmit=$capAdmit;stock=$false;native=$false;compiler=$false}
}
function P0-VerifyPendingFrozen($PendingRaw) {
    $fixture=P0-FrozenJson $PendingRaw 2653 '27ca240fb873a76739e6752c0fa16b8995a5a99ad8c6cd3e333e8233e4c699e8'
    P0-Need ($fixture.cases.Count-eq4 -and $fixture.total-eq4) 'P0_PENDING_DENOMINATOR'
    $count=0
    foreach($case in $fixture.cases){
        $e=@{returned=$case.returned;value=$case.value;error=$case.error;errorKnown=$case.lastErrorKnown}
        if(P0-Exact $case.api 'EXTD'){
            $e.kind='enumeration';$e.expectedClass=19;$e.actualClass=19
            $state=P0-PhaseDecision $e
        }elseif(P0-Exact $case.api 'READ'){$state=P0-ReadDecision $e}
        else{throw [InvalidOperationException]::new('P0_PENDING_API')}
        P0-Need ((P0-Exact $state 'HOLD_UNKNOWN') -and (P0-Exact $state $case.expected) -and
            (P0-Exact $case.rawOutput 'UNOBSERVED') -and (P0-Exact $case.count 'UNOBSERVED') -and
            (P0-Exact $case.pinOwner 'RETAINED') -and (P0-Exact $case.fileOwner 'RETAINED') -and
            $case.nextCalls-eq0 -and $case.unpinAttempts-eq0 -and $case.closeAttempts-eq0 -and
            $case.publish-is[bool] -and !$case.publish) 'P0_PENDING_EXACT'
        $count++
    }
    return @{state='PURE_ONLY';pending=$count;rawObserved=$false;native=$false;stock=$false}
}
function P0-VerifyMixedFrozen($MixedRaw) {
    $fixture=P0-FrozenJson $MixedRaw 1640 'd267667c93ca602af66121ffb153854e3f3f8336e49b70703864990191ebcf97'
    P0-Need ($fixture.cases.Count-eq3 -and $fixture.total-eq3) 'P0_MIXED_DENOMINATOR'
    $count=0
    foreach($case in $fixture.cases){
        P0-Need ((P0-Exact (P0-PhaseDecision $case.event) 'HOLD_UNKNOWN') -and
            (P0-Exact $case.expected 'HOLD_UNKNOWN') -and
            !(P0-EnumerationClassAllowed $case.event.expectedClass $case.event.actualClass)) 'P0_MIXED_UNKNOWN'
        $count++
    }
    return @{state='PURE_ONLY';mixed=$count;native=$false}
}
function P0-JsonAscii($Value) {
    P0-Need ($Value-is[string]) 'P0_ROW_STRING'
    foreach($ch in $Value.ToCharArray()){P0-Need ([int]$ch-ge32 -and [int]$ch-le126) 'P0_ROW_ASCII'}
    return ('"'+$Value.Replace('\','\\').Replace('"','\"')+'"')
}
function P0-RowProjection($Rows) {
    # Explicit bounded fixture-only canonical representation. The native
    # census does not retain this JSON or use it for owner authority.
    P0-Need ($Rows-is[object[]] -and $Rows.Count-le682) 'P0_ROW_PROJECTION_SHAPE'
    $parts=[Collections.Generic.List[string]]::new($Rows.Count)
    $culture=[Globalization.CultureInfo]::InvariantCulture
    $total=3
    foreach($row in $Rows){
        P0-Need ((P0-Keys $row @('allocation','attributes','change','creation','directory','ea','eof','id','name','path','tag','write')) -and
            $row.allocation-is[int64] -and $row.attributes-is[uint32] -and $row.change-is[int64] -and $row.creation-is[int64] -and
            $row.directory-is[bool] -and $row.ea-is[uint32] -and $row.eof-is[int64] -and
            $row.tag-is[uint32] -and $row.write-is[int64] -and (P0-Strings $row @('id','name','path')) -and
            $row.id-cmatch'^[0-9a-f]{32}$' -and $row.name.Length-le120 -and $row.path.Length-le240) 'P0_ROW_PRIMITIVES'
        $dir=if($row.directory){'true'}else{'false'}
        $line='{"allocation":'+$row.allocation.ToString($culture)+',"attributes":'+$row.attributes.ToString($culture)+
            ',"change":'+$row.change.ToString($culture)+',"creation":'+$row.creation.ToString($culture)+
            ',"directory":'+$dir+',"ea":'+$row.ea.ToString($culture)+',"eof":'+$row.eof.ToString($culture)+
            ',"id":'+(P0-JsonAscii $row.id)+',"name":'+(P0-JsonAscii $row.name)+',"path":'+(P0-JsonAscii $row.path)+
            ',"tag":'+$row.tag.ToString($culture)+',"write":'+$row.write.ToString($culture)+'}'
        P0-Need ($line.Length-le1024 -and $line.Length+1-le(1048576-$total)) 'P0_ROW_PROJECTION_CAP'
        $total+=$line.Length+1;$parts.Add($line)
    }
    return ,([Text.Encoding]::ASCII.GetBytes('['+[string]::Join(',',[string[]]$parts.ToArray())+']' + [char]10))
}
function P0-VerifyProjection($PageRaw,$ProjectionRaw) {
    $pages=P0-FrozenJson $PageRaw 34764 '9d8ff23fef38665163bf0ebe0c475501b1afc7481996cc8fa1a168a236d79e2d'
    $expected=P0-FrozenJson $ProjectionRaw 4460 '3b2fb5d8052ee6b89defdfc9627926b29aad80021169fba417eccd792ca110b5'
    P0-Need ($expected.rows.Count-eq9 -and $expected.totals.typedRows-eq691) 'P0_ROWS_DENOMINATOR'
    $count=0;$bytes=0;$dots=0;$logical=[uint64]0
    for($i=0;$i-lt9;$i++){
        $case=$pages.cases[$i];$want=$expected.rows[$i]
        P0-Need (P0-Exact $case.id $want.id) 'P0_ROWS_ORDER'
        $raw=P0-PageFixture $case
        P0-Need (P0-PinEqual $raw $case.pin) 'P0_ROWS_RAW_PIN'
        $result=P0-ExtdPage $raw $case.parent
        P0-Need ((P0-Exact $result.status 'PASS') -and $result.rows.Count-eq$want.rowCount -and
            $result.dotCount-eq$want.dots -and $result.logical-eq$want.logical) 'P0_ROWS_RECEIPT'
        $projected=P0-RowProjection $result.rows
        P0-Need (P0-PinEqual $projected $want.rowProjection) ('P0_ROWS_EXACT_'+$case.id)
        $count+=$result.rows.Count;$bytes+=$projected.Length;$dots+=$result.dotCount;$logical+=$result.logical
    }
    P0-Need ($count-eq691 -and $bytes-eq140804 -and $dots-eq2 -and $logical-eq786) 'P0_ROWS_AGGREGATE'
    return @{state='PURE_ONLY';projectionCases=9;typedRows=$count;projectionBytes=$bytes;native=$false}
}
function P0-VerifyAll($PlanRaw,$PageRaw,$PhaseRaw,$ClarifierRaw,$PendingRaw,$MixedRaw,$ProjectionRaw) {
    $base=P0-VerifyFrozen $PlanRaw $PageRaw $PhaseRaw $ClarifierRaw
    $pending=P0-VerifyPendingFrozen $PendingRaw
    $mixed=P0-VerifyMixedFrozen $MixedRaw
    $projection=P0-VerifyProjection $PageRaw $ProjectionRaw
    P0-Need ($base.state-ceq'PURE_ONLY' -and $pending.state-ceq'PURE_ONLY' -and $mixed.state-ceq'PURE_ONLY' -and
        $projection.state-ceq'PURE_ONLY' -and $pending.pending-eq4 -and $mixed.mixed-eq3 -and
        $projection.typedRows-eq691 -and $projection.projectionBytes-eq140804) 'P0_COMBINED_NEUTRAL'
    $base.pending=$pending.pending;$base.mixed=$mixed.mixed
    $base.projectionRows=$projection.typedRows;$base.projectionBytes=$projection.projectionBytes
    return $base
}
