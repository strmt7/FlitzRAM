param([object[]]$katRaw,[object[]]$katRepeat,[object[]]$katSlots)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Original retained WinTrust helper ownership policy. No native calls, file
# acquisition, module load or arbitrary script invocation. Numeric addresses
# are typed receipt fields, not dereferenced here. A later exact adapter must
# separately establish each primitive, its ABI and actual owner authority.
function RH-Same([string]$a,[string]$b) { return [string]::Equals($a,$b,[StringComparison]::Ordinal) }
function RH-Need([bool]$ok) { if(-not$ok){throw [InvalidOperationException]::new('RH_RECEIPT_SHAPE')} }
function RH-Bool($r,[string]$key) { RH-Need ($r[$key] -is [bool]);return [bool]$r[$key] }
function RH-U64($r,[string]$key) { RH-Need ($r[$key] -is [uint64]);return [uint64]$r[$key] }
function RH-U32($r,[string]$key) { RH-Need ($r[$key] -is [uint32]);return [uint32]$r[$key] }
function RH-I32($r,[string]$key) { RH-Need ($r[$key] -is [int]);return [int]$r[$key] }
function RH-Sha($r,[string]$key) {
    RH-Need ($r[$key] -is [string] -and $r[$key] -cmatch '\A[0-9a-f]{64}\z')
    return [string]$r[$key]
}
function RH-Pointer([uint64]$raw,[uint64]$bytes) {
    $maximum=[uint64]140737488355327
    return ($raw-ge65536 -and $raw-le$maximum -and $raw%8-eq0 -and
        $bytes-gt0 -and $bytes-le$maximum-$raw+1)
}
function RH-BytePointer([uint64]$raw,[uint64]$bytes) {
    $maximum=[uint64]140737488355327
    return ($raw-ge65536 -and $raw-le$maximum -and $bytes-gt0 -and $bytes-le$maximum-$raw+1)
}
function RH-Handle([uint64]$raw) { return ($raw-ne0 -and $raw-ne[uint64]::MaxValue) }
function RH-Keys($r,[string[]]$keys) {
    RH-Need ($r -is [hashtable] -and $r.Count-eq$keys.Length)
    foreach($key in $r.Keys){
        RH-Need ($key -is [string])
        $match=$false
        foreach($expected in $keys){if(RH-Same $key $expected){$match=$true;break}}
        RH-Need $match
    }
}
# Single synchronous private adapter. Raw caller references are retained on
# uncertainty, not immutable evidence. Copy only finite allowed CLR scalars, no
# arbitrary nested graph and no claim against concurrent adversarial mutation.
function RH-SnapshotReceipt($r,[string[]]$keys) {
    RH-Keys $r $keys
    $copy=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($key in $keys){
        $v=$r[$key]
        if($v -is [bool]){$copy.Add($key,[bool]$v)}
        elseif($v -is [uint64]){$copy.Add($key,[uint64]$v)}
        elseif($v -is [uint32]){$copy.Add($key,[uint32]$v)}
        elseif($v -is [int]){$copy.Add($key,[int]$v)}
        elseif($v -is [string] -and $v -cmatch '\A[0-9a-f]{64}\z'){$copy.Add($key,[string]$v)}
        else{throw [InvalidOperationException]::new('RH_RECEIPT_SHAPE')}
    }
    return ,([Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($copy))
}
function RH-Ticket($o) {
    $backing=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $backing.Add('Sequence',[int]$o.Sequence);$backing.Add('Action',[string]$o.Next)
    $backing.Add('Role',[int]$o.Role);$backing.Add('File',[int]$o.File);$backing.Add('Owner',$o)
    return ,([Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($backing))
}
function RH-ReceiptKeys([string]$action) {
    switch -CaseSensitive ($action) {
        'A' {return [string[]]@('natural','raw','bytes')}
        'B' {return [string[]]@('natural','identity')}
        'L' {return [string[]]@('natural','raw')}
        'X' {return [string[]]@('natural','identity')}
        '+' {return [string[]]@('natural','success')}
        'G' {return [string[]]@('natural','raw')}
        'P' {return [string[]]@('natural','same','hfile','data','file','settings','guid','path')}
        'V' {return [string[]]@('natural','same','status','state')}
        'D' {return [string[]]@('natural','raw','cb','data','action','signers','openedFile','error','finalError','state','signerArray')}
        'S' {return [string[]]@('natural','raw','cb','certCount','error','chainError','signatureIndex','state','provider','certArray','chainContext','leafCert','leafDer')}
        'H' {return [string[]]@('natural','extent','sha256','state','signer','cert','der')}
        'C' {return [string[]]@('natural','status','same')}
        'R' {return [string[]]@('natural','same')}
        '-' {return [string[]]@('natural')}
        'F' {return [string[]]@('natural','success')}
        'Q' {return [string[]]@('natural','same')}
        'T' {return [string[]]@('natural')}
        'K' {return [string[]]@('natural')}
        default {throw [InvalidOperationException]::new('RH_ACTION')}
    }
}
function RH-New([string[]]$priorPins) {
    RH-Need ($null-ne$priorPins -and $priorPins.Length-eq16)
    foreach($pin in $priorPins){RH-Need ($pin -cmatch '\A[0-9a-f]{64}\z')}
    return [pscustomobject]@{
        Descriptor='none';DescriptorRaw=[uint64]0;Module='none';ModuleRaw=[uint64]0
        State='none';StateRaw=[uint64]0;Reference='none';HandleRaw=[uint64]0
        ProviderRaw=[uint64]0;SignerRaw=[uint64]0;SignerArrayRaw=[uint64]0
        CertArrayRaw=[uint64]0;ChainContextRaw=[uint64]0;LeafCertRaw=[uint64]0;LeafDerRaw=[uint64]0
        LeafSha='';LeafExtent=[uint32]0
        Role=0;File=16;Stop=-1;ObservedPrior=0;AcceptedPrior=0;NewObserved=0
        ReleasedRoles=0;RetiredFiles=0;Status='';RoleStatus='';Held=$false
        Done=$false;Next='A';Sequence=0;Pending=$null;LastTicket=$null;LastReceipt=$null
        CompletionTicketRaw=$null;CompletionReceiptRaw=$null
        Events=[Collections.Generic.List[string]]::new(2048)
        PriorPins=[string[]]$priorPins.Clone()
    }
}
function RH-Quarantine($o,[string]$reason) {
    if(-not$o.Done){$o.Status=$reason;$o.Held=$true;$o.Done=$true;$o.Next=''}
}
function RH-Finish($o) {
    RH-Need ($null-eq$o.Pending -and $o.Reference-eq'none' -and $o.State-eq'none' -and
        $o.Module -in @('none','retired') -and $o.Descriptor -in @('none','retired') -and
        $o.RetiredFiles-eq17 -and $o.Status.Length-gt0 -and $o.AcceptedPrior-le$o.ObservedPrior -and
        $o.ObservedPrior-le16 -and $o.NewObserved-le1 -and $o.ReleasedRoles-le17)
    $o.Held=$false;$o.Done=$true;$o.Next=''
}
function RH-Retire($o,[string]$reason) {
    RH-Need ($o.Reference-eq'none' -and $o.State-eq'none')
    $o.Status=$reason
    if($o.Module-eq'owned'){$o.Next='F'}else{RH-Need ($o.Module-eq'none');$o.Next='Q'}
}
function RH-RoleRefuse($o,[string]$reason) {
    RH-Need ($o.State-eq'active' -and $o.Reference-eq'owned')
    $o.RoleStatus=$reason;$o.Next='C'
}
function RH-Guard($o,[string]$a) {
    RH-Need (-not$o.Done -and -not$o.Held -and $o.Role-ge0 -and $o.Role-le16)
    $keys=@(RH-ReceiptKeys $a);RH-Need ($keys.Length-gt0)
    if(RH-Same $a 'A'){
        RH-Need ($o.Descriptor-eq'none' -and $o.Module-eq'none' -and $o.Reference-eq'none' -and $o.State-eq'none');return
    }
    if($a -in @('B','L')){
        RH-Need ($o.Descriptor-eq'owned' -and $o.Module-eq'none' -and $o.Reference-eq'none' -and $o.State-eq'none');return
    }
    if($a -in @('X','+')){
        RH-Need ($o.Descriptor-eq'owned' -and $o.Module-eq'owned' -and $o.Reference-eq'none' -and $o.State-eq'none');return
    }
    if($a -in @('G','P','V')){
        RH-Need ($o.Descriptor-eq'owned' -and $o.Module-eq'owned' -and $o.Reference-eq'owned' -and $o.State-eq'none');return
    }
    if($a -in @('D','S','H','C')){
        RH-Need ($o.Descriptor-eq'owned' -and $o.Module-eq'owned' -and $o.Reference-eq'owned' -and $o.State-eq'active');return
    }
    if($a -in @('R','-')){
        RH-Need ($o.Descriptor-eq'owned' -and $o.Module-eq'owned' -and $o.Reference-eq'owned' -and $o.State-eq'none');return
    }
    if(RH-Same $a 'F'){
        RH-Need ($o.Module-eq'owned' -and $o.Reference-eq'none' -and $o.State-eq'none' -and $o.Descriptor-eq'owned');return
    }
    if($a -in @('Q','T','K')){
        RH-Need ($o.Module -in @('none','retired') -and $o.Reference-eq'none' -and $o.State-eq'none' -and $o.Descriptor -in @('none','owned'))
        if(RH-Same $a 'T'){RH-Need ($o.File-ge0 -and $o.File-le16 -and $o.RetiredFiles-eq16-$o.File)}
        if(RH-Same $a 'K'){RH-Need ($o.Descriptor-eq'owned' -and $o.File-eq-1 -and $o.RetiredFiles-eq17)}
        return
    }
    throw [InvalidOperationException]::new('RH_ACTION')
}
function RH-Reserve($o) {
    if($o.Done){return $null}
    if($null-ne$o.Pending -or $o.Sequence-ge2048){RH-Quarantine $o 'QUARANTINED';return $null}
    $a=$o.Next
    try{RH-Guard $o $a}catch{RH-Quarantine $o 'QUARANTINED';return $null}
    $o.Sequence++
    $t=RH-Ticket $o
    $o.Pending=$t
    if($a -in @('+','G','P','V','D','S','H','C','R','-')){
        $o.Events.Add($a+':'+$o.Role.ToString([Globalization.CultureInfo]::InvariantCulture));$o.Stop=$o.Role
    }elseif(RH-Same $a 'T'){$o.Events.Add('T:'+$o.File.ToString([Globalization.CultureInfo]::InvariantCulture))}
    else{$o.Events.Add($a)}
    return ,$t
}
function RH-Complete($o,$ticket,$r) {
    if($o.Done){return}
    # Raw references may be malformed or later modified by the caller; retain
    # them for custody only, never use as an immutable receipt after copying.
    $o.CompletionTicketRaw=$ticket;$o.CompletionReceiptRaw=$r
    try{
        if($null-eq$o.Pending -or $null-eq$ticket -or -not[object]::ReferenceEquals($o.Pending,$ticket) -or
           -not[object]::ReferenceEquals($ticket['Owner'],$o) -or $ticket['Sequence']-ne$o.Sequence -or
           -not(RH-Same $ticket['Action'] $o.Next) -or $ticket['Role']-ne$o.Role -or $ticket['File']-ne$o.File){
            RH-Quarantine $o 'QUARANTINED';return
        }
        RH-Guard $o $ticket['Action']
    }catch{RH-Quarantine $o 'QUARANTINED';return}
    $a=$ticket['Action']
    # The ticket and finite scalar snapshot have private read-only backing.
    # If copying fails, no snapshot is claimed; attempted raw custody remains.
    $o.LastTicket=$ticket;$o.LastReceipt=$null
    try{
        $o.LastReceipt=RH-SnapshotReceipt $r @(RH-ReceiptKeys $a)
        $r=$o.LastReceipt
        $natural=RH-Bool $r 'natural'
        $o.Pending=$null
        switch -CaseSensitive ($a) {
            'A' {
                $o.DescriptorRaw=RH-U64 $r 'raw';$bytes=RH-U32 $r 'bytes'
                if(-not$natural){$o.Descriptor='unknown';RH-Quarantine $o 'DESCRIPTOR_UNKNOWN';return}
                if($o.DescriptorRaw-eq0 -and $bytes-eq0){RH-Retire $o 'DESCRIPTOR_REFUSED';return}
                if($bytes-ne1192 -or -not(RH-Pointer $o.DescriptorRaw 1192)){
                    $o.Descriptor='unknown';RH-Quarantine $o 'DESCRIPTOR_UNKNOWN';return
                }
                $o.Descriptor='owned';$o.Next='B'
            }
            'B' {
                $identity=RH-Bool $r 'identity'
                if(-not$natural){RH-Quarantine $o 'BOOTSTRAP_UNKNOWN';return}
                if(-not$identity){RH-Retire $o 'BOOTSTRAP_REFUSED';return}
                $o.Next='L'
            }
            'L' {
                $o.ModuleRaw=RH-U64 $r 'raw'
                if(-not$natural -or -not(RH-Pointer $o.ModuleRaw 1)){
                    $o.Module='unknown';RH-Quarantine $o 'LOAD_UNKNOWN';return
                }
                $o.Module='owned';$o.Next='X'
            }
            'X' {
                $identity=RH-Bool $r 'identity'
                if(-not$natural){RH-Quarantine $o 'EXPORT_UNKNOWN';return}
                if(-not$identity){RH-Retire $o 'PROVIDER_EXPORT';return}
                $o.Next='+'
            }
            '+' {
                $success=RH-Bool $r 'success'
                if(-not$natural){$o.Reference='unknown';RH-Quarantine $o 'ADDREF_UNKNOWN';return}
                if(-not$success){RH-Retire $o 'ADDREF_REFUSED';return}
                $o.Reference='owned';$o.Next='G'
            }
            'G' {
                $o.HandleRaw=RH-U64 $r 'raw'
                if(-not$natural -or -not(RH-Handle $o.HandleRaw)){RH-Quarantine $o 'RAW_UNKNOWN';return}
                $o.Next='P'
            }
            'P' {
                $same=RH-Bool $r 'same'
                $h=RH-U64 $r 'hfile';$d=RH-U64 $r 'data';$f=RH-U64 $r 'file'
                $sig=RH-U64 $r 'settings';$g=RH-U64 $r 'guid';$path=RH-U64 $r 'path'
                $base=$o.DescriptorRaw
                if(-not$natural -or -not$same -or $h-ne$o.HandleRaw -or $d-ne$base+48 -or
                   $f-ne$base+16 -or $sig-ne$base+136 -or $g-ne$base -or $path-ne$base+168){
                    $o.Descriptor='unknown';RH-Quarantine $o 'DESCRIPTOR_UNKNOWN';return
                }
                $o.Next='V'
            }
            'V' {
                $same=RH-Bool $r 'same';$status=RH-I32 $r 'status';$o.StateRaw=RH-U64 $r 'state'
                if(-not$natural -or -not$same){$o.State='unknown';RH-Quarantine $o 'VERIFY_UNKNOWN';return}
                $o.State='active'
                if($status-ne0){RH-RoleRefuse $o 'VERIFY_REFUSED';return}
                if(-not(RH-Pointer $o.StateRaw 1)){RH-RoleRefuse $o 'VERIFY_STATE_REFUSED';return}
                $o.Next='D'
            }
            'D' {
                $o.ProviderRaw=RH-U64 $r 'raw';$cb=RH-U32 $r 'cb';$data=RH-U64 $r 'data';$action=RH-U64 $r 'action'
                $count=RH-U32 $r 'signers';$opened=RH-Bool $r 'openedFile'
                $errorValue=RH-U32 $r 'error';$final=RH-U32 $r 'finalError'
                $state=RH-U64 $r 'state';$o.SignerArrayRaw=RH-U64 $r 'signerArray'
                if(-not$natural){$o.State='unknown';RH-Quarantine $o 'BORROWED_UNKNOWN';return}
                if(-not(RH-Pointer $o.ProviderRaw 240) -or $cb-ne240 -or $data-ne$o.DescriptorRaw+48 -or
                   $action-ne$o.DescriptorRaw -or $count-ne1 -or $opened -or $errorValue-ne0 -or $final-ne0 -or
                   $state-ne$o.StateRaw -or -not(RH-Pointer $o.SignerArrayRaw 64)){
                    RH-RoleRefuse $o 'PROVIDER_REFUSED';return
                }
                $o.Next='S'
            }
            'S' {
                $o.SignerRaw=RH-U64 $r 'raw';$cb=RH-U32 $r 'cb';$count=RH-U32 $r 'certCount'
                $errorValue=RH-U32 $r 'error';$chainError=RH-U32 $r 'chainError';$index=RH-U32 $r 'signatureIndex'
                $state=RH-U64 $r 'state';$provider=RH-U64 $r 'provider'
                $o.CertArrayRaw=RH-U64 $r 'certArray';$o.ChainContextRaw=RH-U64 $r 'chainContext'
                $o.LeafCertRaw=RH-U64 $r 'leafCert';$o.LeafDerRaw=RH-U64 $r 'leafDer'
                if(-not$natural){$o.State='unknown';RH-Quarantine $o 'BORROWED_UNKNOWN';return}
                if(-not(RH-Pointer $o.SignerRaw 64) -or $cb-ne64 -or $count-lt1 -or $count-gt16 -or
                   $errorValue-ne0 -or $chainError-ne0 -or $index-ne0 -or $state-ne$o.StateRaw -or
                   $provider-ne$o.ProviderRaw -or $o.SignerRaw-ne$o.SignerArrayRaw -or
                   -not(RH-Pointer $o.CertArrayRaw (88*[uint64]$count)) -or -not(RH-Pointer $o.ChainContextRaw 72) -or
                   -not(RH-Pointer $o.LeafCertRaw 40) -or -not(RH-BytePointer $o.LeafDerRaw 1)){
                    RH-RoleRefuse $o 'SIGNER_REFUSED';return
                }
                $o.Next='H'
            }
            'H' {
                $o.LeafExtent=RH-U32 $r 'extent';$o.LeafSha=RH-Sha $r 'sha256'
                $state=RH-U64 $r 'state';$signer=RH-U64 $r 'signer';$cert=RH-U64 $r 'cert';$der=RH-U64 $r 'der'
                if(-not$natural){$o.State='unknown';RH-Quarantine $o 'BORROWED_UNKNOWN';return}
                if($o.LeafExtent-lt1 -or $o.LeafExtent-gt16384 -or $state-ne$o.StateRaw -or
                   $signer-ne$o.SignerRaw -or $cert-ne$o.LeafCertRaw -or $der-ne$o.LeafDerRaw -or
                   -not(RH-BytePointer $o.LeafDerRaw $o.LeafExtent)){RH-RoleRefuse $o 'LEAF_REFUSED';return}
                if($o.Role-lt16){
                    if(-not(RH-Same $o.LeafSha $o.PriorPins[$o.Role])){RH-RoleRefuse $o 'SIGNER_MISMATCH';return}
                    $o.RoleStatus='PRIOR_MATCH'
                }else{
                    RH-Need ($o.Role-eq16)
                    foreach($pin in $o.PriorPins){if(RH-Same $o.LeafSha $pin){RH-RoleRefuse $o 'C1_ROLE_UNBOUND';return}}
                    $o.RoleStatus='OBSERVED_NEW_SIGNER'
                }
                $o.Next='C'
            }
            'C' {
                $status=RH-I32 $r 'status';$same=RH-Bool $r 'same'
                if(-not$natural -or $status-ne0 -or -not$same){$o.State='unknown';RH-Quarantine $o 'STATE_CLOSE_UNKNOWN';return}
                $o.State='none';$o.StateRaw=[uint64]0;$o.ProviderRaw=[uint64]0;$o.SignerRaw=[uint64]0
                $o.SignerArrayRaw=[uint64]0;$o.CertArrayRaw=[uint64]0;$o.ChainContextRaw=[uint64]0
                $o.LeafCertRaw=[uint64]0;$o.LeafDerRaw=[uint64]0;$o.Next='R'
            }
            'R' {
                $same=RH-Bool $r 'same'
                if(-not$natural -or -not$same){RH-Quarantine $o 'ROLE_REPEAT_UNKNOWN';return}
                if(RH-Same $o.RoleStatus 'PRIOR_MATCH'){$o.ObservedPrior++}
                if(RH-Same $o.RoleStatus 'OBSERVED_NEW_SIGNER'){$o.NewObserved++}
                $o.Next='-'
            }
            '-' {
                if(-not$natural){$o.Reference='unknown';RH-Quarantine $o 'REF_RELEASE_UNKNOWN';return}
                $o.Reference='none';$o.HandleRaw=[uint64]0;$o.ReleasedRoles++;$o.LeafSha='';$o.LeafExtent=[uint32]0
                if(RH-Same $o.RoleStatus 'PRIOR_MATCH'){
                    $o.AcceptedPrior++;$o.Role++;$o.RoleStatus='';$o.Next='+'
                }else{
                    if(RH-Same $o.RoleStatus 'OBSERVED_NEW_SIGNER'){$o.Stop=17}
                    RH-Retire $o $o.RoleStatus
                }
            }
            'F' {
                $success=RH-Bool $r 'success'
                if(-not$natural -or -not$success){$o.Module='unknown';RH-Quarantine $o 'MODULE_CLOSE_UNKNOWN';return}
                $o.Module='retired';$o.ModuleRaw=[uint64]0;$o.Next='Q'
            }
            'Q' {
                $same=RH-Bool $r 'same'
                if(-not$natural -or -not$same){RH-Quarantine $o 'GLOBAL_REPEAT_UNKNOWN';return}
                $o.Next='T'
            }
            'T' {
                if(-not$natural){RH-Quarantine $o 'FILE_CLOSE_UNKNOWN';return}
                $o.RetiredFiles++;$o.File--
                if($o.File-lt0){if($o.Descriptor-eq'owned'){$o.Next='K'}else{RH-Finish $o}}
            }
            'K' {
                if(-not$natural){$o.Descriptor='unknown';RH-Quarantine $o 'DESCRIPTOR_FREE_UNKNOWN';return}
                $o.Descriptor='retired';$o.DescriptorRaw=[uint64]0;RH-Finish $o
            }
        }
    }catch{
        # Shape failure cannot imply that the reserved primitive had no
        # side effect. Keep the private last receipt/ticket and typed unknown
        # owner only for the primitive that may have changed it.
        if($a -in @('A','P','K')){$o.Descriptor='unknown'}
        elseif($a -in @('L','F')){$o.Module='unknown'}
        elseif($a -in @('+','-')){$o.Reference='unknown'}
        elseif($a -in @('V','D','S','H','C')){$o.State='unknown'}
        RH-Quarantine $o 'RECEIPT_SHAPE'
    }
}
function RH-Receipt($o) {
    RH-Need $o.Done
    # Raw addresses, pointer values and hashes are deliberately not returned.
    return [ordered]@{
        status=$o.Status;descriptor=$o.Descriptor;module=$o.Module;state=$o.State
        reference=$o.Reference;observedPrior=$o.ObservedPrior;acceptedPrior=$o.AcceptedPrior
        newObserved=$o.NewObserved;releasedRoles=$o.ReleasedRoles;retiredFiles=$o.RetiredFiles
        stopOrdinal=$o.Stop;held=$o.Held;compiler=$false;events=[string[]]$o.Events.ToArray()
    }
}
function RH-KatHash([byte[]]$bytes) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}
function RH-KatValue([System.Text.Json.JsonElement]$node,$budget,[int]$depth) {
    $budget.Nodes++;RH-Need ($depth-le16 -and $budget.Nodes-le24000)
    $kind=$node.ValueKind
    if($kind-eq[System.Text.Json.JsonValueKind]::Object){
        $h=[hashtable]::new([StringComparer]::Ordinal)
        foreach($prop in $node.EnumerateObject()){
            RH-Need (-not$h.ContainsKey($prop.Name))
            $h.Add($prop.Name,(RH-KatValue $prop.Value $budget ($depth+1)))
        }
        return $h
    }
    if($kind-eq[System.Text.Json.JsonValueKind]::Array){
        $a=[object[]]::new($node.GetArrayLength());$i=0
        foreach($row in $node.EnumerateArray()){$a[$i]=RH-KatValue $row $budget ($depth+1);$i++}
        return ,$a
    }
    if($kind-eq[System.Text.Json.JsonValueKind]::String){return $node.GetString()}
    if($kind-eq[System.Text.Json.JsonValueKind]::Number){return $node.GetInt64()}
    if($kind-eq[System.Text.Json.JsonValueKind]::True){return $true}
    if($kind-eq[System.Text.Json.JsonValueKind]::False){return $false}
    if($kind-eq[System.Text.Json.JsonValueKind]::Null){return $null}
    throw [InvalidOperationException]::new('RH_KAT_JSON')
}
function RH-KatRead([byte[]]$bytes,[byte[]]$repeat,[int]$extent,[string]$sha,$slot) {
    RH-Need ($bytes.Length-eq$extent -and $repeat.Length-eq$extent -and
        (RH-Same (RH-KatHash $bytes) $sha) -and (RH-Same (RH-KatHash $repeat) $sha) -and
        [Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($bytes,$repeat))
    RH-Need ($null-eq$slot.Document -and -not$slot.Reserved -and -not$slot.Unknown -and -not$slot.Retired)
    $opts=[System.Text.Json.JsonDocumentOptions]::new()
    $opts.MaxDepth=16;$opts.AllowTrailingCommas=$false;$opts.CommentHandling=[System.Text.Json.JsonCommentHandling]::Disallow
    $slot.Reserved=$true
    $slot.Document=[System.Text.Json.JsonDocument]::Parse([System.ReadOnlyMemory[byte]]::new($bytes),$opts)
    RH-Need ($null-ne$slot.Document);$slot.Reserved=$false
    $budget=[pscustomobject]@{Nodes=0}
    return (RH-KatValue $slot.Document.RootElement $budget 0)
}
function RH-KatRetire($slot) {
    if($slot.Reserved -or $slot.Unknown){return}
    if($null-ne$slot.Document){
        $slot.Unknown=$true
        $slot.Document.Dispose()
        $slot.Document=$null;$slot.Unknown=$false;$slot.Retired=$true
    }
}
function RH-KatU64([string]$text) {
    RH-Need ($text -cmatch '\A(?:0|[1-9][0-9]{0,19})\z')
    return [uint64]::Parse($text,[Globalization.CultureInfo]::InvariantCulture)
}
function RH-KatPatch([hashtable]$receipt,[hashtable]$patch) {
    foreach($key in $patch.Keys){
        $exists=$false
        foreach($candidate in $receipt.Keys){if(RH-Same $key $candidate){$exists=$true;break}}
        RH-Need $exists
        $v=$patch[$key];$old=$receipt[$key]
        if($old -is [bool]){RH-Need ($v -is [bool]);$receipt[$key]=[bool]$v}
        elseif($old -is [uint64]){$receipt[$key]=RH-KatU64 $v}
        elseif($old -is [uint32]){RH-Need ($v -is [long] -and $v-ge0 -and $v-le[uint32]::MaxValue);$receipt[$key]=[uint32]$v}
        elseif($old -is [int]){RH-Need ($v -is [long] -and $v-ge[int]::MinValue -and $v-le[int]::MaxValue);$receipt[$key]=[int]$v}
        elseif($old -is [string]){RH-Need ($v -is [string]);$receipt[$key]=$v}
        else{throw [InvalidOperationException]::new('RH_KAT_PATCH')}
    }
}
function RH-KatFake($ticket,[hashtable]$inputFacts,[hashtable]$facts,[hashtable]$leafClarifier,[hashtable]$borrowed) {
    $d=$facts.defaults;$o=$ticket['Role'];$a=$ticket['Action']
    RH-Need ($o-ge0 -and $o-le16)
    $raw=[uint64](256+8*$o);$r=$null
    switch -CaseSensitive ($a){
        'A' {$r=@{natural=[bool]$d.allocation.natural;raw=(RH-KatU64 $d.allocation.raw);bytes=[uint32]$d.allocation.bytes}}
        'B' {$r=@{natural=[bool]$d.bootstrap.natural;identity=[bool]$d.bootstrap.identity}}
        'L' {$r=@{natural=[bool]$d.module.natural;raw=(RH-KatU64 $d.module.raw)}}
        'X' {$r=@{natural=[bool]$d.exports.natural;identity=[bool]$d.exports.identity}}
        '+' {$r=@{natural=[bool]$d.addref.natural;success=[bool]$d.addref.success}}
        'G' {
            RH-Need (RH-Same $d.rawHandle.formula '256+8*ordinal')
            $r=@{natural=[bool]$d.rawHandle.natural;raw=$raw}
        }
        'P' {
            RH-Need (RH-Same $d.prepare.hfile '256+8*ordinal')
            $r=@{natural=[bool]$d.prepare.natural;same=[bool]$d.prepare.same;hfile=$raw;
                data=(RH-KatU64 $d.prepare.data);file=(RH-KatU64 $d.prepare.file);
                settings=(RH-KatU64 $d.prepare.settings);guid=(RH-KatU64 $d.prepare.guid);path=(RH-KatU64 $d.prepare.path)}
        }
        'V' {
            RH-Need (RH-Same $d.verify.state '3145728+256*ordinal')
            $r=@{natural=[bool]$d.verify.natural;same=[bool]$d.verify.same;status=[int]$d.verify.status;state=[uint64](3145728+256*$o)}
        }
        'D' {
            RH-Need (RH-Same $d.provider.raw '4194304+4096*ordinal')
            RH-Need ((RH-Same $borrowed.defaultsAdded.D.state '3145728+256*ordinal') -and
                (RH-Same $borrowed.defaultsAdded.D.signerArray '8388608+4096*ordinal'))
            $r=@{natural=[bool]$d.provider.natural;raw=[uint64](4194304+4096*$o);cb=[uint32]$d.provider.cb;
                data=(RH-KatU64 $d.provider.data);action=(RH-KatU64 $d.provider.action);
                signers=[uint32]$d.provider.signers;openedFile=[bool]$d.provider.openedFile;error=[uint32]$d.provider.error;
                finalError=[uint32]$d.provider.finalError;state=[uint64](3145728+256*$o);signerArray=[uint64](8388608+4096*$o)}
        }
        'S' {
            RH-Need (RH-Same $d.signer.raw '8388608+4096*ordinal')
            $extra=$borrowed.defaultsAdded.S
            RH-Need ((RH-Same $extra.state '3145728+256*ordinal') -and (RH-Same $extra.provider '4194304+4096*ordinal') -and
                (RH-Same $extra.certArray '12582912+4096*ordinal') -and (RH-Same $extra.chainContext '16777216+4096*ordinal') -and
                (RH-Same $extra.leafCert '20971520+4096*ordinal') -and (RH-Same $extra.leafDer '25165824+4096*ordinal'))
            $r=@{natural=[bool]$d.signer.natural;raw=[uint64](8388608+4096*$o);cb=[uint32]$d.signer.cb;
                certCount=[uint32]$d.signer.certCount;error=[uint32]$d.signer.error;chainError=[uint32]$d.signer.chainError;
                signatureIndex=[uint32]$d.signer.signatureIndex;state=[uint64](3145728+256*$o);
                provider=[uint64](4194304+4096*$o);certArray=[uint64](12582912+4096*$o);chainContext=[uint64](16777216+4096*$o);
                leafCert=[uint64](20971520+4096*$o);leafDer=[uint64](25165824+4096*$o)}
        }
        'H' {
            $leaf=$facts.leaf[$o];RH-Need ($leaf.ordinal-eq$o)
            $data=[Text.Encoding]::ASCII.GetBytes('invented leaf role '+$o.ToString([Globalization.CultureInfo]::InvariantCulture))
            RH-Need ($leaf.extent-eq$data.Length -and (RH-Same $leaf.sha256 (RH-KatHash $data)))
            $extra=$borrowed.defaultsAdded.H
            RH-Need ((RH-Same $extra.state '3145728+256*ordinal') -and (RH-Same $extra.signer '8388608+4096*ordinal') -and
                (RH-Same $extra.cert '20971520+4096*ordinal') -and (RH-Same $extra.der '25165824+4096*ordinal'))
            $r=@{natural=[bool]$d.leaf.natural;extent=[uint32]$leaf.extent;sha256=[string]$leaf.sha256;
                state=[uint64](3145728+256*$o);signer=[uint64](8388608+4096*$o);
                cert=[uint64](20971520+4096*$o);der=[uint64](25165824+4096*$o)}
        }
        'C' {$r=@{natural=[bool]$d.close.natural;status=[int]$d.close.status;same=[bool]$d.close.same}}
        'R' {$r=@{natural=[bool]$d.repeat.natural;same=[bool]$d.repeat.same}}
        '-' {$r=@{natural=[bool]$d.release.natural}}
        'F' {$r=@{natural=[bool]$d.moduleClose.natural;success=[bool]$d.moduleClose.success}}
        'Q' {$r=@{natural=[bool]$d.globalRepeat.natural;same=[bool]$d.globalRepeat.same}}
        'T' {$r=@{natural=[bool]$d.fileClose.natural}}
        'K' {$r=@{natural=[bool]$d.descriptorClose.natural}}
        default {throw [InvalidOperationException]::new('RH_KAT_ACTION')}
    }
    $over=$facts.overrides
    if((RH-Same $a 'A') -and $inputFacts.ContainsKey('allocation')){
        RH-KatPatch $r $over.allocation[$inputFacts.allocation]
    }
    foreach($pair in @(@('B','bootstrap'),@('L','load'),@('X','exports'),@('F','moduleClose'),@('Q','globalRepeat'),@('K','descriptorClose'))){
        if((RH-Same $a $pair[0]) -and $inputFacts.ContainsKey($pair[1])){
            RH-Need ($inputFacts[$pair[1]] -is [bool] -and -not$inputFacts[$pair[1]])
            RH-KatPatch $r $over[$pair[1]]
        }
    }
    if((RH-Same $a 'T') -and $inputFacts.ContainsKey('fileClose') -and $ticket['File']-eq$inputFacts.fileClose){
        RH-KatPatch $r $over.fileClose
    }
    if($inputFacts.ContainsKey('role')){
        $fault=$inputFacts.role;RH-Need ($fault.Length-eq2 -and $fault[0]-ge0 -and $fault[0]-le16)
        $kind=$fault[1]
        if($over.role.ContainsKey($kind)){$patch=$over.role[$kind]}else{
            $matched=@($borrowed.rows|Where-Object {RH-Same $_.input.role[1] $kind})
            RH-Need ($matched.Length-eq1 -and $matched[0].input.role[0]-eq$fault[0])
            $patch=$matched[0].fault
        }
        RH-Need ($null-ne$patch)
        if($o-eq$fault[0] -and (RH-Same $a $patch.event)){
            if($patch.ContainsKey('receipt')){RH-KatPatch $r $patch.receipt}
            elseif($kind -in @('signer_mismatch','c1_unbound')){
                $matched=@($leafClarifier.change|Where-Object {RH-Same $_.roleFault $kind})
                RH-Need ($matched.Length-eq1 -and (RH-Same $matched[0].event $a))
                RH-KatPatch $r $matched[0].override
            }else{RH-KatPatch $r $patch.override}
        }
    }
    return $r
}
function RH-KatEqual($actual,$expected) {
    RH-Need ($actual.Count-eq$expected.Count)
    foreach($key in $actual.Keys){
        RH-Need ($expected.ContainsKey($key))
        if(RH-Same $key 'events'){
            RH-Need ($actual[$key].Length-eq$expected[$key].Length)
            for($i=0;$i-lt$actual[$key].Length;$i++){RH-Need (RH-Same $actual[$key][$i] $expected[$key][$i])}
        }elseif($actual[$key] -is [string]){RH-Need ($expected[$key] -is [string] -and (RH-Same $actual[$key] $expected[$key]))}
        else{RH-Need ($actual[$key]-eq$expected[$key])}
    }
}
function RH-KatTicket([string]$name,[string[]]$pins,[hashtable]$facts,[hashtable]$leafClarifier,[hashtable]$borrowed) {
    $o=RH-New $pins
    switch -CaseSensitive ($name) {
        'unarmed_foreign_complete' {
            $foreign=[pscustomobject]@{Sequence=1;Action='A';Role=0;File=16;Owner=$o}
            RH-Complete $o $foreign @{}
        }
        'double_reserve_same_owner' {
            $t=RH-Reserve $o;RH-Need ($null-ne$t);RH-Need ($null-eq(RH-Reserve $o))
            RH-Need ([object]::ReferenceEquals($o.Pending,$t))
        }
        'wrong_ticket_identity' {
            $t=RH-Reserve $o
            $foreign=[pscustomobject]@{Sequence=$t['Sequence'];Action=$t['Action'];Role=$t['Role'];File=$t['File'];Owner=$o}
            RH-Complete $o $foreign @{}
            RH-Need ([object]::ReferenceEquals($o.Pending,$t))
        }
        'stale_after_completed_A' {
            $t=RH-Reserve $o;RH-Complete $o $t (RH-KatFake $t @{} $facts $leafClarifier $borrowed)
            RH-Need ($o.Descriptor-eq'owned' -and $null-eq$o.Pending)
            RH-Complete $o $t @{}
            RH-Need ($o.Descriptor-eq'owned' -and $o.DescriptorRaw-eq1048576)
        }
        'after_terminal_successor_refused' {
            $t=RH-Reserve $o
            RH-Complete $o $t (RH-KatFake $t @{allocation='unknown'} $facts $leafClarifier $borrowed)
            RH-Need ($o.Descriptor-eq'unknown' -and $o.DescriptorRaw-eq1048576)
            RH-Need ($null-eq(RH-Reserve $o))
        }
        default {throw [InvalidOperationException]::new('RH_KAT_TICKET')}
    }
    RH-Need ($o.Done -and $o.Held -and $o.Next.Length-eq0)
    return [pscustomobject]@{status=$o.Status;calls=$o.Events.Count}
}
function RH-KatCustody([string]$name,[string[]]$pins,[hashtable]$facts,[hashtable]$leafClarifier,[hashtable]$borrowed) {
    $o=RH-New $pins
    switch -CaseSensitive ($name) {
        'receipt_post_return_mutation' {
            $t=RH-Reserve $o;$r=RH-KatFake $t @{} $facts $leafClarifier $borrowed
            RH-Complete $o $t $r
            RH-Need ($o.Descriptor-eq'owned' -and $o.DescriptorRaw-eq1048576 -and $o.Next-eq'B' -and $null-eq$o.Pending)
            $r['raw']=[uint64]2097152;$r['bytes']=[uint32]1
            $refused=$false
            try{$o.LastReceipt['raw']=[uint64]3}catch{$refused=$true}
            RH-Need ($refused -and $o.LastReceipt['raw']-eq1048576 -and $o.LastReceipt['bytes']-eq1192 -and
                [object]::ReferenceEquals($o.CompletionReceiptRaw,$r) -and $o.DescriptorRaw-eq1048576 -and $o.Events.Count-eq1)
        }
        'readonly_ticket_mutation' {
            $t=RH-Reserve $o;$refused=$false
            try{$t['Action']='B'}catch{$refused=$true}
            RH-Need ($refused -and (RH-Same $t['Action'] 'A') -and [object]::ReferenceEquals($o.Pending,$t))
            RH-Complete $o $t (RH-KatFake $t @{} $facts $leafClarifier $borrowed)
            RH-Need ($o.Descriptor-eq'owned' -and $o.Next-eq'B' -and $o.Events.Count-eq1 -and [object]::ReferenceEquals($o.LastTicket,$t))
        }
        'malformed_nested_raw_retained' {
            $t=RH-Reserve $o;$r=@{natural=$true;raw=@{invented=[int]1};bytes=[uint32]1192}
            RH-Complete $o $t $r
            $r['raw']['invented']=[int]2
            RH-Need ($o.Descriptor-eq'unknown' -and $o.Status-eq'RECEIPT_SHAPE' -and $null-eq$o.LastReceipt -and
                [object]::ReferenceEquals($o.CompletionReceiptRaw,$r) -and [object]::ReferenceEquals($o.CompletionTicketRaw,$t) -and
                [object]::ReferenceEquals($o.Pending,$t) -and $o.Done -and $o.Held -and $o.Events.Count-eq1 -and
                $null-eq(RH-Reserve $o))
        }
        'wrong_scalar_type_snapshot' {
            $t=RH-Reserve $o;$r=@{natural=$true;raw=[int]1048576;bytes=[uint32]1192}
            RH-Complete $o $t $r
            $r['raw']=[uint64]1048576
            RH-Need ($o.Descriptor-eq'unknown' -and $o.Status-eq'RECEIPT_SHAPE' -and
                $o.LastReceipt['raw']-is[int] -and $o.LastReceipt['raw']-eq1048576 -and $o.Done -and $o.Held -and
                $o.Events.Count-eq1 -and $null-eq(RH-Reserve $o))
        }
        'foreign_complete_raw_retention' {
            $a=RH-Reserve $o;RH-Complete $o $a (RH-KatFake $a @{} $facts $leafClarifier $borrowed)
            $t=RH-Reserve $o;$foreign=RH-Ticket $o;$r=@{natural=$true;identity=$true}
            RH-Need (-not[object]::ReferenceEquals($t,$foreign) -and (RH-Same $foreign['Action'] 'B') -and
                $foreign['Sequence']-eq$t['Sequence'])
            RH-Complete $o $foreign $r
            RH-Need ($o.Status-eq'QUARANTINED' -and [object]::ReferenceEquals($o.LastTicket,$a) -and $o.LastReceipt['raw']-eq1048576 -and
                [object]::ReferenceEquals($o.CompletionTicketRaw,$foreign) -and [object]::ReferenceEquals($o.CompletionReceiptRaw,$r) -and
                [object]::ReferenceEquals($o.Pending,$t) -and $o.Done -and $o.Held -and $o.Events.Count-eq2 -and
                $null-eq(RH-Reserve $o))
        }
        default{throw [InvalidOperationException]::new('RH_KAT_CUSTODY')}
    }
}
$expectedPins=@(
    @(28904,'12f9fb76c730fd5f7d703fca83873b3db353e8e79794d3b1baf54ac317fa4594'),
    @(9717,'3689ea188681ab95b743b39ca55b00fafc4b2d8d89dd7a53732452a11172cd5a'),
    @(1115,'c53c3d615eb94993ed751a8c47756031297acd176d6352ef36f2124081a9f18f'),
    @(1723,'85c3d07c43399b75c8b6499aada2a0449ec13f19101933047cf6ba974838155b'),
    @(9822,'eede0a5d908b5538bc93dd3ab5321d27c6db582093ae16ba326c123af308f5b1'),
    @(2503,'9e2d2aed551a03c1d4453b17fa8fe59809c0538367650317e95c9461bf04408a')
)
RH-Need ($katRaw.Length-eq6 -and $katRepeat.Length-eq6 -and $katSlots.Length-eq6)
$docs=[object[]]::new(6)
try{
    for($i=0;$i-lt6;$i++){
        $docs[$i]=RH-KatRead $katRaw[$i] $katRepeat[$i] $expectedPins[$i][0] $expectedPins[$i][1] $katSlots[$i]
    }
    $prereg=$docs[0];$facts=$docs[1];$ticketClarifier=$docs[2];$leafClarifier=$docs[3];$borrowed=$docs[4];$custody=$docs[5]
    RH-Need ($prereg.rows.Length-eq31 -and $borrowed.rows.Length-eq4 -and $facts.leaf.Length-eq17 -and $facts.ticketControls.Length-eq5)
    $pins=[string[]]::new(16)
    for($i=0;$i-lt16;$i++){$pins[$i]=$facts.leaf[$i].sha256}
    $records=[Collections.Generic.List[string]]::new(35)
    $counts=[ordered]@{cases=0;events=0;held=0;observedPrior=0;acceptedPrior=0;newObserved=0;releasedRoles=0;retiredFiles=0}
    $events=[ordered]@{A=0;B=0;L=0;X=0;F=0;Q=0;K=0;'+'=0;G=0;P=0;V=0;D=0;S=0;H=0;C=0;R=0;'-'=0;T=0}
    foreach($row in (@($prereg.rows)+@($borrowed.rows))){
        $o=RH-New $pins
        while(-not$o.Done){
            $t=RH-Reserve $o;RH-Need ($null-ne$t)
            $fake=RH-KatFake $t $row.input $facts $leafClarifier $borrowed
            RH-Complete $o $t $fake
        }
        $expected=if($row.ContainsKey('expect')){$row.expect}else{$row.expected}
        $actual=RH-Receipt $o;RH-KatEqual $actual $expected
        RH-Need ($null-eq(RH-Reserve $o))
        foreach($key in @('observedPrior','acceptedPrior','newObserved','releasedRoles','retiredFiles')){$counts[$key]+=$actual[$key]}
        $counts.cases++;$counts.events+=$actual.events.Length;$counts.held+=[int]$actual.held
        foreach($event in $actual.events){$name=$event.Split(':')[0];RH-Need ($events.Contains($name));$events[$name]++}
        $records.Add((ConvertTo-Json -InputObject @($row.id,$actual) -Compress -Depth 10))
    }
    foreach($key in $counts.Keys){RH-Need ($counts[$key]-eq$borrowed.combinedCounts[$key])}
    foreach($key in $events.Keys){
        $suffix=if($key-eq'+'){'AddRef'}elseif($key-eq'-'){'Release'}else{$key}
        RH-Need ($events[$key]-eq$borrowed.combinedCounts['calls'+$suffix])
    }
    $raw=[Text.Encoding]::ASCII.GetBytes([string]::Join("`n",$records.ToArray())+"`n")
    RH-Need ($raw.Length-eq27279 -and (RH-Same (RH-KatHash $raw) '6930d0ce0d0120712fac431e669dd3fa213eae8058a57763650cec89aa1af9d8'))
    $ticketCount=0
    foreach($row in $facts.ticketControls){
        $expected=if(RH-Same $row.id $ticketClarifier.id){$ticketClarifier.correctExpected}else{$row.expect}
        $actual=RH-KatTicket $row.id $pins $facts $leafClarifier $borrowed
        RH-Need ((RH-Same $actual.status $expected) -and $actual.calls-eq$row.calls)
        $ticketCount++
    }
    RH-Need ($ticketCount-eq5 -and $custody.cases.Count-eq5 -and $custody.expected.cases-eq5 -and
        (RH-Same $custody.expected.priorRoleRowsSha '6930d0ce0d0120712fac431e669dd3fa213eae8058a57763650cec89aa1af9d8'))
    $custodyCount=0
    foreach($row in $custody.cases){RH-KatCustody $row.id $pins $facts $leafClarifier $borrowed;$custodyCount++}
    RH-Need ($custodyCount-eq5)
}finally{
    for($i=5;$i-ge0;$i--){RH-KatRetire $katSlots[$i]}
}
foreach($slot in $katSlots){RH-Need ($slot.Retired -and -not$slot.Reserved -and -not$slot.Unknown -and $null-eq$slot.Document)}
for($i=0;$i-lt6;$i++){
    RH-Need ((RH-Same (RH-KatHash $katRaw[$i]) $expectedPins[$i][1]) -and
        (RH-Same (RH-KatHash $katRepeat[$i]) $expectedPins[$i][1]))
}
[Console]::WriteLine('RAM_R7C_RETAINED_HELPER_SUBOWNERSHIP_PS_NEUTRAL cases=35 events=2858 held=19 observedPrior=218 acceptedPrior=217 newObserved=6 releasedRoles=233 retiredFiles=291 tickets=5 custody=5 rowBytes=27279 rowSha=6930d0ce0d0120712fac431e669dd3fa213eae8058a57763650cec89aa1af9d8 source_repeat=YES known_retire=YES native=NO provider=NO compiler=NO')
return [int]0
