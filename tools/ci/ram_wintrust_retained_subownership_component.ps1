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
