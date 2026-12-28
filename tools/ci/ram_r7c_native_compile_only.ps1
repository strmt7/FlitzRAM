# Original R7c hosted Windows stock compile-only native host object prototype.
# Exact SDK26100 header observations bound; dormant until separate one-event source authority.
# No link, FXC, loader, target/device, install, redistribution or rights claim.
# Retains the exact relevant prior R7a hosted stock profile and direct process proof.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:authority='ADMITTED_COMPILE_ONLY'
$script:expectedParent='caa603f891bd6536b9a55473f96e26afb488bc37a1a6e210bf157ecf9477217a'
$script:expectedStockBytes=69380219L # Exact prior 40 roles plus the two genuinely observed SDK26100 headers.
$script:result=[ordered]@{state='HOLD';phase='admission';predicate='NONE';rows=@();knownClose=$false;postClose=$false;acquireUnknown=$false;closeUnknown=$false;directUnknown=$false;fileId='UNASSESSED';hardLinks='UNASSESSED';compiler=$false;compilerAttempted=$false;compilerDirect=$null;stockRoles=0;projectRoles=0;postHeaderRoles=0;postHeaderBytes=0L;postHeaderDigest='';includeRows=0;projectEdges=0;includeRefusal=$null;object=$null;objectRefusal=$null;link=$false;fxc=$false;loader=$false;target=$false;device=$false;descendantContainment='UNASSESSED';rights='UNASSESSED';accessRole='NONE';deniedAccess=$null;reservedBytes=0L;hashBytes=0L;hashCalls=0;knownAuxClose=$false;auxSlotEmpty=$false;signatureGraphs=0;signatureGraphsKnown=$false;signatureCertificatesClosed=$false;directReadersClosed=$false;directProcessClosed=$false;modulePathRestored=$false}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:getSig=$null
$script:signatureGraph=[Collections.Generic.List[object]]::new()
$script:aux=[pscustomobject]@{kind='NONE';value=$null;context=$null;sequence=$null;related=$null;reserved=$false;known=$false;closeAttempted=$false;relatedReserved=$false;relatedKnown=$false;relatedCloseAttempted=$false;relatedRetired=$false}
$script:psRoot='C:\Program Files\PowerShell\7'
$oldModulePath=$env:PSModulePath
$modulePathChanged=$false
$PSModuleAutoLoadingPreference='None'
function Need([bool]$ok,[string]$reason){if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7c compile-only predicate')}}
# One script-owned auxiliary slot, allocated before all acquisitions. Unknown
# acquisition/retirement retains the entire graph and blocks every later close.
function Aux-Prepare([string]$kind,[object]$context){
    $a=$script:aux
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $a.kind-cne'NONE' -or $null-ne$a.value -or $null-ne$a.context -or $null-ne$a.sequence -or $null-ne$a.related -or
       $a.reserved -or $a.known -or $a.closeAttempted -or $a.relatedReserved -or $a.relatedKnown -or $a.relatedCloseAttempted -or $a.relatedRetired -or
       $kind -cnotin @('STOCK_HASH','SOURCE_HASH','CURRENT_IDENTITY','CURRENT_PROCESS','DIRECTORY_ENUM')){
        $script:earlyCloseUnknown=$true;Need $false 'AUX_EMPTY_SLOT'
    }
    $a.kind=$kind;$a.context=$context
}
function Aux-Reserve([string]$kind){
    $a=$script:aux
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $a.kind-cne$kind -or $a.reserved -or $a.known -or $null-ne$a.value -or $a.closeAttempted){
        $script:earlyCloseUnknown=$true;Need $false 'AUX_RESERVE'
    }
    $a.reserved=$true;$script:acquireUnknown=$true
}
function Aux-Admit([string]$kind){
    $a=$script:aux
    Need ($script:acquireUnknown -and !$script:earlyCloseUnknown -and $a.reserved -and !$a.known -and $a.kind-ceq$kind -and
          $null-ne$a.value -and $a.value -is [IDisposable]) 'AUX_ACQUIRE_KNOWN'
    $typed=if($kind-cin@('STOCK_HASH','SOURCE_HASH')){$a.value -is [Security.Cryptography.IncrementalHash]}
          elseif($kind-ceq'CURRENT_IDENTITY'){$a.value -is [Security.Principal.WindowsIdentity]}
          elseif($kind-ceq'CURRENT_PROCESS'){$a.value -is [Diagnostics.Process]}
          elseif($kind-ceq'DIRECTORY_ENUM'){$a.value -is [Collections.IEnumerator]}
          else{$false}
    Need $typed 'AUX_TYPE'
    $a.known=$true;$a.reserved=$false;$script:acquireUnknown=$false
}
function Aux-Finish([string]$kind){
    $a=$script:aux
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect){return $false}
    if($a.kind-cne$kind -or $a.reserved -or $a.closeAttempted -or $a.relatedReserved -or $a.relatedCloseAttempted -or $a.relatedRetired -or
       ($a.known -and $null-eq$a.value) -or (!$a.known -and $null-ne$a.value) -or
       ($a.relatedKnown -and $null-eq$a.related) -or (!$a.relatedKnown -and $null-ne$a.related)){
        $script:earlyCloseUnknown=$true;Need $false 'AUX_FINISH_SHAPE'
    }
    # Clear private byte storage before retiring the associated digest. If
    # clearing fails, retain both; no later Dispose or ordinary cleanup.
    if($a.context -is [byte[]]){
        try{[Array]::Clear($a.context,0,$a.context.Length)}catch{$script:earlyCloseUnknown=$true;throw}
    }
    if($a.relatedKnown){
        $a.relatedCloseAttempted=$true
        try{$a.related.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
        $a.relatedRetired=$true
    }
    $hadOwner=$a.known
    if($hadOwner){
        $a.closeAttempted=$true
        try{$a.value.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
    }
    $a.kind='NONE';$a.value=$null;$a.context=$null;$a.sequence=$null;$a.related=$null
    $a.reserved=$false;$a.known=$false;$a.closeAttempted=$false
    $a.relatedReserved=$false;$a.relatedKnown=$false;$a.relatedCloseAttempted=$false;$a.relatedRetired=$false
    return $hadOwner
}
function Stock-Access([IO.FileSystemInfo]$f,[string]$role){
    $script:result.accessRole=$role
    $acl=[IO.FileSystemAclExtensions]::GetAccessControl($f)
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $ti='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $trusted=@('S-1-5-18','S-1-5-32-544',$ti)
    Need ($owner -cin $trusted) 'stock role owner'
    $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    Need ($rules.Count -gt 0 -and $rules.Count -le 128) 'bounded stock ACL rules'
    for($ordinal=0;$ordinal -lt $rules.Count;$ordinal++){
        $rule=$rules[$ordinal]
        if($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.IdentityReference.Value -cnotin $trusted){
            $mask=[long]$rule.FileSystemRights -band 0x500d0156L
            if($mask -ne 0){
                $sid=$rule.IdentityReference.Value
                Aux-Prepare 'CURRENT_IDENTITY' $null
                $currentClosed=$false
                try{
                    Aux-Reserve 'CURRENT_IDENTITY'
                    $script:aux.value=[Security.Principal.WindowsIdentity]::GetCurrent()
                    Need ($null-ne$script:aux.value) 'CURRENT_PRINCIPAL_OWNER'
                    Aux-Admit 'CURRENT_IDENTITY'
                    $isCurrent=$null-ne$script:aux.value.User -and $sid-ceq$script:aux.value.User.Value
                }finally{$currentClosed=Aux-Finish 'CURRENT_IDENTITY'}
                Need $currentClosed 'CURRENT_PRINCIPAL_CLOSE'
                $category=if($isCurrent){'CURRENT_PRINCIPAL'}
                elseif($sid -ceq 'S-1-5-32-545'){'BUILTIN_USERS'}
                elseif($sid -ceq 'S-1-5-11'){'AUTHENTICATED_USERS'}
                elseif($sid -ceq 'S-1-1-0'){'EVERYONE'}
                elseif($sid -ceq 'S-1-15-2-1'){'APPLICATION_PACKAGES'}
                elseif($sid -ceq 'S-1-15-2-2'){'RESTRICTED_APP_PACKAGES'}
                elseif($sid -ceq 'S-1-3-0'){'CREATOR_OWNER'}
                elseif($sid -ceq 'S-1-3-1'){'CREATOR_GROUP'}
                else{'OTHER_NON_STOCK'}
                $inherit=[int]$rule.InheritanceFlags
                $propagate=[int]$rule.PropagationFlags
                $directory=$f -is [IO.DirectoryInfo]
                $observation=[ordered]@{
                    role=$role;ordinal=$ordinal;ruleCount=$rules.Count;
                    category=$category;currentPrincipal=$isCurrent;writeLikeMask=$mask;
                    inherited=[bool]$rule.IsInherited;directory=$directory;
                    inheritanceFlags=$inherit;propagationFlags=$propagate
                }
                # A CREATOR_OWNER inherit-only placeholder does not control
                # access to this attached directory (Microsoft ACE_HEADER
                # and ACE inheritance rules). No exception for files, mapped
                # creator SIDs, effective ACEs or any other principal. All
                # selected files retain the original independent check.
                if($directory -and $sid -ceq 'S-1-3-0' -and !$isCurrent -and
                    $inherit -cin @(1,2,3) -and $propagate -cin @(2,3)){
                    Need ($script:nonEffectiveCreatorOwner.Count -lt 256) 'bounded non-effective directory placeholder receipts'
                    $script:nonEffectiveCreatorOwner.Add($observation)
                    continue
                }
                $script:result.deniedAccess=$observation
                Need $false 'no untrusted stock write-like allow ACE'
            }
        }
    }
    $sec=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
    $sddl=$acl.GetSecurityDescriptorSddlForm($sec)
    Need ($sddl.Length -gt 0 -and $sddl.Length -le 16384) 'bounded stock ACL'
    return ,([ordered]@{owner=$owner;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sddl))).ToLowerInvariant()})
}

function Chain([string]$path){
    Need ($path.Length-le220 -and $path-cmatch '\A[A-Za-z]:\\' -and [IO.Path]::GetFullPath($path)-ceq$path) 'FIXED_PATH'
    $ancestors=[Collections.Generic.List[string]]::new()
    $parent=[IO.Directory]::GetParent($path)
    while($null-ne$parent){
        Need ($ancestors.Count-lt16) 'ANCESTOR_CAP'
        $ancestors.Add($parent.FullName);$parent=$parent.Parent
    }
    for($i=$ancestors.Count-1;$i-ge0;$i--){
        $d=[IO.DirectoryInfo]::new($ancestors[$i]);$d.Refresh()
        Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0 -and $null-eq$d.LinkTarget -and
              [string]::Equals($d.FullName,$ancestors[$i],[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_ANCESTOR'
    }
}
function Mark([string]$path){
    Chain $path
    $f=[IO.FileInfo]::new($path);$f.Refresh()
    Need ($f.Exists -and ([long]$f.Attributes-band 0x455640L)-eq0 -and $null-eq$f.LinkTarget -and
          [string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_LEAF'
    return ,@($f.Length,$f.CreationTimeUtc.Ticks,$f.LastWriteTimeUtc.Ticks,[long]$f.Attributes)
}
function Same($left,$right){
    $left.Count-eq4 -and $right.Count-eq4 -and ($left -join ':')-ceq($right -join ':')
}
function Hash([IO.FileStream]$s,[long]$bytes){
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $null-eq$s -or $s.SafeFileHandle.IsClosed -or $s.SafeFileHandle.IsInvalid){
        $script:earlyCloseUnknown=$true;Need $false 'KNOWN_HASH_STREAM'
    }
    Need ($bytes-gt0 -and $bytes-le32MB -and $s.Length-eq$bytes -and
          $script:result.hashCalls-lt1152 -and $script:result.hashBytes-le(543684977L-$bytes)) 'EXACT_HELD_EXTENT'
    $script:result.hashCalls++;$script:result.hashBytes+=$bytes
    $s.Position=0
    $buffer=[byte[]]::new(65536)
    $script:result.knownAuxClose=$false
    Aux-Prepare 'STOCK_HASH' $buffer
    try{
        Aux-Reserve 'STOCK_HASH'
        $script:aux.value=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        Aux-Admit 'STOCK_HASH'
        $left=$bytes
        while($left-gt0){
            $take=[int][Math]::Min($left,$buffer.Length)
            $s.ReadExactly($buffer,0,$take);$script:aux.value.AppendData($buffer,0,$take);$left-=$take
        }
        Need ($s.Position-eq$bytes -and $s.ReadByte()-eq -1 -and $s.Length-eq$bytes) 'EXACT_HELD_EOF'
        $digest=[Convert]::ToHexString($script:aux.value.GetHashAndReset()).ToLowerInvariant()
    }finally{$script:result.knownAuxClose=Aux-Finish 'STOCK_HASH'}
    Need $script:result.knownAuxClose 'EXACT_HASH_AUX_RETIRE'
    return $digest
}
function Access([string]$path,[string]$role,[string]$owner,[string]$acl){
    Chain $path
    $f=[IO.FileInfo]::new($path)
    $a=Stock-Access $f $role
    Need ($a.owner-ceq$owner -and $a.sha256-ceq$acl) 'PRIOR_OR_FIXED_PROTECTED_FILE_ACL'
}
function CommandIdentity([string]$qualified,[string]$name,[string]$module,[string]$dll){
    $found=@(Microsoft.PowerShell.Core\Get-Command -Name $qualified -ErrorAction Stop)
    Need ($found.Count -eq 1 -and $found[0] -is [System.Management.Automation.CmdletInfo] -and $found[0].Name -ceq $name -and $found[0].ModuleName -ceq $module) 'exact stock cmdlet identity'
    $c=$found[0]
    Need ([string]::Equals($c.ImplementingType.Assembly.Location,[IO.Path]::Combine($script:psRoot,$dll),[StringComparison]::OrdinalIgnoreCase)) 'exact stock cmdlet implementation'
    return $c
}
function Open-Reserved($h){
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $h.known -or $h.reserved -or $null-ne$h.stream -or $h.closeAttempted){
        $script:earlyCloseUnknown=$true;Need $false 'OWNER_SLOT_EMPTY'
    }
    $h.reserved=$true;$script:acquireUnknown=$true
    $h.stream=[IO.File]::Open($h.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    Need ($null-ne$h.stream -and $h.stream.CanRead -and $h.stream.CanSeek -and
          !$h.stream.SafeFileHandle.IsClosed -and !$h.stream.SafeFileHandle.IsInvalid) 'KNOWN_STREAM'
    $h.known=$true;$h.reserved=$false;$script:acquireUnknown=$false
}
function Hold($spec,$roots,[bool]$prior){
    $name=$spec[0];$base=$spec[1];$relative=$spec[2]
    $path=[IO.Path]::Combine($roots[$base],$relative)
    $script:result.phase='stock-leaf';$script:result.accessRole=$name
    Need (!$script:acquireUnknown -and !$script:earlyCloseUnknown -and $script:held.Count-lt42 -and $script:paths.Add($path)) 'FIXED_DISTINCT_ROLE_CAP'
    $mark=Mark $path
    $n=[long]$mark[0]
    Need ($n-gt0 -and $n-le32MB -and (!$prior -or $n-eq$spec[3])) 'FIXED_LENGTH'
    if(!$prior){Need ($n-le4MB) 'NEW_HEADER_CAP'}
    Need ($script:result.reservedBytes-le(69380219L-$n)) 'TOTAL_RESERVED_CAP'
    $script:result.reservedBytes+=$n
    Access $path $name $spec[5] $spec[6]
    $row=[ordered]@{role=$name;bytes=$n;sha256='';prior=$prior;owner=$spec[5];aclSha256=$spec[6];version='';signer=$spec[8];repeat=$false;retired=$false}
    $h=[pscustomobject]@{path=$path;mark=$mark;stream=$null;row=$row;known=$false;reserved=$false;closeAttempted=$false;retired=$false}
    $script:held.Add($h);Open-Reserved $h
    $sha=Hash $h.stream $n
    Need ((Same $mark (Mark $path)) -and (!$prior -or $sha-ceq$spec[4])) 'FIXED_STRONG'
    $ver=if($spec[7]-cne''){
        [Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion
    }else{''}
    Need ($ver-ceq$spec[7]) 'FIXED_VERSION'
    if($spec[8]-cne''){
        Need ($null-ne$script:getSig) 'QUALIFIED_SECURITY_CMDLET'
        # Exact PowerShell Signature is not disposable; it retains the returned
        # signer/time X509Certificate2 references. Keep the complete graph in a
        # bounded script slot, retire distinct exposed certificates exactly once.
        # Internal cmdlet native ownership is not asserted by this receipt.
        Need (!$script:acquireUnknown -and !$script:earlyCloseUnknown -and !$script:unknownDirect -and
              $script:signatureGraph.Count-lt16) 'SIGNATURE_GRAPH_CAP'
        $sg=[pscustomobject]@{reserved=$true;known=$false;receipt=$null;certificate=$null;timestamp=$null;
           signerCloseAttempted=$false;signerRetired=$false;timestampCloseAttempted=$false;timestampRetired=$false}
        $script:signatureGraph.Add($sg);$script:acquireUnknown=$true
        try{
            $sg.receipt=& $script:getSig -LiteralPath $path
            Need ($sg.receipt -is [System.Management.Automation.Signature]) 'SIGNATURE_RECEIPT_SHAPE'
            $sg.certificate=$sg.receipt.SignerCertificate
            $sg.timestamp=$sg.receipt.TimeStamperCertificate
            Need (($null-eq$sg.certificate -or $sg.certificate -is [Security.Cryptography.X509Certificates.X509Certificate2]) -and
                  ($null-eq$sg.timestamp -or $sg.timestamp -is [Security.Cryptography.X509Certificates.X509Certificate2]) -and
                  ($null-eq$sg.certificate -or $null-eq$sg.timestamp -or ![object]::ReferenceEquals($sg.certificate,$sg.timestamp))) 'SIGNATURE_CERTIFICATE_SHAPE'
            # Unexpected reference reuse has uncertain provenance; keep all
            # slots and stop before either release. No duplicate disposal.
            for($i=0;$i-lt$script:signatureGraph.Count-1;$i++){
                $priorGraph=$script:signatureGraph[$i]
                Need ($priorGraph.known -and !$priorGraph.reserved -and $priorGraph.signerRetired -and $priorGraph.timestampRetired) 'SIGNATURE_PRIOR_GRAPH'
                foreach($cert in @($sg.certificate,$sg.timestamp)){
                    if($null-ne$cert){
                        Need (![object]::ReferenceEquals($cert,$priorGraph.certificate) -and
                              ![object]::ReferenceEquals($cert,$priorGraph.timestamp)) 'SIGNATURE_CERTIFICATE_DISTINCT'
                    }
                }
            }
            $sg.known=$true;$sg.reserved=$false;$script:acquireUnknown=$false
            Need ($sg.receipt.Status-eq[System.Management.Automation.SignatureStatus]::Valid -and $null-ne$sg.certificate -and $sg.certificate.RawData.Length-gt0 -and $sg.certificate.RawData.Length-le16384) 'KNOWN_SIGNER_PRESENT'
            $leaf=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($sg.certificate.RawData)).ToLowerInvariant()
            Need ($leaf-ceq$spec[8]) 'EXACT_PRIOR_SIGNER'
        }finally{
            if(!$script:acquireUnknown -and !$script:earlyCloseUnknown -and !$script:unknownDirect -and $sg.known -and !$sg.reserved){
                if($null-ne$sg.timestamp){
                    $sg.timestampCloseAttempted=$true
                    try{$sg.timestamp.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
                }
                $sg.timestampRetired=$true
                if($null-ne$sg.certificate){
                    $sg.signerCloseAttempted=$true
                    try{$sg.certificate.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
                }
                $sg.signerRetired=$true
            }
        }
        Need ($sg.known -and !$sg.reserved -and $sg.signerRetired -and $sg.timestampRetired) 'SIGNATURE_GRAPH_RETIRE'
    }
    $h.row.sha256=$sha;$h.row.version=$ver
}
$known=@(
    @('engine/pwsh.exe','engine','pwsh.exe',301344L,'d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/System.Management.Automation.dll','engine','System.Management.Automation.dll',19674936L,'f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1','engine','Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1',15415L,'fcf6ceab40a322289e03dbbf5ec67b66f0d1e28b3fa36c17d24aba58cf0fb1e0','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('engine/Microsoft.PowerShell.Security.dll','engine','Microsoft.PowerShell.Security.dll',345888L,'d74f408d35e40acbecdd44901ec9cf203ad7ecfc8bf11d4fbf8918a7f08f1651','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/Modules/Microsoft.PowerShell.Security/Security.types.ps1xml','engine','Modules\Microsoft.PowerShell.Security\Security.types.ps1xml',20149L,'0f6fbb5936c00f2dd5a572158c8bc6984037ad0b88d11a342dbf9156e7c0f871','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('compiler-bin/cl.exe','compiler-bin','cl.exe',784232L,'d8c46a127d398eba987caecda686ec54f8563774535d364a784aaffac7daadee','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','19.52.37032.0','d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed'),
    @('compiler-bin/c1xx.dll','compiler-bin','c1xx.dll',12583264L,'b81dee743af12f5447d091b132a15613e3ab28aeae69b3c16c708101a7926691','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','19.52.37032.0','c30b441672c82883d92eddac6d24cb57e9960bda4486c7fb5865e74157f35850'),
    @('compiler-bin/c2.dll','compiler-bin','c2.dll',12683576L,'edec5bd39cd78cf31137e7a387f94753dc69b5a1ed5a16725a61aa1bfbe67580','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','19.52.37032.0','d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed'),
    @('compiler-bin/mspdbcore.dll','compiler-bin','mspdbcore.dll',1528632L,'b0c5a6f7ada4aa2e282d6107970b466051493297525aeddb5a0dbb8ab302f496','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed'),
    @('compiler-bin/mspdbsrv.exe','compiler-bin','mspdbsrv.exe',230752L,'bcc707840095d405d50117fcdf7a885b43959299e578caae3103fc7ae16a3e6b','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed'),
    @('system32/advapi32.dll','system32','advapi32.dll',766072L,'a6ca21a4a4eebe07cc74dddcc0c9b1373c3947cac4cc22b8ac1eadd54463f014','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.3624 (WinBuild.160101.0800)',''),
    @('system32/kernel32.dll','system32','kernel32.dll',857856L,'ea6ea7ae7fc4c8231e8703a20c669381ef0573122d28cda85fed8ba9d739313b','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.33822 (WinBuild.160101.0800)',''),
    @('compiler-bin/vcruntime140.dll','compiler-bin','vcruntime140.dll',176576L,'9d12c295fba8685169363c04bc6fccf59b411056a9e7ba4fb0c9925890c949f0','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','224d2d27dcf6af3d93044f66a040422cc28498d8c1d26100aab1261c6b2f13c4'),
    @('system32/ole32.dll','system32','ole32.dll',1708056L,'7c04e298bf478b5081d2d4305f933c9b7006e778a83a91ba80f757d4b62ecf7d','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.6725 (WinBuild.160101.0800)',''),
    @('compiler-bin/msvcp140.dll','compiler-bin','msvcp140.dll',652224L,'f4e03fd1479712e9224d7a9ff10bfe03a91718639985cbfaf25dbe374d55c09f','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','224d2d27dcf6af3d93044f66a040422cc28498d8c1d26100aab1261c6b2f13c4'),
    @('compiler-bin/vcruntime140_1.dll','compiler-bin','vcruntime140_1.dll',50544L,'89dacbd95c48e636dce8fccb5c67aa47db4fd1af4b83c6c8dcad3539173446e2','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45'),
    @('system32/version.dll','system32','version.dll',55192L,'cea99f212af557a9613150c5509631403ed0f05f5d9a06ac42039bd59b40e39a','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.1150 (WinBuild.160101.0800)',''),
    @('system32/ntdll.dll','system32','ntdll.dll',2541760L,'f47edd6fd2263b2d0336b4e0d37e4ff28c1186e4345befbb5dda2998884858cf','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.34029 (WinBuild.160101.0800)',''),
    @('system32/shlwapi.dll','system32','shlwapi.dll',445144L,'c4e3278b2ebac6045a16fa4ce3bb810c6454c50260e08696b4b5cb8f6166f715','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.1 (WinBuild.160101.0800)',''),
    @('system32/psapi.dll','system32','psapi.dll',42696L,'aee47f2535e0196552513d37be8411a9b9c649a50c3d847488162580d8b88793','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.1 (WinBuild.160101.0800)',''),
    @('system32/xmllite.dll','system32','xmllite.dll',249480L,'9c115afa36b32c69fd2d9c3354b5a4189a678e4c3c9acca225f997e20f12a86d','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.33158 (WinBuild.160101.0800)',''),
    @('system32/mscoree.dll','system32','mscoree.dll',430080L,'07f1ea065c452d37da2ad56ce505184e41947c42a560d8235276e0fb8b758701','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.3624 (WinBuild.160101.0800)',''),
    @('system32/icuuc.dll','system32','icuuc.dll',36864L,'59d134ddc15ae0594f0a328979f8201662fc82634ddb7c537b156e7cf871f5eb','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','72, 1, 0, 4 (WinBuild.160101.0800)',''),
    @('compiler-bin/math.dll','compiler-bin','math.dll',282960L,'0121d08fd72b44eb1a3d7e24922de6e23de01ac6dd44de04d557bd3717febdcf','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','19.52.37032.0','36bdc0df7839b6e3dcbec49031c9edc06dd765fd794a6a2691e4f0ccfd01d3a2'),
    @('system32/oleaut32.dll','system32','oleaut32.dll',911968L,'30d217947638f7a574e27327748a07b0bb6b4bd9c3eb11112daaf8fa7ac97ebc','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.34029 (WinBuild.160101.0800)',''),
    @('system32/bcrypt.dll','system32','bcrypt.dll',195144L,'869addb035dca86e5b83c6a014c87627546eac27f114eeb7eb9111d805115e0a','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.34029 (WinBuild.160101.0800)',''),
    @('netfx64/tlbref.dll','netfx64','tlbref.dll',131640L,'149939a7580eb7efbf7f5cdf308842d39bd5b3ee048ebea20fed2127c3a323d6','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','4.8.9221.0 built by: NET481REL1LAST_25H2','bd4560612d5a7e770b8cfb2d035dde90dafcf8ce13439235ff1b38fc4a3c7390'),
    @('compiler-bin/msvcp140_atomic_wait.dll','compiler-bin','msvcp140_atomic_wait.dll',58736L,'64847efbac073ce862be9ddd129e14c73383f56aafd032e5d8ec0852f8cc3780','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45'),
    @('compiler-bin/tbbmalloc.dll','compiler-bin','tbbmalloc.dll',107344L,'bbda5c342528c6471078cacb525bec9ea419f227783e21d548b77ab7cf82740a','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','2021.4','36bdc0df7839b6e3dcbec49031c9edc06dd765fd794a6a2691e4f0ccfd01d3a2'),
    @('compiler-bin/msvcdis140.dll','compiler-bin','msvcdis140.dll',2219320L,'47779915ffb29f8f75cf1b76f35847009d6bfac80ec18b6f0fc3bc9b3d8deb3c','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed'),
    @('system32/dbghelp.dll','system32','dbghelp.dll',2307560L,'e9786d6cfbf1500838f6f308e173631e6ec5064ec695bb847e6e833871e5e840','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.33438 (WinBuild.160101.0800)',''),
    @('compiler-bin/msobj140.dll','compiler-bin','msobj140.dll',182624L,'6812a3ad476a908a3f9764205fe2c3c9fa0f18790f07c0507aecd1211d8e9221','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','c30b441672c82883d92eddac6d24cb57e9960bda4486c7fb5865e74157f35850'),
    @('compiler-bin/pgodb140.dll','compiler-bin','pgodb140.dll',107320L,'3f7652db956d6c30a69e16943c85a3260bf2bf204065fd954ad794e5e7615e58','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37029.0','d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed'),
    @('compiler-bin/msvcp140_1.dll','compiler-bin','msvcp140_1.dll',35696L,'aca2dcb3244aed066f3da13e69976ec9eb5645802d6b8cdf58c562688067c94c','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45'),
    @('system32/rpcrt4.dll','system32','rpcrt4.dll',1182992L,'9c101cd61f8a1f05f340147cc82588bfa1e95c03757294aed1dbb4af8d34a87e','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.1 (WinBuild.160101.0800)',''),
    @('sdk-um/d3dcommon.h','sdk-um','d3dcommon.h',51955L,'1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-um/windows.h','sdk-um','Windows.h',7511L,'b337d661d03a4abefb7b86a2742ce1ad5d19b57cd8b858bd13e7bbcc1dbeeaaa','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('compiler-bin/c1.dll','compiler-bin','c1.dll',3511608L,'afc642f7f1f8aa0b872ce021ad5539689425f2b6a8338bdf017063d069ea1f14','','','',''),
    @('sdk-license/sdk_license.rtf','sdk-license','sdk_license.rtf',248573L,'0f4a26ac9dc50066f8a1bfeaaf3f092d1b9e4791df5487b9f3c31e7c3dc4d7f5','','','',''),
    @('sdk-license/sdk_third_party_notices.rtf','sdk-license','sdk_third_party_notices.rtf',22279L,'ebb6640a8246b39b70322c5cec9aad7a71e86ea7b86c9c604d3a7f3ff1b30e89','','','',''),
    @('sdk-um/d3d12.h','sdk-um','d3d12.h',1573980L,'0813f7a03528c2106f9ef2b2225268aa106bd0e31907986571de318f4e4e0e21','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-shared/dxgi1_4.h','sdk-shared','dxgi1_4.h',60277L,'69f8a3028afe3560fbb026dbdc3dfa923e17d4a8bfe93173a1737a522fd95e11','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','','')
)
$projectSpec=@(
    @('research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp',5474L,'d24081139bdc95bb8f2fe823e0aae87baecfb78faa54dbb00a442c7f9c72e08b','a21e6401e91ccfe9c0d71772538fe179e1c2caacce8be8eaeb83cbdf9e7777a6'),
    @('research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp',6544L,'5e4ca4da83e46b0053bc1fc6db2af8fcdea498e31e197353d876baae88d953ca','9687cc59f27f1792e0cf8f4e59d14ca68e82e5cf3a9fb7c9f5ad44c05d282794'),
    @('research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp',28875L,'123b831f7d1ef1413a4955b26b57e600add3148c9b40f5e08bc997b297e6e04e','4dced999afd30309e3fe50b8b9605fdeca72f36225db999807c8ec670a5e57cc'),
    @('research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp',9179L,'85e2eeea304c79f7b4bc4187e57f14a17150fb5808095ff19fb540a206371b18','bf8da2412403343844d4cd326cff77474bcc07a45419bb71ca10262364557002'),
    @('research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp',4031L,'a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d','b38a79303135418e632584b5b9bf5b21cec8888c08416e53d4b4c6cc646427c0')
)

$roots=@{
 'engine'=$script:psRoot
 'compiler-bin'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64'
 'vc-include'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\include'
 'sdk-bin'='C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
 'sdk-license'='C:\Program Files (x86)\Windows Kits\10\Licenses\10.0.26100.0'
 'sdk-um'='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um'
 'sdk-shared'='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared'
 'sdk-ucrt'='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\ucrt'
 'sdk-winrt'='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\winrt'
 'system32'='C:\Windows\System32'
 'netfx64'='C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
}
$script:rootProof=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$script:project=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$script:projectOrder=[Collections.Generic.List[object]]::new()
$script:post=[Collections.Generic.List[object]]::new()
$script:utf8=[Text.UTF8Encoding]::new($false,$true)
$script:directSlot=[pscustomobject]@{
    startInfo=$null;process=$null;processReserved=$false;processKnown=$false;startAttempted=$false;startReturned=$false;
    naturalRetire=$false;processCloseAttempted=$false;processRetired=$false;
    states=@(
        [pscustomobject]@{reader=$null;stream=$null;buffer=$null;limit=0;used=0;eof=$false;task=$null;taskPending=$false;readerReserved=$false;readerKnown=$false;closeAttempted=$false;retired=$false},
        [pscustomobject]@{reader=$null;stream=$null;buffer=$null;limit=0;used=0;eof=$false;task=$null;taskPending=$false;readerReserved=$false;readerKnown=$false;closeAttempted=$false;retired=$false}
    )
}
$script:unknownDirect=$false
$script:directCount=0
$script:directBytes=0L
$script:ordinal=1
$script:buildWatch=[Diagnostics.Stopwatch]::StartNew()
$script:output=$null
$script:earlyCloseUnknown=$false
$script:acquireUnknown=$false
$script:sourceBytes=0L
function Require([bool]$good,[string]$reason){Need $good $reason}
function Sha([byte[]]$bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()}
function Observe-Roots {
 # Six prior root ACL identities, and five separately observed current roots.
 $fixed=@{
 'compiler-bin'=@('S-1-5-32-544','1d257a0e0a24d1ce8b31a5dfd12dff169d1304bba654b57ca8950845f8d651f2')
 'sdk-bin'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'sdk-um'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'sdk-shared'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'sdk-winrt'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'system32'=@('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','76df4d7bffd291b13d653fdda9ec51e51b101b1e2964d023f2f2ce023557724b')
 }
 foreach($name in @('engine','compiler-bin','vc-include','sdk-bin','sdk-license','sdk-um','sdk-shared','sdk-ucrt','sdk-winrt','system32','netfx64')){
  $path=$roots[$name];Chain ([IO.Path]::Combine($path,'closed-role'))
  $d=[IO.DirectoryInfo]::new($path);$a=Stock-Access $d $name
  if($fixed.ContainsKey($name)){Need ($a.owner-ceq$fixed[$name][0] -and $a.sha256-ceq$fixed[$name][1]) 'EXACT_STOCK_ROOT'}
  $d.Refresh();$observed=@($d.CreationTimeUtc.Ticks,[long]$d.Attributes,$a.owner,$a.sha256)-join ':'
  if($script:rootProof.ContainsKey($name)){Need ($script:rootProof[$name]-ceq$observed) 'STOCK_ROOT_REPEAT'}
  else{$script:rootProof.Add($name,$observed)}
 }
 Need ($script:rootProof.Count-eq11) 'STOCK_ROOT_ROSTER'
}
function Admit-Role($spec){
 if($spec[5]-ceq'' -or $spec[6]-ceq''){
  # Three exact prior bodies, current trusted ACL observed and repeated, not inferred.
  Need ($spec[0]-cin@('compiler-bin/c1.dll','sdk-license/sdk_license.rtf','sdk-license/sdk_third_party_notices.rtf') -and
        $spec[5]-ceq'' -and $spec[6]-ceq'' -and $spec[7]-ceq'' -and $spec[8]-ceq'') 'FIXED_BODY_ONLY_ROLE'
  $path=[IO.Path]::Combine($roots[$spec[1]],$spec[2]);Chain $path
  $a=Stock-Access ([IO.FileInfo]::new($path)) $spec[0]
  $spec=@($spec[0],$spec[1],$spec[2],$spec[3],$spec[4],$a.owner,$a.sha256,'','')
 }
 Hold $spec $roots $true
}
function Pair-Source($h) {
 if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
    !$h.known -or $h.closeAttempted -or $null-eq$h.stream -or
    $h.stream.SafeFileHandle.IsClosed -or $h.stream.SafeFileHandle.IsInvalid){
  $script:earlyCloseUnknown=$true;Need $false 'KNOWN_SOURCE_STREAM'
 }
 Need ((Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.spec[1] -and $h.spec[1]-gt0 -and $h.spec[1]-le1MB) 'SOURCE_HELD_EXTENT'
 $n=[int]$h.spec[1];$raw=[byte[]]::new($n);$aux=$false
 Aux-Prepare 'SOURCE_HASH' $raw
 try{
  $h.stream.Position=0;$h.stream.ReadExactly($raw,0,$n)
  Need ($h.stream.Position-eq$n -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$n) 'SOURCE_EOF'
  $sha=Sha $raw
  Aux-Reserve 'SOURCE_HASH'
  $script:aux.value=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  Aux-Admit 'SOURCE_HASH'
  $script:aux.value.AppendData($script:utf8.GetBytes('blob '+$n.ToString([Globalization.CultureInfo]::InvariantCulture)+[string][char]0))
  $script:aux.value.AppendData($raw)
  $git=[Convert]::ToHexString($script:aux.value.GetHashAndReset()).ToLowerInvariant()
  Need ($sha-ceq$h.spec[2] -and $git-ceq$h.spec[3]) 'SOURCE_DUAL_IDENTITY'
 }finally{$aux=Aux-Finish 'SOURCE_HASH'}
 Need ($aux -and (Same $h.mark (Mark $h.path))) 'SOURCE_REPEAT_AUX'
}
function Open-Project([string]$sourceRoot,$spec){
 $rel=$spec[0]
 Need ($rel-cin@('research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp','research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp','research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp','research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp','research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp') -and !$script:project.ContainsKey($rel) -and $script:project.Count-lt5) 'SOURCE_FIXED_ROLE'
 $path=$sourceRoot+'\'+$rel.Replace('/','\');$mark=Mark $path
 Need ($mark[0]-eq$spec[1] -and $script:paths.Add($path) -and $script:sourceBytes-le(54103L-$spec[1])) 'SOURCE_FIXED_EXTENT'
 $h=[pscustomobject]@{path=$path;mark=$mark;spec=$spec;stream=$null;known=$false;reserved=$false;closeAttempted=$false;retired=$false}
 $script:projectOrder.Add($h);$script:project.Add($rel,$h);$script:sourceBytes+=$spec[1]
 Open-Reserved $h
 Pair-Source $h
}
function Repeat-Inputs {
 Observe-Roots
 foreach($h in $script:held){
  Need ((Same $h.mark (Mark $h.path)) -and (Hash $h.stream $h.row.bytes)-ceq$h.row.sha256) 'STOCK_HELD_REPEAT'
  Access $h.path $h.row.role $h.row.owner $h.row.aclSha256;$h.row.repeat=$true
 }
 foreach($h in $script:projectOrder){Pair-Source $h}
}
# Finite failure-only metadata; never accepts, opens, repeats or emits a path.
# Caller evaluates the original strict STOCK_SEPARATOR predicate unchanged.
function Observe-StockSeparator([string]$root,[string]$tail,[string]$path,[int]$lineOrdinal,[int]$accepted,[int]$depth,[string]$parent){
 try{
  $slash=0;$backslash=0;$first=-1;$last=-1
  for($j=0;$j-lt$tail.Length;$j++){
   if($tail[$j]-eq[char]47){if($first-eq-1){$first=$j};$last=$j;$slash++}
   elseif($tail[$j]-eq[char]92){$backslash++}
  }
  $normalized=$tail.Replace('/','\')
  $segments=$normalized.Split([char]92)
  $invalid=0;$dots=0;$reserved=0
  foreach($segment in $segments){
   if($segment-ceq'.' -or $segment-ceq'..'){$dots++}
   if($segment-match '\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\z)'){$reserved++}
   if($segment-cnotmatch '\A[A-Za-z0-9_][A-Za-z0-9_. ()-]*\z' -or $segment.EndsWith('.') -or
      $segment.EndsWith(' ') -or $segment-match '\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\z)'){$invalid++}
  }
  $rootKnown=$root-cin@('vc-include','sdk-ucrt','sdk-shared','sdk-um','sdk-winrt')
  $rootPrefix=$rootKnown -and $path.StartsWith($roots[$root]+'\',[StringComparison]::OrdinalIgnoreCase)
  $normalizedValid=$rootKnown -and $rootPrefix -and $tail.Length-gt0 -and $tail.Length-le180 -and $invalid-eq0
  $fullPathEqual=$false;$canonicalLength=0;$declaration='NONE'
  if($normalizedValid){
   # Exact same fixed-root lexical candidate as the original downstream
   # rule, only after all segment checks; no named or held filesystem access.
   $candidate=$roots[$root]+'\'+$normalized;$canonicalLength=$candidate.Length
   if($canonicalLength-le220){
    $fullPathEqual=[IO.Path]::GetFullPath($candidate)-ceq$candidate
    if($fullPathEqual){
     foreach($h in $script:held){
      if($h.row.role-cin@('sdk-um/d3d12.h','sdk-shared/dxgi1_4.h','sdk-um/windows.h','sdk-um/d3dcommon.h') -and
         [string]::Equals($h.path,$candidate,[StringComparison]::OrdinalIgnoreCase)){
       if($declaration-cne'NONE'){return ,([ordered]@{diagnosticKnown=$false;scope='FIXED_METADATA_ONLY'})}
       $declaration=$h.row.role
      }
     }
    }
   }
  }
  $parentClass=if($parent.StartsWith('P|',[StringComparison]::Ordinal)){'PROJECT'}elseif($parent.StartsWith('S|',[StringComparison]::Ordinal)){'STOCK'}else{'OTHER'}
  return ,([ordered]@{diagnosticKnown=$true;scope='FAIL_ONLY_NO_ACCEPTANCE';root=$root;rootKnown=$rootKnown;rootPrefix=$rootPrefix;
    lineOrdinal=$lineOrdinal;acceptedIncludeRows=$accepted;depth=$depth;parentClass=$parentClass;
    pathLength=$path.Length;tailLength=$tail.Length;slashCount=$slash;backslashCount=$backslash;
    firstForwardSlash=$first;lastForwardSlash=$last;oldForwardSlashAllowed=($root-ceq'sdk-ucrt');
    tailStartsSeparator=($normalized.StartsWith('\',[StringComparison]::Ordinal));tailEndsSeparator=($normalized.EndsWith('\',[StringComparison]::Ordinal));
    segmentCount=$segments.Count;invalidSegments=$invalid;dotSegments=$dots;reservedSegments=$reserved;
    normalizedLexicalValid=$normalizedValid;canonicalLength=$canonicalLength;canonicalFullPathEqual=$fullPathEqual;knownDeclaration=$declaration})
 }catch{return ,([ordered]@{diagnosticKnown=$false;scope='FIXED_METADATA_ONLY'})}
}
# Failure-only bounded lexical description of the already refused project suffix.
# No path output, file open, GetFullPath, normalization-based acceptance, or retry.
function Observe-ProjectSpelling([string]$suffix,[string]$parent,[int]$lineOrdinal,[int]$accepted,[int]$depth) {
 try{
  Need ($suffix.Length-ge1 -and $suffix.Length-le220 -and $lineOrdinal-ge1 -and $lineOrdinal-le16384 -and
        $accepted-ge0 -and $accepted-lt8192 -and $depth-ge1 -and $depth-le64) 'PROJECT_DIAGNOSTIC_GEOMETRY'
  $slash=0;$backslash=0;$first=-1;$last=-1
  for($j=0;$j-lt$suffix.Length;$j++){
   if($suffix[$j]-eq[char]47){$slash++;if($first-eq-1){$first=$j};$last=$j}
   elseif($suffix[$j]-eq[char]92){$backslash++}
  }
  $lexical=$suffix.Replace('/','\')
  $parts=$lexical.Split([char]92);$dots=0;$parents=0;$empty=0
  foreach($segment in $parts){
   if($segment-ceq'.'){$dots++}elseif($segment-ceq'..'){$parents++}elseif($segment-ceq''){$empty++}
  }
  $roles=@(
   'research\tile_rank\hardware_r7c\tile_r7c_fixture.hpp',
   'research\tile_rank\hardware_r7c\tile_r7c_native_input.hpp',
   'research\tile_rank\hardware_r7c\tile_r7c_native_owners.hpp',
   'research\private_app_cpu\owned_clean_phrase\owned_v2_sha256.hpp'
  )
  $role=-1;$roleCase=-1;$leaf=-1
  for($j=0;$j-lt4;$j++){
   if($lexical-ceq$roles[$j]){$role=$j}
   if([string]::Equals($lexical,$roles[$j],[StringComparison]::OrdinalIgnoreCase)){$roleCase=$j}
   if($parts[-1]-ceq($roles[$j].Split([char]92))[-1]){$leaf=$j}
  }
  $relative='research\tile_rank\hardware_r7c\..\..\private_app_cpu\owned_clean_phrase\owned_v2_sha256.hpp'
  $fixedRelative=($lexical-ceq$relative)
  $fixedRelativeCase=[string]::Equals($lexical,$relative,[StringComparison]::OrdinalIgnoreCase)
  $parentRole=if($parent-ceq'P|research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp'){'HOST'}elseif($parent-ceq'P|research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp'){'INPUT'}else{'OTHER'}
  $declaredEdge=(($role-ge0 -and $role-le2 -and $parentRole-ceq'HOST') -or (($role-eq3 -or $fixedRelative) -and $parentRole-ceq'INPUT'))
  return ,([ordered]@{diagnosticKnown=$true;scope='PROJECT_SPELLING_FAIL_ONLY_NO_ACCEPTANCE';lineOrdinal=$lineOrdinal;acceptedIncludeRows=$accepted;depth=$depth;parentRole=$parentRole;
   suffixLength=$suffix.Length;slashCount=$slash;backslashCount=$backslash;firstForwardSlash=$first;lastForwardSlash=$last;
   segmentCount=$parts.Count;dotSegments=$dots;parentSegments=$parents;emptySegments=$empty;
   fixedDirectRole=$role;fixedDirectRoleIgnoreCase=$roleCase;fixedLeafRole=$leaf;fixedRelativeLexical=$fixedRelative;fixedRelativeIgnoreCase=$fixedRelativeCase;expectedDeclaredEdge=$declaredEdge})
 }catch{return ,([ordered]@{diagnosticKnown=$false;scope='PROJECT_SPELLING_FAIL_ONLY_NO_ACCEPTANCE'})}
}
# No inherited slash-alias acceptance for this distinct R7c include graph.
function Observe-Includes($receipt,[string]$sourceRoot,$tu) {
 Need ($receipt.code-eq0 -and $receipt.stdout.Length-gt0 -and $receipt.stdout.Length-le2097152 -and
       $receipt.stdout-cnotmatch '[^\x09\x0a\x0d\x20-\x7e]') 'COMPILER_TEXT'
 $basename=[IO.Path]::GetFileName($tu.path)
 $stderrExpected=$basename+[string][char]13+[string][char]10
 $stderrName=($receipt.errBytes-eq$script:utf8.GetByteCount($stderrExpected) -and $receipt.stderr-ceq$stderrExpected)
 Need ($receipt.errBytes-eq0 -or $stderrName) 'COMPILER_STDERR'
 $lines=$receipt.stdout -split '\r?\n';Need ($lines.Length-le16384) 'INCLUDE_LINE_CAP'
 $stack=[string[]]::new(65);$stack[0]='P|'+$tu.spec[0]
 $depth=0;$names=[int]$stderrName;$count=0;$lineOrdinal=0
 $stock=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $edges=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $fixedEdges=@(
  'research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp|research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp',
  'research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp|research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp',
  'research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp|research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp',
  'research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp|research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp'
 )
 foreach($line in $lines){
  $lineOrdinal++
  if($line-ceq''){continue}
  if($line-ceq$basename -or [string]::Equals($line,$tu.path,[StringComparison]::OrdinalIgnoreCase)){
   Need ($names-eq0 -and $count-eq0) 'TU_DIAGNOSTIC';$names++;continue
  }
  $m=[regex]::Match($line,'\ANote: including file:( +)([A-Za-z]:\\[A-Za-z0-9_.\\ /()-]+)\z')
  Need ($m.Success -and $names-eq1 -and $count-lt8192) 'INCLUDE_GRAMMAR'
  $next=$m.Groups[1].Value.Length;$path=$m.Groups[2].Value
  Need ($next-ge1 -and $next-le64 -and $next-le($depth+1) -and $path.Length-le220) 'INCLUDE_GEOMETRY'
  $parent=$stack[$next-1];Need ($null-ne$parent) 'INCLUDE_PARENT'
  if($path.StartsWith($sourceRoot+'\',[StringComparison]::OrdinalIgnoreCase)){
   $suffix=$path.Substring($sourceRoot.Length+1)
   # Only the two exact spellings of this quoted source join, on the same fixed parent edge.
   # The second spelling is uniquely reconstructed from the genuine typed separator observation.
   $literalAlias='research\tile_rank\hardware_r7c\..\..\private_app_cpu\owned_clean_phrase\owned_v2_sha256.hpp'
   $measuredAlias='research\tile_rank\hardware_r7c\../../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp'
   if($suffix-ceq$literalAlias -or $suffix-ceq$measuredAlias){
    Need ($parent-ceq'P|research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp') 'PROJECT_FIXED_RELATIVE_EDGE'
    $rel='research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp'
    $path=$sourceRoot+'\'+$rel.Replace('/','\')
   }else{
    $projectSpellingGood=(!$suffix.Contains('/') -and $suffix-notmatch '(?:\A|\\)\.{1,2}(?:\\|\z)')
    if(!$projectSpellingGood){$script:result.includeRefusal=Observe-ProjectSpelling $suffix $parent $lineOrdinal $count $next}
    Need $projectSpellingGood 'PROJECT_CANONICAL_SPELLING'
    $rel=$suffix.Replace('\','/')
   }
   Need ($script:project.ContainsKey($rel) -and $rel.EndsWith('.hpp',[StringComparison]::Ordinal) -and $parent.StartsWith('P|',[StringComparison]::Ordinal)) 'INCLUDE_PROJECT_ROLE'
   $h=$script:project[$rel];$edge=$parent.Substring(2)+'|'+$rel
   Need ($edge-cin$fixedEdges -and [string]::Equals($path,$h.path,[StringComparison]::OrdinalIgnoreCase) -and
         (Same $h.mark (Mark $h.path))) 'INCLUDE_PROJECT_EDGE'
   $null=$seen.Add($rel);$null=$edges.Add($edge);$stack[$next]='P|'+$rel
  }else{
   $matched=''
   foreach($key in @('vc-include','sdk-ucrt','sdk-shared','sdk-um','sdk-winrt')){
    if($path.StartsWith($roots[$key]+'\',[StringComparison]::OrdinalIgnoreCase)){Need ($matched-ceq'') 'INCLUDE_ROOT_ALIAS';$matched=$key}
   }
   Need ($matched-cne'') 'INCLUDE_UNKNOWN_STOCK'
   $tail=$path.Substring($roots[$matched].Length+1)
   # Preserve the original separator predicate for every old accepted shape.
   $separatorGood=($tail.Length-gt0 -and $tail.Length-le180 -and (!$tail.Contains('/') -or $matched-ceq'sdk-ucrt'))
   if(!$separatorGood){
    $script:result.includeRefusal=Observe-StockSeparator $matched $tail $path $lineOrdinal $count $next $parent
   }
   Need $separatorGood 'STOCK_SEPARATOR'
   $tail=$tail.Replace('/','\')
   foreach($segment in $tail.Split([char]92)){
    Need ($segment-cmatch '\A[A-Za-z0-9_][A-Za-z0-9_. ()-]*\z' -and !$segment.EndsWith('.') -and !$segment.EndsWith(' ') -and
         $segment-notmatch '\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\z)') 'STOCK_SEGMENT'
   }
   $canonical=$roots[$matched]+'\'+$tail
   Need ($canonical.Length-le220 -and [IO.Path]::GetFullPath($canonical)-ceq$canonical) 'STOCK_CANONICAL'
   if($stock.ContainsKey($canonical)){Need ($stock[$canonical]-ceq$matched) 'STOCK_CLASS'}
   else{Need ($stock.Count-lt512) 'STOCK_UNIQUE_CAP';$stock.Add($canonical,$matched)}
   $stack[$next]='S|'+$matched
  }
  $depth=$next;$count++
 }
 Need ($names-eq1 -and $count-gt0 -and $seen.Count-eq4 -and $edges.Count-eq4 -and $stock.Count-gt0) 'INCLUDE_MISSING'
 foreach($edge in $fixedEdges){Need ($edges.Contains($edge)) 'INCLUDE_EXACT_EDGES'}
 foreach($h in $script:held){
  if($h.row.role -cin@('sdk-um/d3d12.h','sdk-shared/dxgi1_4.h','sdk-um/windows.h','sdk-um/d3dcommon.h')){
   Need ($stock.ContainsKey($h.path)) 'INCLUDE_PREHELD_DECLARATION'
  }
 }
 $script:result.includeRows=$count;$script:result.projectEdges=$edges.Count
 return ,$stock
}
function Post-Headers($stock){
 $paths=[string[]]::new($stock.Count);$stock.Keys.CopyTo($paths,0);[Array]::Sort($paths,[StringComparer]::OrdinalIgnoreCase)
 $typed=[Collections.Generic.List[string]]::new()
 foreach($path in $paths){
  $pre=$null
  foreach($h in $script:held){if([string]::Equals($h.path,$path,[StringComparison]::OrdinalIgnoreCase)){Need ($null-eq$pre) 'HEADER_PREHELD_ALIAS';$pre=$h}}
  if($null-ne$pre){
   Need ((Same $pre.mark (Mark $pre.path)) -and $pre.row.role -cin@('sdk-um/d3d12.h','sdk-shared/dxgi1_4.h','sdk-um/windows.h','sdk-um/d3dcommon.h')) 'HEADER_PREHELD_ROLE'
   $typed.Add((Sha ($script:utf8.GetBytes($path.ToUpperInvariant())))+':'+$stock[$path]+':PREHELD:'+($pre.row.bytes.ToString())+':'+$pre.row.sha256);continue
  }
  $mark=Mark $path
  Need ($mark[0]-gt0 -and $mark[0]-le4MB -and $script:post.Count-lt512 -and
        $script:result.postHeaderBytes-le(134217728L-$mark[0]) -and $script:paths.Add($path)) 'POST_HEADER_CAP'
  $a=Stock-Access ([IO.FileInfo]::new($path)) 'post-observed-header'
  $h=[pscustomobject]@{path=$path;mark=$mark;stream=$null;sha='';owner=$a.owner;acl=$a.sha256;known=$false;reserved=$false;closeAttempted=$false;retired=$false}
  $script:post.Add($h);$script:result.postHeaderBytes+=$mark[0]
  Open-Reserved $h
  $h.sha=Hash $h.stream $mark[0];Need (Same $mark (Mark $path)) 'POST_HEADER_MARK'
  $typed.Add((Sha ($script:utf8.GetBytes($path.ToUpperInvariant())))+':'+$stock[$path]+':POST:'+($mark[0].ToString())+':'+$h.sha)
 }
 foreach($h in $script:post){
  Need ((Same $h.mark (Mark $h.path)) -and (Hash $h.stream $h.mark[0])-ceq$h.sha) 'POST_HEADER_REPEAT'
  Access $h.path 'post-observed-header' $h.owner $h.acl
 }
 $script:result.postHeaderRoles=$script:post.Count
 $lf=[string][char]10
 $script:result.postHeaderDigest=Sha ($script:utf8.GetBytes(($typed.ToArray()-join $lf)+$lf))
}
function Invoke-Fixed([string]$exe,[string[]]$arguments,[string]$cwd,[hashtable]$variables,[int]$milliseconds,[int]$limit){
    Require (-not $script:unknownDirect -and !$script:acquireUnknown -and !$script:earlyCloseUnknown -and $script:directCount -eq 0 -and $milliseconds -eq 120000 -and $limit-eq2097152 -and $script:buildWatch.ElapsedMilliseconds-lt600000) 'DIRECT_SCOPE'
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$exe;$start.WorkingDirectory=$cwd;$start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true;$start.CreateNoWindow=$true
    $start.Environment.Clear()
    foreach($k in $variables.Keys){$start.Environment[$k]=[string]$variables[$k]}
    foreach($arg in $arguments){$start.ArgumentList.Add($arg)}
    $slot=$script:directSlot
    Require ($null-eq$slot.startInfo -and $null-eq$slot.process -and !$slot.processReserved -and !$slot.processKnown -and
             !$slot.startAttempted -and !$slot.startReturned -and !$slot.naturalRetire -and !$slot.processCloseAttempted -and !$slot.processRetired -and
             $slot.states.Count-eq2) 'DIRECT_EMPTY_OWNER'
    $slot.startInfo=$start
    $states=$slot.states
    foreach($s in $states){
        Require ($null-eq$s.reader -and $null-eq$s.stream -and $null-eq$s.buffer -and $null-eq$s.task -and
                 !$s.taskPending -and !$s.readerReserved -and !$s.readerKnown -and !$s.closeAttempted -and !$s.retired) 'DIRECT_CAPTURE_EMPTY'
        $s.buffer=[byte[]]::new($limit+1);$s.limit=$limit
        Require ($s.buffer.Length-eq($s.limit+1) -and $s.limit-eq$limit) 'DIRECT_BUFFER_GEOMETRY'
    }
    $out=$states[0].buffer;$err=$states[1].buffer
    # Reserve the retained process slot before construction or start; any
    # unknown outcome retains the process, readers, streams, tasks and buffers.
    $script:unknownDirect=$true;$slot.processReserved=$true
    $slot.process=[Diagnostics.Process]::new()
    Require ($slot.process -is [Diagnostics.Process]) 'DIRECT_PROCESS_OWNER'
    $slot.processKnown=$true;$slot.processReserved=$false
    $p=$slot.process;$p.StartInfo=$slot.startInfo
    $script:directCount++;$slot.startAttempted=$true
    $watch=[Diagnostics.Stopwatch]::StartNew()
    Require ($p.Start()) 'DIRECT_START'
    $slot.startReturned=$true
    for($i=0;$i-lt2;$i++){
        $s=$states[$i];$s.readerReserved=$true
        if($i-eq0){$s.reader=$p.StandardOutput}else{$s.reader=$p.StandardError}
        Require ($s.reader -is [IO.StreamReader]) 'DIRECT_READER_OWNER'
        $s.stream=$s.reader.BaseStream
        Require ($s.stream -is [IO.Stream] -and $s.stream.CanRead) 'DIRECT_STREAM_OWNER'
        $s.readerKnown=$true;$s.readerReserved=$false
    }
    Require (![object]::ReferenceEquals($states[0].reader,$states[1].reader) -and
             ![object]::ReferenceEquals($states[0].stream,$states[1].stream)) 'DIRECT_CAPTURE_DISTINCT'
    foreach($s in $states){
        $s.taskPending=$true
        $s.task=$s.stream.ReadAsync($s.buffer,0,$s.buffer.Length)
        Require ($s.task -is [Threading.Tasks.Task[int]]) 'DIRECT_TASK_OWNER'
    }
    while($true){
        foreach($s in $states){
            if($s.eof -or -not $s.task.IsCompleted){continue}
            Require $s.taskPending 'DIRECT_TASK_PENDING'
            $n=[int]$s.task.GetAwaiter().GetResult()
            $s.taskPending=$false
            Require ($n -ge 0 -and $n -le $s.buffer.Length-$s.used) 'DIRECT_READ'
            if($n -eq 0){$s.eof=$true;continue}
            $s.used+=$n
            Require ($s.used-le$s.limit) 'DIRECT_OUTPUT_CAP'
            $next=$s.buffer.Length-$s.used
            Require ($next-gt0) 'DIRECT_POSITIVE_READ'
            # Completed task has no accessed WaitHandle; retain only the
            # current task in the caller-owned slot, no task Dispose claim.
            $s.taskPending=$true
            $s.task=$s.stream.ReadAsync($s.buffer,$s.used,$next)
            Require ($s.task -is [Threading.Tasks.Task[int]]) 'DIRECT_TASK_OWNER'
        }
        if($states[0].eof -and $states[1].eof -and $p.HasExited){break}
        Require ($watch.ElapsedMilliseconds -lt $milliseconds -and $script:buildWatch.ElapsedMilliseconds-lt600000) 'DIRECT_DEADLINE'
        [Threading.Thread]::Sleep(10)
    }
    # Measured R5: HasExited and dual EOF can precede the process-handle signal.
    # Preserve the first zero-wait observation; at most one bounded natural wait
    # only if it is false, with unchanged local and aggregate deadlines.
    $localMs=$watch.ElapsedMilliseconds;$localGood=$localMs -lt $milliseconds
    $globalMs=-1L;$globalGood=$false;$wait0Called=$false;$wait0Good=$false
    $waitBound=0;$waitCalled=$false;$waitGood=$false
    $preWaitLocal=-1L;$preWaitGlobal=-1L;$postLocal=-1L;$postGlobal=-1L
    if($localGood){
        $globalMs=$script:buildWatch.ElapsedMilliseconds;$globalGood=$globalMs-lt600000
        if($globalGood){
            $wait0Called=$true;$wait0Good=$p.WaitForExit(0);$waitGood=$wait0Good
            if(-not $wait0Good){
                $preWaitLocal=$watch.ElapsedMilliseconds;$preWaitGlobal=$script:buildWatch.ElapsedMilliseconds
                $remaining=[Math]::Min([long]$milliseconds-$preWaitLocal,600000L-$preWaitGlobal)
                $bounded=[Math]::Min(250L,$remaining-1L)
                if($bounded-gt0){
                    $waitBound=[int]$bounded;$waitCalled=$true;$waitGood=$p.WaitForExit($waitBound)
                }
            }
        }
    }
    $postLocal=$watch.ElapsedMilliseconds;$postGlobal=$script:buildWatch.ElapsedMilliseconds
    $postGood=$postLocal-lt$milliseconds -and $postGlobal-lt600000
    $retireGood=$localGood -and $globalGood -and $waitGood -and $postGood
    if($waitCalled -or -not $retireGood){
        [Console]::WriteLine(("RAM_R7C_DIRECT_RETIRE_SIGNAL ordinal={0} local_ms={1} aggregate_ms={2} wait0_called={3} wait0_signaled={4} pre_wait_local_ms={5} pre_wait_aggregate_ms={6} wait_ms={7} wait_called={8} bounded_wait_signaled={9} post_local_ms={10} post_aggregate_ms={11} post_within={12} retire_gate={13} stdout_eof=1 stderr_eof=1 has_exited_observed=1" -f
            $script:ordinal,$localMs,$globalMs,[int]$wait0Called,[int]$wait0Good,$preWaitLocal,$preWaitGlobal,$waitBound,[int]$waitCalled,[int]($waitCalled -and $waitGood),$postLocal,$postGlobal,[int]$postGood,[int]$retireGood))
    }
    # Even a signaled wait cannot create an exit receipt after either deadline.
    Require ($retireGood) 'DIRECT_RETIRE'
    $result=[pscustomobject]@{code=$p.ExitCode;stdout=$script:utf8.GetString($out,0,$states[0].used);stderr=$script:utf8.GetString($err,0,$states[1].used);outBytes=$states[0].used;errBytes=$states[1].used}
    Require ($script:directBytes -le (41943040L-$result.outBytes-$result.errBytes)) 'DIRECT_AGGREGATE'
    $script:directBytes+=$result.outBytes+$result.errBytes
    # StreamReader owns its BaseStream. The accessed synchronous Process
    # readers are caller-retired, never separately Dispose the BaseStream.
    # First uncertain close stops all later close or successor operations.
    $slot.naturalRetire=$true
    for($i=1;$i-ge0;$i--){
        $s=$states[$i]
        Require ($s.readerKnown -and !$s.readerReserved -and !$s.taskPending -and $s.eof -and
                 !$s.closeAttempted -and !$s.retired -and $s.reader -is [IO.StreamReader]) 'DIRECT_CAPTURE_RETIRE'
        $s.closeAttempted=$true
        $s.reader.Dispose()
        $s.retired=$true
    }
    Require ($slot.processKnown -and !$slot.processReserved -and $slot.startReturned -and
             $slot.naturalRetire -and $states[0].retired -and $states[1].retired -and
             !$slot.processCloseAttempted -and !$slot.processRetired) 'DIRECT_PROCESS_RETIRE'
    $slot.processCloseAttempted=$true
    $p.Dispose()
    $slot.processRetired=$true
    $script:unknownDirect=$false
    return $result
}


function Dir-Identity([string]$path){
 Chain ([IO.Path]::Combine($path,'closed-role'))
 $d=[IO.DirectoryInfo]::new($path);$d.Refresh()
 Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0) 'DIRECTORY_IDENTITY'
 return ,@($d.CreationTimeUtc.Ticks,[long]$d.Attributes)
}
function Same-Dir($path,$mark){$now=Dir-Identity $path;Need (($now-join ':')-ceq($mark-join ':')) 'DIRECTORY_REPEAT'}
# Bounded explicit enumerator owner. Do not rely on implicit foreach
# disposal; unknown enumerable/enumerator acquisition retains the graph.
function Open-DirectoryEnumerator([string]$path){
 Aux-Prepare 'DIRECTORY_ENUM' $null
 Aux-Reserve 'DIRECTORY_ENUM'
 $script:aux.sequence=[object]([IO.DirectoryInfo]::new($path).EnumerateFileSystemInfos())
 Need ($script:aux.sequence -is [Collections.IEnumerable]) 'DIRECTORY_SEQUENCE'
 $script:aux.value=[object]$script:aux.sequence.GetEnumerator()
 Need ($null-ne$script:aux.value -and
       (!($script:aux.sequence -is [IDisposable]) -or [object]::ReferenceEquals($script:aux.sequence,$script:aux.value))) 'DIRECTORY_ENUM_OWNER_SHAPE'
 Aux-Admit 'DIRECTORY_ENUM'
}
function Output-Roster($path,$mark,[bool]$present){
 Same-Dir $path $mark
 $n=0
 $enumClosed=$false
 try{
  Open-DirectoryEnumerator $path
  while($script:aux.value.MoveNext()){
   $entry=$script:aux.value.Current
   $n++;Need ($present -and $n-eq1 -and $entry -is [IO.FileInfo] -and $entry.Name-ceq'hardware.obj' -and
             ([long]$entry.Attributes-band 0x455640L)-eq0) 'OUTPUT_FIXED_ROSTER'
  }
 }finally{$enumClosed=Aux-Finish 'DIRECTORY_ENUM'}
 Need $enumClosed 'OUTPUT_ENUM_CLOSE'
 Need ($n-eq[int]$present) 'OUTPUT_COUNT'
}
function Scratch-Observe($path,$mark){
 Same-Dir $path $mark
 $n=0
 $enumClosed=$false
 try{
  Open-DirectoryEnumerator $path
  while($script:aux.value.MoveNext()){
   $entry=$script:aux.value.Current
   $n++;Need ($n-le1 -and $entry -is [IO.DirectoryInfo] -and ([long]$entry.Attributes-band 0x455640L)-eq0) 'SCRATCH_FIXED_ROSTER'
  }
 }finally{$enumClosed=Aux-Finish 'DIRECTORY_ENUM'}
 Need $enumClosed 'SCRATCH_ENUM_CLOSE'
 return $n
}
# Finite failure-only COFF header observation. No raw prefix, path, symbol
# name, section body or parser acceptance. Primary PE/COFF ordinary header20,
# table entry40/symbol18; anonymous BigObj candidate header56/symbol20.
function Observe-ObjectHeaderFailure($h,[byte[]]$first){
 $wide=[byte[]]::new(56);$observation=$null;$cleared=$false
 try{
  $bytes=[long]$h.mark[0];$s=$h.stream
  Need ([BitConverter]::IsLittleEndian -and $first.Length-eq20 -and $bytes-ge60 -and $bytes-le32MB -and
        $s.Length-eq$bytes -and (Same $h.mark (Mark $h.path))) 'OBJECT_DIAG_HELD'
  $s.Position=0;$s.ReadExactly($wide,0,$wide.Length)
  $prefix=$true
  for($i=0;$i-lt20;$i++){if($first[$i]-ne$wide[$i]){$prefix=$false}}
  Need ($prefix -and $s.Position-eq56 -and $s.Length-eq$bytes) 'OBJECT_DIAG_PREFIX_REPEAT'
  $machine=[BitConverter]::ToUInt16($wide,0);$sections=[BitConverter]::ToUInt16($wide,2)
  $ptr=[long][BitConverter]::ToUInt32($wide,8);$symbols=[long][BitConverter]::ToUInt32($wide,12)
  $optional=[BitConverter]::ToUInt16($wide,16);$characteristics=[BitConverter]::ToUInt16($wide,18)
  $tableEnd=20L+[long]$optional+40L*[long]$sections
  $symbolEnd=$ptr+18L*$symbols
  $symAbsent=$ptr-eq0 -and $symbols-eq0
  $symRange=$symAbsent -or ($ptr-ge$tableEnd -and $symbols-gt0 -and $ptr-le$bytes -and $symbolEnd-le$bytes)
  $stringMin=$symAbsent -or ($symRange -and $symbolEnd+4L-le$bytes)
  $ordinary=[ordered]@{machine=$machine;sections=$sections;optionalHeaderBytes=$optional;characteristics=$characteristics;
    headerBytes=20;sectionEntryBytes=40;sectionTableEnd=$tableEnd;sectionTableWithin=($tableEnd-le$bytes);
    oldMachineGood=($machine-eq34404);ordinarySectionCountGood=($sections-ge1 -and $sections-le65279);
    oldOptionalGood=($optional-eq0);oldTableWithin=(20L+40L*$sections-le$bytes);
    symbolPointer=$ptr;symbolCount=$symbols;symbolEntryBytes=18;symbolTableEnd=$symbolEnd;symbolTableWithin=$symRange;
    symbolsAbsent=$symAbsent;stringLengthMinimumWithin=$stringMin}
  $anonymousPrefix=$machine-eq0 -and $sections-eq65535
  $big=[ordered]@{anonymousPrefix=$anonymousPrefix;fieldsObserved=$false}
  if($anonymousPrefix){
   # Exact classification booleans only; no arbitrary UUID bytes in output.
   $version=[BitConverter]::ToUInt16($wide,4);$bigMachine=[BitConverter]::ToUInt16($wide,6)
   $class=[Convert]::ToHexString($wide,12,16)
   $bigClass=$class-ceq'C7A1BAD1EEBAA94BAF20FAF66AA4DCB8'
   $glClass=$class-ceq'38FEB30CA5D9AB4DAC9BD6B6222653C2'
   $unusedZero=([BitConverter]::ToUInt32($wide,28)-eq0 -and [BitConverter]::ToUInt32($wide,32)-eq0 -and
                 [BitConverter]::ToUInt32($wide,36)-eq0 -and [BitConverter]::ToUInt32($wide,40)-eq0)
   $bigSections=[long][BitConverter]::ToUInt32($wide,44);$bigPtr=[long][BitConverter]::ToUInt32($wide,48)
   $bigSymbols=[long][BitConverter]::ToUInt32($wide,52)
   $bigEnd=56L+40L*$bigSections;$bigSymbolEnd=$bigPtr+20L*$bigSymbols
   $bigAbsent=$bigPtr-eq0 -and $bigSymbols-eq0
   $bigSymRange=$bigAbsent -or ($bigPtr-ge$bigEnd -and $bigSymbols-gt0 -and $bigPtr-le$bytes -and $bigSymbolEnd-le$bytes)
   $big=[ordered]@{anonymousPrefix=$true;fieldsObserved=$true;version=$version;machine=$bigMachine;
    exactBigObjClass=$bigClass;exactClGlClass=$glClass;unusedFieldsZero=$unusedZero;
    headerBytes=56;sections=$bigSections;sectionEntryBytes=40;sectionTableEnd=$bigEnd;sectionTableWithin=($bigEnd-le$bytes);
    symbolPointer=$bigPtr;symbolCount=$bigSymbols;symbolEntryBytes=20;symbolTableEnd=$bigSymbolEnd;symbolTableWithin=$bigSymRange;
    symbolsAbsent=$bigAbsent;stringLengthMinimumWithin=($bigAbsent -or ($bigSymRange -and $bigSymbolEnd+4L-le$bytes))}
  }
  # Complete same-holder second strong hash and EOF, not a header-only
  # digest or acceptance. Existing Hash caps already reserve two object reads.
  Need ((Same $h.mark (Mark $h.path)) -and (Hash $s $bytes)-ceq$h.sha -and
        $script:result.knownAuxClose -and (Same $h.mark (Mark $h.path))) 'OBJECT_DIAG_HELD_REPEAT'
  $observation=[ordered]@{diagnosticKnown=$true;scope='FAIL_ONLY_NO_ACCEPTANCE';bytes=$bytes;sha256=$h.sha;
     sameHeldFullHashRepeat=$true;exactEofRepeat=$true;headerPrefixRepeat=$prefix;knownAuxClose=$true;
     ordinary=$ordinary;big=$big}
 }catch{$observation=$null}
 finally{try{[Array]::Clear($wide,0,$wide.Length);$cleared=$true}catch{}}
 if($null-eq$observation -or !$cleared){return ,([ordered]@{diagnosticKnown=$false;scope='FIXED_METADATA_ONLY'})}
 return ,$observation
}
function Object-Hold([string]$path){
 $mark=Mark $path
 Need ($mark[0]-ge60 -and $mark[0]-le32MB -and $script:paths.Add($path)) 'OBJECT_EXTENT'
 $h=[pscustomobject]@{path=$path;mark=$mark;stream=$null;sha='';known=$false;reserved=$false;closeAttempted=$false;retired=$false};$script:output=$h
 Open-Reserved $h
 $s=$h.stream;$h.sha=Hash $s $mark[0]
 $s.Position=0;$header=[byte[]]::new(20);$s.ReadExactly($header,0,20)
 # New pinned TU has no prior measured section count. Ordinary AMD64 COFF
 # geometry only, default /bigobj-disabled documented maximum 65,279.
 # No full section/symbol/relocation validation, link or loader authority.
 # Anonymous BigObj/GL or malformed ranges remain HOLD without fallback.
 $machine=[BitConverter]::ToUInt16($header,0);$sections=[BitConverter]::ToUInt16($header,2)
 $optional=[BitConverter]::ToUInt16($header,16);$characteristics=[BitConverter]::ToUInt16($header,18)
 $bytes=[long]$mark[0];$tableEnd=20L+40L*[long]$sections
 $ptr=[long][BitConverter]::ToUInt32($header,8);$symbols=[long][BitConverter]::ToUInt32($header,12)
 # All fields are fixed u16/u32 and mark is already bounded to 32MiB;
 # signed long products are at most 18*(2^32-1), no overflow/truncation.
 $symbolEnd=$ptr+18L*$symbols
 $ordinaryGood=[BitConverter]::IsLittleEndian -and $machine-eq34404 -and
   $sections-ge1 -and $sections-le65279 -and $optional-eq0 -and
   $characteristics-eq0 -and $tableEnd-le$bytes -and $ptr-ge$tableEnd -and
   $symbols-gt0 -and $ptr-le$bytes -and $symbolEnd-le$bytes -and ($symbolEnd+4L)-le$bytes
 if(!$ordinaryGood){$script:result.objectRefusal=Observe-ObjectHeaderFailure $h $header}
 Need $ordinaryGood 'OBJECT_X64_COFF_HEADER'
 Need ((Same $mark (Mark $path)) -and (Hash $s $mark[0])-ceq$h.sha) 'OBJECT_REPEAT'
 $script:result.object=[ordered]@{bytes=$bytes;sha256=$h.sha;coffMachine='AMD64';sections=$sections;
   optionalHeaderBytes=$optional;characteristics=$characteristics;sectionEntryBytes=40;sectionTableEnd=$tableEnd;
   symbolPointer=$ptr;symbolCount=$symbols;symbolEntryBytes=18;symbolTableEnd=$symbolEnd;
   stringLengthMinimumWithin=$true;scope='TARGETED_ORDINARY_COFF_METADATA_ONLY'}
}
function Close-One($h,[bool]$stock){
 if($script:unknownDirect -or $script:acquireUnknown -or $script:earlyCloseUnknown -or
    !$h.known -or $h.reserved -or $h.closeAttempted -or $null-eq$h.stream){
  $script:earlyCloseUnknown=$true;Need $false 'CLOSE_ONCE_KNOWN'
 }
 $h.closeAttempted=$true
 try{$h.stream.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
 $h.retired=$true
 if($stock){$h.row.retired=$true}
}
function After-Close($h,[bool]$stock){
 Need (Same $h.mark (Mark $h.path)) 'POST_CLOSE_REPEAT'
 if($stock){Need $h.row.retired 'STOCK_RETIRED';Access $h.path $h.row.role $h.row.owner $h.row.aclSha256}
 else{Need $h.retired 'ROLE_RETIRED'}
}
try{
    Need ($script:authority-ceq'ADMITTED_COMPILE_ONLY' -and $script:expectedParent-cmatch '\A[a-f0-9]{64}\z' -and $script:expectedParent-cne('0'*64) -and
          $known.Count-eq42 -and $known[40][0]-ceq'sdk-um/d3d12.h' -and $known[41][0]-ceq'sdk-shared/dxgi1_4.h' -and
          $known[40][3]-gt0 -and $known[40][3]-le4MB -and $known[41][3]-gt0 -and $known[41][3]-le4MB -and
          $known[40][4]-cmatch '\A[a-f0-9]{64}\z' -and $known[40][4]-cne('0'*64) -and $known[41][4]-cmatch '\A[a-f0-9]{64}\z' -and $known[41][4]-cne('0'*64) -and $known[40][4]-cne$known[41][4] -and
          $script:expectedStockBytes-eq(67745962L+$known[40][3]+$known[41][3])) 'AUTHORITY_UNADMITTED'
    $script:result.phase='owner-event'
    Need ($env:GITHUB_REPOSITORY-ceq'strmt7/FlitzRAM' -and $env:GITHUB_REF-ceq'refs/heads/main' -and
          $env:GITHUB_ACTIONS-ceq'true' -and $env:GITHUB_EVENT_NAME-ceq'push' -and
          $env:GITHUB_ACTOR-ceq'strmt7' -and $env:GITHUB_TRIGGERING_ACTOR-ceq'strmt7' -and
          $env:GITHUB_RUN_ATTEMPT-ceq'1' -and $env:GITHUB_RUN_ID-cmatch '\A[1-9][0-9]{0,19}\z' -and
          $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64' -and
          $env:REPOSITORY_PRIVATE-ceq'false' -and $env:FLITZ_EXPECTED_PARENT-ceq$script:expectedParent -and
          $env:FLITZ_EVENT_BEFORE-ceq$script:expectedParent -and $env:FLITZ_EVENT_CREATED-ceq'false' -and
          $env:FLITZ_EVENT_DELETED-ceq'false' -and $env:FLITZ_EVENT_FORCED-ceq'false' -and
          $env:FLITZ_EVENT_HEAD_COMMIT-ceq$env:GITHUB_SHA -and $env:FLITZ_EVENT_FIRST-ceq$env:GITHUB_SHA -and
          $env:FLITZ_EVENT_SECOND_NULL-ceq'true' -and $env:FLITZ_EXPECTED_HEAD-cmatch '\A[a-f0-9]{64}\z' -and
          $env:GITHUB_SHA-cne$script:expectedParent -and $env:GITHUB_SHA-ceq$env:FLITZ_EXPECTED_HEAD -and
          $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'compile-only' -and
          $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7c-native-compile-only.yml@refs/heads/main') 'EXACT_EVENT_GATE'
    $script:result.phase='image'
    Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
          [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
          [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
          $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and
          $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
          [string]::Equals($PSHOME,$roots['engine'],[StringComparison]::OrdinalIgnoreCase)) 'EXACT_IMAGE_GATE'

    Observe-Roots
    $script:result.phase='stock-engine'
    Aux-Prepare 'CURRENT_PROCESS' $null
    $procClosed=$false
    try{
        Aux-Reserve 'CURRENT_PROCESS'
        $script:aux.value=[Diagnostics.Process]::GetCurrentProcess()
        Need ($null-ne$script:aux.value) 'KNOWN_CURRENT_PROCESS_OWNER'
        Aux-Admit 'CURRENT_PROCESS'
        # MainModule is a returned disposable Component. Reserve and retain
        # it before acquisition, retire module then process on known outcome.
        $script:aux.relatedReserved=$true;$script:acquireUnknown=$true
        $script:aux.related=$script:aux.value.MainModule
        Need ($script:aux.related -is [Diagnostics.ProcessModule] -and $script:aux.related -is [IDisposable]) 'KNOWN_CURRENT_MODULE_OWNER'
        $script:aux.relatedKnown=$true;$script:aux.relatedReserved=$false;$script:acquireUnknown=$false
        Need ($script:aux.value.Id-eq$PID -and [string]::Equals($script:aux.related.FileName,[IO.Path]::Combine($script:psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_ENGINE_PATH'
    }finally{$procClosed=Aux-Finish 'CURRENT_PROCESS'}
    Need $procClosed 'CURRENT_PROCESS_CLOSE'
    Need ([string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,[IO.Path]::Combine($script:psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_SMA_PATH'
    for($i=0;$i-lt5;$i++){
        $spec=$known[$i];Need ($spec[1]-ceq'engine' -and $spec[8]-ceq'') 'EXACT_ENGINE_ORDER'
        Admit-Role $spec
    }
    Need ($script:held.Count-eq5) 'EXACT_ENGINE_HELD'
    $script:result.phase='stock-signature-cmdlet'
    $env:PSModulePath=[IO.Path]::Combine($script:psRoot,'Modules');$modulePathChanged=$true
    $import=CommandIdentity 'Microsoft.PowerShell.Core\Import-Module' 'Import-Module' 'Microsoft.PowerShell.Core' 'System.Management.Automation.dll'
    $securityManifest=[IO.Path]::Combine($script:psRoot,'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
    & $import -Name $securityManifest -Scope Local -ErrorAction Stop
    $script:getSig=CommandIdentity 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature' 'Get-AuthenticodeSignature' 'Microsoft.PowerShell.Security' 'Microsoft.PowerShell.Security.dll'
    Need ($PSModuleAutoLoadingPreference-ceq'None' -and $env:PSModulePath-ceq[IO.Path]::Combine($script:psRoot,'Modules')) 'EXACT_MODULE_RESOLUTION'
    for($i=5;$i-lt$known.Count;$i++){
        $spec=$known[$i];Need ($spec[1]-cne'engine') 'EXACT_NONENGINE_ORDER';Admit-Role $spec
    }
    Need ($known.Count-eq42 -and $script:held.Count-eq42 -and $script:paths.Count-eq42 -and
          $script:result.reservedBytes-eq$script:expectedStockBytes -and $script:result.hashCalls-eq42 -and $script:result.hashBytes-eq$script:expectedStockBytes -and
          $script:signatureGraph.Count-eq16) 'EXACT_STOCK_ROSTER'
    $script:result.stockRoles=42;$script:result.phase='project-preflight'
    $sourceRoot=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
    Need ($sourceRoot.Length-le160 -and $sourceRoot.EndsWith('\FlitzRAM\FlitzRAM',[StringComparison]::OrdinalIgnoreCase) -and
          $sourceRoot-ceq$env:GITHUB_WORKSPACE) 'SOURCE_ROOT'
    $sourceDir=$sourceRoot+'\research\tile_rank';$sourceMark=Dir-Identity $sourceDir
    $sourceHardware=$sourceDir+'\hardware_r7c';$hardwareMark=Dir-Identity $sourceHardware
    $sourceDigest=$sourceRoot+'\research\private_app_cpu\owned_clean_phrase';$digestMark=Dir-Identity $sourceDigest
    Need ($projectSpec.Count-eq5) 'PROJECT_SPEC_COUNT'
    foreach($spec in $projectSpec){Open-Project $sourceRoot $spec}
    Need ($script:project.Count-eq5 -and $script:sourceBytes-eq54103L -and $script:paths.Count-eq47) 'PROJECT_SOURCE_ROSTER'
    $script:result.projectRoles=5;$script:result.phase='private-output'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP)
    Need ($temp-ceq$env:RUNNER_TEMP -and $temp.Length-le160 -and !$temp.StartsWith($sourceRoot+'\',[StringComparison]::OrdinalIgnoreCase) -and
          !$sourceRoot.StartsWith($temp+'\',[StringComparison]::OrdinalIgnoreCase)) 'PRIVATE_TEMP_ROOT'
    $tempMark=Dir-Identity $temp
    $suffix='flitz-ram-r7c-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT
    $outRoot=$temp+'\'+$suffix+'-out';$scratch=$temp+'\'+$suffix+'-scratch'
    Chain $outRoot;Chain $scratch
    Need (![IO.Directory]::Exists($outRoot) -and ![IO.File]::Exists($outRoot) -and
          ![IO.Directory]::Exists($scratch) -and ![IO.File]::Exists($scratch)) 'PRIVATE_NEW_OUTPUT'
    $null=[IO.Directory]::CreateDirectory($outRoot);$null=[IO.Directory]::CreateDirectory($scratch)
    $outMark=Dir-Identity $outRoot;$scratchMark=Dir-Identity $scratch
    Output-Roster $outRoot $outMark $false;Need ((Scratch-Observe $scratch $scratchMark)-eq0) 'SCRATCH_FRESH'
    $script:result.phase='pre-direct-repeat';Repeat-Inputs
    Need ($script:result.hashCalls-eq84 -and $script:result.hashBytes-eq(2L*$script:expectedStockBytes)) 'PRE_DIRECT_EXACT_REPEAT'
    Same-Dir $sourceDir $sourceMark;Same-Dir $sourceHardware $hardwareMark;Same-Dir $sourceDigest $digestMark;Same-Dir $temp $tempMark
    Output-Roster $outRoot $outMark $false;Need ((Scratch-Observe $scratch $scratchMark)-eq0) 'SCRATCH_PRE_DIRECT'
    $script:result.phase='compile-direct'
    $tu=$script:project['research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp']
    $cl=[IO.Path]::Combine($roots['compiler-bin'],'cl.exe');$objectPath=$outRoot+'\hardware.obj'
    $fixedEnv=@{SystemRoot='C:\Windows';WINDIR='C:\Windows';SystemDrive='C:';
        PATH=($roots['compiler-bin']+';'+$roots['sdk-bin']+';C:\Windows\System32;C:\Windows');TEMP=$scratch;TMP=$scratch;VSLANG='1033'}
    $argv=@('/nologo','/c','/TP','/std:c++20','/Zc:__cplusplus','/permissive-','/utf-8','/X','/W4','/WX','/EHsc','/MD','/O2','/GS','/sdl','/guard:cf','/showIncludes','/FC',
            ('/I'+$roots['vc-include']),('/I'+$roots['sdk-ucrt']),('/I'+$roots['sdk-shared']),('/I'+$roots['sdk-um']),('/I'+$roots['sdk-winrt']),('/Fo'+$objectPath),$tu.path)
    Need ($argv.Count-eq25 -and $script:directCount-eq0) 'COMPILE_FIXED_ARGV'
    $script:result.compilerAttempted=$true
    $direct=Invoke-Fixed $cl $argv $scratch $fixedEnv 120000 2097152
    $script:result.compiler=$true
    $stdout=$script:utf8.GetBytes($direct.stdout);$stderr=$script:utf8.GetBytes($direct.stderr)
    Need ($stdout.Length-eq$direct.outBytes -and $stderr.Length-eq$direct.errBytes) 'COMPILER_CAPTURE_ENCODING'
    $codes=[Collections.Generic.List[string]]::new()
    foreach($body in @($direct.stdout,$direct.stderr)){
        $m=[regex]::Match($body,'(?:error|warning) (C[0-9]{4})(?:[: ])')
        while($m.Success -and $codes.Count-lt16){$codes.Add($m.Groups[1].Value);$m=$m.NextMatch()}
    }
    $script:result.compilerDirect=[ordered]@{rc=$direct.code;stdoutBytes=$stdout.Length;stdoutSha256=(Sha $stdout);stderrBytes=$stderr.Length;stderrSha256=(Sha $stderr);
         natural=$true;dualEof=$true;directRetired=(!$script:unknownDirect);diagnosticCodes=$codes.ToArray()}
    Need ($direct.code-eq0 -and $script:directCount-eq1 -and !$script:unknownDirect) 'COMPILER_RESULT'
    $script:result.phase='post-direct-repeat';Repeat-Inputs
    Need ($script:result.hashCalls-eq126 -and $script:result.hashBytes-eq(3L*$script:expectedStockBytes)) 'POST_DIRECT_EXACT_REPEAT'
    Same-Dir $sourceDir $sourceMark;Same-Dir $sourceHardware $hardwareMark;Same-Dir $sourceDigest $digestMark;Same-Dir $temp $tempMark
    Output-Roster $outRoot $outMark $true;$null=Scratch-Observe $scratch $scratchMark
    $script:result.phase='include-relation'
    $stockIncludes=Observe-Includes $direct $sourceRoot $tu
    Post-Headers $stockIncludes
    Need ($script:result.hashCalls-eq(126+2*$script:post.Count) -and
          $script:result.hashBytes-eq(3L*$script:expectedStockBytes+2L*$script:result.postHeaderBytes)) 'POST_HEADER_EXACT_REPEAT'
    $script:result.phase='object-header';Object-Hold $objectPath
    Need ($script:result.hashCalls-eq(128+2*$script:post.Count) -and
          $script:result.hashBytes-eq(3L*$script:expectedStockBytes+2L*$script:result.postHeaderBytes+2L*$script:output.mark[0]) -and $script:result.knownAuxClose) 'COMPLETE_HASH_ROSTER'
    $script:result.phase='known-close'
    Close-One $script:output $false
    for($i=$script:post.Count-1;$i-ge0;$i--){Close-One $script:post[$i] $false}
    for($i=$script:projectOrder.Count-1;$i-ge0;$i--){Close-One $script:projectOrder[$i] $false}
    for($i=$script:held.Count-1;$i-ge0;$i--){Close-One $script:held[$i] $true}
    Need (!$script:acquireUnknown -and !$script:earlyCloseUnknown -and !$script:unknownDirect) 'EARLY_CLOSE_KNOWN'
    $script:result.knownClose=$true
    After-Close $script:output $false
    foreach($h in $script:post){After-Close $h $false;Access $h.path 'post-observed-header' $h.owner $h.acl}
    foreach($h in $script:projectOrder){After-Close $h $false}
    foreach($h in $script:held){After-Close $h $true}
    Observe-Roots;Same-Dir $sourceDir $sourceMark;Same-Dir $sourceHardware $hardwareMark;Same-Dir $sourceDigest $digestMark;Same-Dir $temp $tempMark
    Output-Roster $outRoot $outMark $true;$null=Scratch-Observe $scratch $scratchMark
    $script:result.postClose=$true
    $rows=[Collections.Generic.List[object]]::new()
    foreach($h in $script:held){$rows.Add($h.row)}
    $script:result.rows=$rows.ToArray();$script:result.phase='complete';$script:result.state='COMPILE_ONLY_OBJECT_HELD'
}catch{
    if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED_COMPILE_ERROR'}
    $script:result.state='HOLD'
}finally{
    # Unknown direct/acquisition/auxiliary close retains all caller-owned slots.
    # For ordinary known failure only, reverse exact remaining owners; first unknown
    # close stops all later side effects. Never retry a close or claim OS cleanup.
    $script:result.auxSlotEmpty=($script:aux.kind-ceq'NONE' -and !$script:aux.reserved -and !$script:aux.known -and
        !$script:aux.closeAttempted -and !$script:aux.relatedReserved -and !$script:aux.relatedKnown -and
        !$script:aux.relatedCloseAttempted -and !$script:aux.relatedRetired -and
        $null-eq$script:aux.value -and $null-eq$script:aux.context -and $null-eq$script:aux.sequence -and $null-eq$script:aux.related)
    if(!$script:result.auxSlotEmpty -and !$script:acquireUnknown){$script:earlyCloseUnknown=$true}
    $script:result.signatureGraphs=$script:signatureGraph.Count
    $script:result.signatureGraphsKnown=$true;$script:result.signatureCertificatesClosed=$true
    foreach($sg in $script:signatureGraph){
        if($sg.reserved -or !$sg.known){$script:result.signatureGraphsKnown=$false}
        if(!$sg.signerRetired -or !$sg.timestampRetired){$script:result.signatureCertificatesClosed=$false}
    }
    if(!$script:result.signatureGraphsKnown){$script:acquireUnknown=$true}
    elseif(!$script:result.signatureCertificatesClosed){$script:earlyCloseUnknown=$true}
    $script:result.directReadersClosed=$script:directSlot.states[0].retired -and $script:directSlot.states[1].retired
    $script:result.directProcessClosed=$script:directSlot.processRetired
    if(!$script:unknownDirect -and !$script:acquireUnknown -and !$script:earlyCloseUnknown){
        try{
            if($null-ne$script:output -and !$script:output.closeAttempted){Close-One $script:output $false}
            for($i=$script:post.Count-1;$i-ge0;$i--){if(!$script:post[$i].closeAttempted){Close-One $script:post[$i] $false}}
            for($i=$script:projectOrder.Count-1;$i-ge0;$i--){if(!$script:projectOrder[$i].closeAttempted){Close-One $script:projectOrder[$i] $false}}
            for($i=$script:held.Count-1;$i-ge0;$i--){if(!$script:held[$i].closeAttempted){Close-One $script:held[$i] $true}}
        }catch{$script:earlyCloseUnknown=$true}
    }
    $script:result.acquireUnknown=$script:acquireUnknown
    $script:result.closeUnknown=$script:earlyCloseUnknown
    $script:result.directUnknown=$script:unknownDirect
    if($modulePathChanged -and !$script:unknownDirect -and !$script:acquireUnknown -and !$script:earlyCloseUnknown){
        $env:PSModulePath=$oldModulePath;$modulePathChanged=$false
    }
    $script:result.modulePathRestored=!$modulePathChanged
    [Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$script:result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
}
if($script:result.state-ceq'COMPILE_ONLY_OBJECT_HELD' -and $script:result.knownClose -and $script:result.postClose -and
   $script:result.auxSlotEmpty -and $script:result.signatureGraphsKnown -and $script:result.signatureCertificatesClosed -and
   $script:result.signatureGraphs-eq16 -and $script:result.directReadersClosed -and
   $script:result.directProcessClosed -and $script:result.modulePathRestored -and
   !$script:unknownDirect -and !$script:acquireUnknown -and !$script:earlyCloseUnknown){return 0}
return 78
