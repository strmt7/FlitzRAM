# Original R7a private same-build native validator core compile+link-only.
# No validator call, DXC loader, target launch, device, install, redistribution
# or rights claim. Exact original core and prior stock custody retained.
# The separate fixed wire metadata helper is source-transported before this actor.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:authority='ADMITTED_LINK_ONLY'
$script:expectedParent='d4ed4b5ff5bebf0e336d2a080871134ea06656c04c049764770a79f40411ce1d'
$script:result=[ordered]@{state='HOLD';phase='admission';predicate='NONE';rows=@();knownClose=$false;postClose=$false;compiler=$false;compilerAttempted=$false;compilerDirect=$null;compileRows=@();directOwnerRetire=$null;linkAttempted=$false;linkDirect=$null;generated=@();pe=$null;linkTrace=$null;mapAnchors=$null;stockRoles=0;projectRoles=0;postHeaderRoles=0;postHeaderBytes=0L;postHeaderDigest='';includeRows=0;projectEdges=0;includeRefusal=$null;includeAliasCount=0;includeAlias=$null;object=$null;objectRefusal=$null;coffDefaultlibRefusal=$null;link=$false;validator=$false;loader=$false;target=$false;device=$false;rights='UNASSESSED';accessRole='NONE';deniedAccess=$null;reservedBytes=0L;hashBytes=0L;hashCalls=0;knownHashAuxClose=$false;knownWireAuxClose=$false}
$script:defaultlibCandidate=$null;$script:defaultlibObject=$null
$script:terminalReady=$false;$script:actorFailureClass='NONE';$script:actorFailureInner='NONE';$script:R7TerminalClosed=$false
# These two already-observed managed serializer roles are separate from the
# fixed 56 engineering stock roles and their receipt/hash algebra.
$script:terminalManagedHeld=[Collections.Generic.List[object]]::new()
$script:terminalManagedPaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:terminalManagedOpenUnknown=$false;$script:terminalManagedAdmitted=$false
$script:terminalManagedRetirementAttempted=$false;$script:terminalManagedKnown=$false;$script:terminalManagedPost=$false
$script:terminalManagedHashKnown=$false;$script:terminalManagedHashCalls=0;$script:terminalManagedHashBytes=0L
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:getSig=$null
$script:psRoot='C:\Program Files\PowerShell\7'
$oldModulePath=$env:PSModulePath
$modulePathChanged=$false
$PSModuleAutoLoadingPreference='None'
function Need([bool]$ok,[string]$reason){if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7a compile-link-only predicate')}}
function Actor-ExceptionClass($exceptionValue){
    if($null-eq$exceptionValue){return 'NONE'}
    if($exceptionValue-is[System.Text.Json.JsonException]){return 'JSON'}
    if($exceptionValue-is[System.NotSupportedException]){return 'NOT_SUPPORTED'}
    if($exceptionValue-is[System.Management.Automation.MethodInvocationException]){return 'PS_METHOD'}
    if($exceptionValue-is[System.Management.Automation.RuntimeException]){return 'PS_RUNTIME'}
    if($exceptionValue-is[System.InvalidOperationException]){return 'INVALID_OPERATION'}
    if($exceptionValue-is[System.ArgumentException]){return 'ARGUMENT'}
    if($exceptionValue-is[System.UnauthorizedAccessException]){return 'ACCESS'}
    if($exceptionValue-is[System.IO.IOException]){return 'IO'}
    if($exceptionValue-is[System.OverflowException]){return 'OVERFLOW'}
    if($exceptionValue-is[System.OutOfMemoryException]){return 'MEMORY'}
    if($exceptionValue-is[System.NullReferenceException]){return 'NULL_REFERENCE'}
    return 'OTHER'
}
function Actor-Phase {
    $p=[string]$script:result.phase
    if($p-cin@('admission','stock-leaf','owner-event','image','stock-engine','stock-signature-cmdlet','link-stock-shape',
        'terminal-managed-stock','project-preflight','private-output','pre-compile-repeat','compile-direct','post-direct-repeat','include-relation',
        'object-metadata','pre-link-repeat','link-direct','post-link-repeat','image-metadata','known-close','complete')){return $p}
    return 'OTHER'
}
function Actor-Predicate {
    $p=[string]$script:result.predicate
    if($p-cmatch'\A[A-Z_]{1,64}\z'){return $p}
    return 'OTHER'
}
function Actor-DirectScalar([string]$role,[int]$ordinal,$receipt){
    [Console]::WriteLine(('RAM_R7A_LINK_DIRECT_SCALAR role={0} ordinal={1} rc={2} stdout_bytes={3} stdout_sha256={4} stderr_bytes={5} stderr_sha256={6} natural={7} dual_eof={8} known_close={9} retired={10}' -f
        $role,$ordinal,$receipt.rc,$receipt.stdoutBytes,$receipt.stdoutSha256,$receipt.stderrBytes,$receipt.stderrSha256,
        [int]$receipt.natural,[int]$receipt.dualEof,[int]$receipt.knownClose,[int]$receipt.directRetired))
}
function Actor-HoldScalar([string]$stage,[string]$class,[string]$inner){
    [Console]::WriteLine(('RAM_R7A_LINK_ACTOR_HOLD stage={0} phase={1} predicate={2} class={3} inner={4} compile_rows={5} direct_count={6} direct_unknown={7} link_attempted={8} link_flag={9} aggregate_known_close={10} aggregate_postclose={11} hash_aux={12} wire_aux={13}' -f
        $stage,(Actor-Phase),(Actor-Predicate),$class,$inner,$script:result.compileRows.Count,$script:directCount,
        [int]$script:unknownDirect,[int]$script:result.linkAttempted,[int]$script:result.link,
        [int]$script:result.knownClose,[int]$script:result.postClose,[int]$script:result.knownHashAuxClose,[int]$script:result.knownWireAuxClose))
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
                $current=[Security.Principal.WindowsIdentity]::GetCurrent()
                try{$isCurrent=$null -ne $current.User -and $sid -ceq $current.User.Value}finally{$current.Dispose()}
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
        Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0 -and
              [string]::Equals($d.FullName,$ancestors[$i],[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_ANCESTOR'
    }
}
function Mark([string]$path){
    Chain $path
    $f=[IO.FileInfo]::new($path);$f.Refresh()
    Need ($f.Exists -and ([long]$f.Attributes-band 0x455640L)-eq0 -and
          [string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_LEAF'
    return ,@($f.Length,$f.CreationTimeUtc.Ticks,$f.LastWriteTimeUtc.Ticks,[long]$f.Attributes)
}
function Same($left,$right){
    $left.Count-eq4 -and $right.Count-eq4 -and ($left -join ':')-ceq($right -join ':')
}
function Hash([IO.FileStream]$s,[long]$bytes){
    Need ($bytes-gt0 -and $bytes-le32MB -and $s.Length-eq$bytes -and
          $script:result.hashCalls-lt2016 -and $script:result.hashBytes-le(1272645377L-$bytes)) 'EXACT_HELD_EXTENT'
    $script:result.hashCalls++;$script:result.hashBytes+=$bytes
    $s.Position=0
    $buffer=[byte[]]::new(65536)
    $hash=$null;$script:result.knownHashAuxClose=$false
    try{
        $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        $left=$bytes
        while($left-gt0){
            $take=[int][Math]::Min($left,$buffer.Length)
            $s.ReadExactly($buffer,0,$take);$hash.AppendData($buffer,0,$take);$left-=$take
        }
        Need ($s.Position-eq$bytes -and $s.ReadByte()-eq -1 -and $s.Length-eq$bytes) 'EXACT_HELD_EOF'
        $digest=[Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
    }finally{
        $cleared=$false;$retired=$false
        try{[Array]::Clear($buffer,0,$buffer.Length);$cleared=$true}catch{}
        try{if($null-ne$hash){$hash.Dispose();$retired=$true}}catch{}
        if($cleared -and $retired){$script:result.knownHashAuxClose=$true}
    }
    Need $script:result.knownHashAuxClose 'EXACT_HASH_AUX_RETIRE'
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
function Hold($spec,$roots,[bool]$prior){
    $name=$spec[0];$base=$spec[1];$relative=$spec[2]
    $path=[IO.Path]::Combine($roots[$base],$relative)
    $script:result.phase='stock-leaf';$script:result.accessRole=$name
    Need ($script:held.Count-lt56 -and $script:paths.Add($path)) 'FIXED_DISTINCT_ROLE_CAP'
    $mark=Mark $path
    $n=[long]$mark[0]
    Need ($n-gt0 -and $n-le32MB -and (!$prior -or $n-eq$spec[3])) 'FIXED_LENGTH'
    if(!$prior){Need ($n-le4MB) 'NEW_HEADER_CAP'}
    Need ($script:result.reservedBytes-le(105034325L-$n)) 'TOTAL_RESERVED_CAP'
    $script:result.reservedBytes+=$n
    Access $path $name $spec[5] $spec[6]
    $s=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $sha=Hash $s $n
        Need ((Same $mark (Mark $path)) -and (!$prior -or $sha-ceq$spec[4])) 'FIXED_STRONG'
        $ver=if($spec[7]-cne''){
            [Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion
        }else{''}
        Need ($ver-ceq$spec[7]) 'FIXED_VERSION'
        # Known signed body joined to exact prior signer identity. The present
        # Authenticode result is separate from rights or runtime loader proof.
        if($spec[8]-cne''){
            Need ($null-ne$script:getSig) 'QUALIFIED_SECURITY_CMDLET'
            $sig=& $script:getSig -LiteralPath $path
            Need ($sig-is[System.Management.Automation.Signature] -and $sig.Status-eq[System.Management.Automation.SignatureStatus]::Valid -and $null-ne$sig.SignerCertificate -and $sig.SignerCertificate.RawData.Length-gt0 -and $sig.SignerCertificate.RawData.Length-le16384) 'KNOWN_SIGNER_PRESENT'
            $leaf=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($sig.SignerCertificate.RawData)).ToLowerInvariant()
            Need ($leaf-ceq$spec[8]) 'EXACT_PRIOR_SIGNER'
        }
        $row=[ordered]@{role=$name;bytes=$n;sha256=$sha;prior=$prior;owner=$spec[5];aclSha256=$spec[6];version=$ver;signer=$spec[8];repeat=$false;retired=$false}
        $script:held.Add([pscustomobject]@{path=$path;mark=$mark;stream=$s;row=$row;closeAttempted=$false})
    }catch{try{$s.Dispose()}catch{$script:earlyCloseUnknown=$true};throw}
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
    @('sdk-bin/dxc.exe','sdk-bin','dxc.exe',278440L,'073a5d88b2643622905677ef463d1ca3d4dcc7ae4a8295431d36377a57e599d8','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','1.9.2602.17','0ba22e4765f7a160178ec90535c37f024916fbce0d9da63118d69662b5fed7eb'),
    @('sdk-bin/dxcompiler.dll','sdk-bin','dxcompiler.dll',14261232L,'495033935c058fc6d318ac257afdfa910795bf41b7e5ba905a0e7191dc8bd4fa','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','1.9.2602.17','f2540c63525e9566ffbbe630b860674a115ce2ce14dd8399ed53c376c920912f'),
    @('sdk-bin/dxil.dll','sdk-bin','dxil.dll',1503656L,'db108ffef7bcecb984bdccf2b4725719d65b2ce7f1ebc40019dbe6c5a7016e09','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','1.9.2602.17','0ba22e4765f7a160178ec90535c37f024916fbce0d9da63118d69662b5fed7eb'),
    @('sdk-um/d3dcommon.h','sdk-um','d3dcommon.h',51955L,'1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-um/dxcapi.h','sdk-um','dxcapi.h',54636L,'caf915a318579b0b48d51271d457107cecd4042e01d0f3308e498a18df24a546','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-um/d3d12shader.h','sdk-um','d3d12shader.h',28117L,'5d8af6cdc1689dbfd38147b8253ddcd81a0fb74832cfd538e1a5d2923df07a9c','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-um/windows.h','sdk-um','Windows.h',7511L,'b337d661d03a4abefb7b86a2742ce1ad5d19b57cd8b858bd13e7bbcc1dbeeaaa','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-winrt/wrl/client.h','sdk-winrt','wrl\client.h',29168L,'54c957337ddc301feab79147966051436208ae00ab0d2bfab31bf2cdbcda5bb3','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('compiler-bin/c1.dll','compiler-bin','c1.dll',3511608L,'afc642f7f1f8aa0b872ce021ad5539689425f2b6a8338bdf017063d069ea1f14','','','',''),
    @('sdk-license/sdk_license.rtf','sdk-license','sdk_license.rtf',248573L,'0f4a26ac9dc50066f8a1bfeaaf3f092d1b9e4791df5487b9f3c31e7c3dc4d7f5','','','',''),
    @('sdk-license/sdk_third_party_notices.rtf','sdk-license','sdk_third_party_notices.rtf',22279L,'ebb6640a8246b39b70322c5cec9aad7a71e86ea7b86c9c604d3a7f3ff1b30e89','','','',''),
    @('compiler-bin/link.exe','compiler-bin','link.exe',3592544L,'5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276','','','',''),
    @('sdk-bin/rc.exe','sdk-bin','rc.exe',55736L,'9e2ee68da28b3318f50a9f1008d64567a9b402bda384a007a9b71a3f16bd011b','','','',''),
    @('sdk-bin/mt.exe','sdk-bin','mt.exe',1976744L,'fa74dd31612c78de40169599640fb955ef9ccb9f2dfabf80f100022ff1b8bc22','','','',''),
    @('compiler-bin/cvtres.exe','compiler-bin','cvtres.exe',46536L,'3ff5863a972cfffd3761161d1ae70c2f663723e84c8c37b3a66661c765207c97','','','',''),
    @('vc-lib/oldnames.lib','vc-lib','oldnames.lib',150126L,'12d4d6b34cf13c22371ce765877fb746b545c01fff4747ea085f772cdc0ba048','','','',''),
    @('sdk-um-lib/kernel32.lib','sdk-um-lib','kernel32.lib',311908L,'842f5ce7ad8cf5aab7491b791e7968d2be510ae93f4019d3311797289399d221','','','',''),
    @('vc-lib/msvcprt.lib','vc-lib','msvcprt.lib',6280454L,'33036728ad5962dad8e28737d7c813790e760c17058765c9ac83bc9ed6a09793','','','',''),
    @('vc-lib/msvcrt.lib','vc-lib','msvcrt.lib',8163522L,'e61d5927b64d5448675b403b3cb43c33ae737237408cc18a8944da3d27b8acdb','','','',''),
    @('vc-lib/vcruntime.lib','vc-lib','vcruntime.lib',269956L,'54707f836c459a6bab635ca0f91f46f25bab88559b40c6d69ed36c7a1563481b','','','',''),
    @('sdk-ucrt-lib/ucrt.lib','sdk-ucrt-lib','ucrt.lib',285588L,'7ef4eac926bf597d2f243f16cdfed7e0db22cb3ca34a1d7e088a84c994a03d66','','','','')
)
$projectSpec=@(
    @('research/tile_rank/tile_native_validator.hpp',19186L,'53ae8747d7268630b89a7f8dd9faa226fc5c218c4b5c736750b6e87f973d6724','100660546e8d5a636a90dc1a13936fb6a74bdc650811f56eaebc323ed73d3429'),
    @('research/tile_rank/tile_native_validator_compile_only.cpp',1284L,'b5de513b50277f860058af3d6ad94a542feb3b47aab095372e1b5cec550b5ff2','1acc9a91b25d7c61afc9038e99557c981083594a30d01b963ad2595e461d1a8f'),
    @('research/tile_rank/tile_postcompiler_receipt.hpp',27490L,'1cf1acb3f049222fb553554f2637447fda85affa28f8c4971ecebaa458ac86b0','6f452b1591008e4254ac71e619920fda76bf526a1d5773dbc51aebd141ee6dc6'),
    @('research/tile_rank/tile_dxil_shape.hpp',9586L,'a0625bf57a8837594749e00499dc0b14997e4e399567a247af1a25519c63fc38','702bdc62cd2f8b6323847709fad03dcfbe6b515e237a2fe8ca8a73748ea1e1e3'),
    @('research/tile_rank/tile_native_validator_link_only.cpp',1045L,'6becb52825ea8c032c2445ab1dc80c8902c77e6355b02d5c863f1c72a8c0c0a3','41507ca31dd2a40e4ac03e263de1e1ccc093217517a472f0bfe227d68cc3cc74')
)

$roots=@{
 'engine'=$script:psRoot
 'compiler-bin'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64'
 'vc-include'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\include'
 'vc-lib'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\lib\x64'
 'sdk-um-lib'='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64'
 'sdk-ucrt-lib'='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\ucrt\x64'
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
$script:unknownDirect=$false
$script:directCount=0
$script:directBytes=0L
$script:ordinal=1
$script:buildWatch=[Diagnostics.Stopwatch]::StartNew()
$script:outputs=[Collections.Generic.List[object]]::new()
$script:generatedRawBytes=0L;$script:generatedRawCalls=0
$script:earlyCloseUnknown=$false
$script:sourceBytes=0L
function Require([bool]$good,[string]$reason){Need $good $reason}
function Sha([byte[]]$bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()}
function Observe-Roots {
 # Six prior exact root ACL identities; eight separately observed current roots.
 $fixed=@{
 'compiler-bin'=@('S-1-5-32-544','1d257a0e0a24d1ce8b31a5dfd12dff169d1304bba654b57ca8950845f8d651f2')
 'sdk-bin'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'sdk-um'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'sdk-shared'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'sdk-winrt'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
 'system32'=@('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','76df4d7bffd291b13d653fdda9ec51e51b101b1e2964d023f2f2ce023557724b')
 }
 foreach($name in @('engine','compiler-bin','vc-include','sdk-bin','sdk-license','sdk-um','sdk-shared','sdk-ucrt','sdk-winrt','system32','netfx64','vc-lib','sdk-um-lib','sdk-ucrt-lib')){
  $path=$roots[$name];Chain ([IO.Path]::Combine($path,'closed-role'))
  $d=[IO.DirectoryInfo]::new($path);$a=Stock-Access $d $name
  if($fixed.ContainsKey($name)){Need ($a.owner-ceq$fixed[$name][0] -and $a.sha256-ceq$fixed[$name][1]) 'EXACT_STOCK_ROOT'}
  $d.Refresh();$observed=@($d.CreationTimeUtc.Ticks,[long]$d.Attributes,$a.owner,$a.sha256)-join ':'
  if($script:rootProof.ContainsKey($name)){Need ($script:rootProof[$name]-ceq$observed) 'STOCK_ROOT_REPEAT'}
  else{$script:rootProof.Add($name,$observed)}
 }
 Need ($script:rootProof.Count-eq14) 'STOCK_ROOT_ROSTER'
}
function Admit-Role($spec){
 if($spec[5]-ceq'' -or $spec[6]-ceq''){
  # Exact body-only prior stock roles: current trusted ACL observed and
  # repeated, never inferred from sibling metadata.
  Need ($spec[0]-cin@('compiler-bin/c1.dll','sdk-license/sdk_license.rtf','sdk-license/sdk_third_party_notices.rtf','compiler-bin/link.exe','sdk-bin/rc.exe','sdk-bin/mt.exe','compiler-bin/cvtres.exe','vc-lib/oldnames.lib','sdk-um-lib/kernel32.lib','vc-lib/msvcprt.lib','vc-lib/msvcrt.lib','vc-lib/vcruntime.lib','sdk-ucrt-lib/ucrt.lib') -and
        $spec[5]-ceq'' -and $spec[6]-ceq'' -and $spec[7]-ceq'' -and $spec[8]-ceq'') 'FIXED_BODY_ONLY_ROLE'
  $path=[IO.Path]::Combine($roots[$spec[1]],$spec[2]);Chain $path
  $a=Stock-Access ([IO.FileInfo]::new($path)) $spec[0]
  $spec=@($spec[0],$spec[1],$spec[2],$spec[3],$spec[4],$a.owner,$a.sha256,'','')
 }
 Hold $spec $roots $true
}
function Pair-Source($h) {
 Need ((Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.spec[1] -and $h.spec[1]-gt0 -and $h.spec[1]-le1MB) 'SOURCE_HELD_EXTENT'
 $n=[int]$h.spec[1];$raw=[byte[]]::new($n);$native=$null;$aux=$false
 try{
  $h.stream.Position=0;$h.stream.ReadExactly($raw,0,$n)
  Need ($h.stream.Position-eq$n -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$n) 'SOURCE_EOF'
  $sha=Sha $raw
  $native=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  $native.AppendData($script:utf8.GetBytes('blob '+$n.ToString([Globalization.CultureInfo]::InvariantCulture)+[string][char]0))
  $native.AppendData($raw)
  $git=[Convert]::ToHexString($native.GetHashAndReset()).ToLowerInvariant()
  Need ($sha-ceq$h.spec[2] -and $git-ceq$h.spec[3]) 'SOURCE_DUAL_IDENTITY'
 }finally{
  $clear=$false;$retired=$false
  try{[Array]::Clear($raw,0,$raw.Length);$clear=$true}catch{}
  try{if($null-ne$native){$native.Dispose();$retired=$true}}catch{}
  $aux=$clear-and$retired
 }
 Need ($aux -and (Same $h.mark (Mark $h.path))) 'SOURCE_REPEAT_AUX'
}
function Open-Project([string]$sourceRoot,$spec){
 $rel=$spec[0]
 Need ($rel-cmatch '\Aresearch/tile_rank/[A-Za-z0-9_]+\.(?:hpp|cpp)\z' -and !$script:project.ContainsKey($rel) -and $script:project.Count-lt5) 'SOURCE_FIXED_ROLE'
 $path=$sourceRoot+'\'+$rel.Replace('/','\');$mark=Mark $path
 Need ($mark[0]-eq$spec[1] -and $script:paths.Add($path) -and $script:sourceBytes-le(58591L-$spec[1])) 'SOURCE_FIXED_EXTENT'
 $h=[pscustomobject]@{path=$path;mark=$mark;spec=$spec;stream=$null;closeAttempted=$false;retired=$false}
 $script:projectOrder.Add($h);$script:project.Add($rel,$h);$script:sourceBytes+=$spec[1]
 $script:earlyCloseUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $script:earlyCloseUnknown=$false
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
      if($h.row.role-cin@('sdk-um/dxcapi.h','sdk-um/d3d12shader.h','sdk-um/windows.h','sdk-winrt/wrl/client.h','sdk-um/d3dcommon.h') -and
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
# Measured ce788 exact one slash alias for the directly included held WRL
# declaration only. No other winrt slash, root, parent, spelling or path opens.
function Fixed-WinrtClientAlias([string]$matched,[string]$tail,[string]$path,[int]$depth,[string]$parent,$diag,[int]$used){
 if($used-ne0 -or $matched-cne'sdk-winrt' -or $tail-cne'wrl/client.h' -or $depth-ne2 -or
    $parent-cne'P|research/tile_rank/tile_native_validator.hpp' -or
    $path-cne($roots['sdk-winrt']+'\wrl/client.h')){return $false}
 if($null-eq$diag -or !$diag.diagnosticKnown -or $diag.root-cne'sdk-winrt' -or !$diag.rootKnown -or !$diag.rootPrefix -or
    $diag.pathLength-ne78 -or $diag.tailLength-ne12 -or $diag.slashCount-ne1 -or $diag.backslashCount-ne0 -or
    $diag.firstForwardSlash-ne3 -or $diag.lastForwardSlash-ne3 -or $diag.depth-ne2 -or $diag.parentClass-cne'PROJECT' -or
    $diag.segmentCount-ne2 -or $diag.invalidSegments-ne0 -or $diag.dotSegments-ne0 -or $diag.reservedSegments-ne0 -or
    $diag.tailStartsSeparator -or $diag.tailEndsSeparator -or !$diag.normalizedLexicalValid -or
    $diag.canonicalLength-ne78 -or !$diag.canonicalFullPathEqual -or $diag.knownDeclaration-cne'sdk-winrt/wrl/client.h'){return $false}
 $canonical=$roots['sdk-winrt']+'\wrl\client.h'
 if([IO.Path]::GetFullPath($canonical)-cne$canonical){return $false}
 $parentPath='research/tile_rank/tile_native_validator.hpp'
 if(!$script:project.ContainsKey($parentPath)){return $false}
 $p=$script:project[$parentPath]
 if($null-eq$p.stream -or $p.closeAttempted -or $p.retired -or $p.spec[0]-cne$parentPath -or
    $p.stream.Length-ne$p.spec[1] -or !(Same $p.mark (Mark $p.path))){return $false}
 $known=$null
 foreach($h in $script:held){
  if($h.row.role-ceq'sdk-winrt/wrl/client.h'){
   if($null-ne$known){return $false}
   $known=$h
  }
 }
 if($null-eq$known -or $null-eq$known.stream -or $known.closeAttempted -or $known.row.retired -or !$known.row.repeat -or
    $known.row.bytes-ne29168L -or $known.row.sha256-cne'54c957337ddc301feab79147966051436208ae00ab0d2bfab31bf2cdbcda5bb3' -or
    $known.stream.Length-ne29168L -or ![string]::Equals($known.path,$canonical,[StringComparison]::OrdinalIgnoreCase) -or
    !(Same $known.mark (Mark $known.path))){return $false}
 Access $known.path $known.row.role $known.row.owner $known.row.aclSha256
 return $true
}
function Observe-Includes($receipt,[string]$sourceRoot,$tu) {
 Need ($receipt.code-eq0 -and $receipt.stdout.Length-gt0 -and $receipt.stdout.Length-le2097152 -and
       $receipt.stdout-cnotmatch '[^\x09\x0a\x0d\x20-\x7e]') 'COMPILER_TEXT'
 $basename=[IO.Path]::GetFileName($tu.path)
 $stderrExpected=$basename+[string][char]13+[string][char]10
 $stderrName=($receipt.errBytes-eq$script:utf8.GetByteCount($stderrExpected) -and $receipt.stderr-ceq$stderrExpected)
 Need ($receipt.errBytes-eq0 -or $stderrName) 'COMPILER_STDERR'
 $lines=$receipt.stdout -split '\r?\n';Need ($lines.Length-le16384) 'INCLUDE_LINE_CAP'
 $stack=[string[]]::new(65);$stack[0]='P|'+$tu.spec[0]
 $depth=0;$names=[int]$stderrName;$count=0;$lineOrdinal=0;$fixedWinrtAliasCount=0
 $stock=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $edges=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 Need ($tu.spec[0]-cin@('research/tile_rank/tile_native_validator_compile_only.cpp','research/tile_rank/tile_native_validator_link_only.cpp')) 'FIXED_TU_ROLE'
 $fixedEdges=@(
  ($tu.spec[0]+'|research/tile_rank/tile_native_validator.hpp'),
  'research/tile_rank/tile_native_validator.hpp|research/tile_rank/tile_postcompiler_receipt.hpp',
  'research/tile_rank/tile_postcompiler_receipt.hpp|research/tile_rank/tile_dxil_shape.hpp'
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
   Need (!$suffix.Contains('/') -and $suffix-notmatch '(?:\A|\\)\.{1,2}(?:\\|\z)') 'PROJECT_CANONICAL_SPELLING'
   $rel=$suffix.Replace('\','/')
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
    $diag=Observe-StockSeparator $matched $tail $path $lineOrdinal $count $next $parent
    if(Fixed-WinrtClientAlias $matched $tail $path $next $parent $diag $fixedWinrtAliasCount){
     $fixedWinrtAliasCount++;$script:result.includeAliasCount=$fixedWinrtAliasCount
     $diag['scope']='MEASURED_FIXED_ALIAS';$diag['acceptedAlias']=$true
     $script:result.includeAlias=$diag;$separatorGood=$true
    }else{$script:result.includeRefusal=$diag}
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
 Need ($names-eq1 -and $count-gt0 -and $seen.Count-eq3 -and $edges.Count-eq3 -and $stock.Count-gt0) 'INCLUDE_MISSING'
 foreach($edge in $fixedEdges){Need ($edges.Contains($edge)) 'INCLUDE_EXACT_EDGES'}
 foreach($h in $script:held){
  if($h.row.role -cin@('sdk-um/dxcapi.h','sdk-um/d3d12shader.h','sdk-um/windows.h','sdk-winrt/wrl/client.h','sdk-um/d3dcommon.h')){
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
   Need ((Same $pre.mark (Mark $pre.path)) -and $pre.row.role -cin@('sdk-um/dxcapi.h','sdk-um/d3d12shader.h','sdk-um/windows.h','sdk-winrt/wrl/client.h','sdk-um/d3dcommon.h')) 'HEADER_PREHELD_ROLE'
   $typed.Add((Sha ($script:utf8.GetBytes($path.ToUpperInvariant())))+':'+$stock[$path]+':PREHELD:'+($pre.row.bytes.ToString())+':'+$pre.row.sha256);continue
  }
  $mark=Mark $path
  Need ($mark[0]-gt0 -and $mark[0]-le4MB -and $script:post.Count-lt512 -and
        $script:result.postHeaderBytes-le(134217728L-$mark[0]) -and $script:paths.Add($path)) 'POST_HEADER_CAP'
  $a=Stock-Access ([IO.FileInfo]::new($path)) 'post-observed-header'
  $h=[pscustomobject]@{path=$path;mark=$mark;stream=$null;sha='';owner=$a.owner;acl=$a.sha256;closeAttempted=$false;retired=$false}
  $script:post.Add($h);$script:result.postHeaderBytes+=$mark[0]
  $script:earlyCloseUnknown=$true
  $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  $script:earlyCloseUnknown=$false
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
    Require (-not $script:unknownDirect -and $script:ordinal-ge1 -and $script:ordinal-le3 -and
             $script:directCount-eq($script:ordinal-1) -and $milliseconds-eq120000 -and
             (($script:ordinal-le2 -and $limit-eq2097152) -or ($script:ordinal-eq3 -and $limit-eq8388608)) -and
             $script:buildWatch.ElapsedMilliseconds-lt600000) 'DIRECT_SCOPE'
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$exe;$start.WorkingDirectory=$cwd;$start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true;$start.CreateNoWindow=$true
    $start.Environment.Clear()
    foreach($k in $variables.Keys){$start.Environment[$k]=[string]$variables[$k]}
    foreach($arg in $arguments){$start.ArgumentList.Add($arg)}
    $script:unknownDirect=$true
    $script:result.directOwnerRetire=[ordered]@{ordinal=$script:ordinal;naturalSignal=$false;dualEof=$false;exitKnown=$false;
        stdoutReaderClosed=$false;stderrReaderClosed=$false;processClosed=$false;knownClose=$false;within=$false}
    $p=[Diagnostics.Process]::new();$p.StartInfo=$start
    $script:directCount++
    $watch=[Diagnostics.Stopwatch]::StartNew()
    Require ($p.Start()) 'DIRECT_START'
    $out=[byte[]]::new($limit+1);$err=[byte[]]::new($limit+1)
    # The Process property getters select synchronous ownership. Keep the
    # actual caller-owned readers exactly once; their BaseStreams are borrowed.
    $stdoutReader=$p.StandardOutput;$stderrReader=$p.StandardError
    Require ($null-ne$stdoutReader -and $null-ne$stderrReader -and
             -not [object]::ReferenceEquals($stdoutReader,$stderrReader)) 'DIRECT_READER_OWNERS'
    $states=@(
      [pscustomobject]@{stream=$stdoutReader.BaseStream;buffer=$out;limit=$limit;used=0;eof=$false;task=$null},
      [pscustomobject]@{stream=$stderrReader.BaseStream;buffer=$err;limit=$limit;used=0;eof=$false;task=$null}
    )
    Require ($null-ne$states[0].stream -and $null-ne$states[1].stream -and
             -not [object]::ReferenceEquals($states[0].stream,$states[1].stream)) 'DIRECT_STREAM_BORROWS'
    foreach($s in $states){
        Require ($s.buffer.Length-eq($s.limit+1) -and $s.limit-eq$limit) 'DIRECT_BUFFER_GEOMETRY'
        $s.task=$s.stream.ReadAsync($s.buffer,0,$s.buffer.Length)
    }
    while($true){
        foreach($s in $states){
            if($s.eof -or -not $s.task.IsCompleted){continue}
            $n=[int]$s.task.GetAwaiter().GetResult()
            Require ($n -ge 0 -and $n -le $s.buffer.Length-$s.used) 'DIRECT_READ'
            if($n -eq 0){$s.eof=$true;continue}
            $s.used+=$n
            Require ($s.used-le$s.limit) 'DIRECT_OUTPUT_CAP'
            $next=$s.buffer.Length-$s.used
            Require ($next-gt0) 'DIRECT_POSITIVE_READ'
            $s.task=$s.stream.ReadAsync($s.buffer,$s.used,$next)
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
        [Console]::WriteLine(("RAM_R7A_LINK_DIRECT_RETIRE_SIGNAL ordinal={0} local_ms={1} aggregate_ms={2} wait0_called={3} wait0_signaled={4} pre_wait_local_ms={5} pre_wait_aggregate_ms={6} wait_ms={7} wait_called={8} bounded_wait_signaled={9} post_local_ms={10} post_aggregate_ms={11} post_within={12} retire_gate={13} stdout_eof=1 stderr_eof=1 has_exited_observed=1" -f
            $script:ordinal,$localMs,$globalMs,[int]$wait0Called,[int]$wait0Good,$preWaitLocal,$preWaitGlobal,$waitBound,[int]$waitCalled,[int]($waitCalled -and $waitGood),$postLocal,$postGlobal,[int]$postGood,[int]$retireGood))
    }
    # Do not release a reader while a direct/read is uncertain. After dual
    # EOF and the original process signal, attempt every known owner once.
    # Known late closure is typed separately, never a successor permit.
    $naturalKnown=$localGood -and $globalGood -and $waitGood
    Require ($naturalKnown) 'DIRECT_RETIRE'
    $exitKnown=$false;$stdoutClosed=$false;$stderrClosed=$false;$processClosed=$false
    $exitCode=-1
    try{
        $exitCode=$p.ExitCode;$exitKnown=$true
    }catch{
        $exitKnown=$false
    }finally{
        try{
            $stdoutReader.Dispose();$stdoutClosed=$true
        }catch{
            $stdoutClosed=$false
        }finally{
            try{
                $stderrReader.Dispose();$stderrClosed=$true
            }catch{
                $stderrClosed=$false
            }finally{
                try{
                    $p.Dispose();$processClosed=$true
                }catch{
                    $processClosed=$false
                }
            }
        }
    }
    $knownClose=$exitKnown -and $stdoutClosed -and $stderrClosed -and $processClosed
    $ownerLocal=$watch.ElapsedMilliseconds;$ownerGlobal=$script:buildWatch.ElapsedMilliseconds
    $ownerWithin=$ownerLocal-lt$milliseconds -and $ownerGlobal-lt600000
    $script:result.directOwnerRetire=[ordered]@{ordinal=$script:ordinal;naturalSignal=$true;dualEof=$true;exitKnown=$exitKnown;
        stdoutReaderClosed=$stdoutClosed;stderrReaderClosed=$stderrClosed;processClosed=$processClosed;
        knownClose=$knownClose;within=($retireGood -and $ownerWithin)}
    [Console]::WriteLine(("RAM_R7A_LINK_DIRECT_OWNER_RETIRE ordinal={0} natural_signal=1 stdout_eof=1 stderr_eof=1 exit_known={1} stdout_reader_closed={2} stderr_reader_closed={3} process_closed={4} known_close={5} local_ms={6} aggregate_ms={7} within={8}" -f
        $script:ordinal,[int]$exitKnown,[int]$stdoutClosed,[int]$stderrClosed,[int]$processClosed,[int]$knownClose,$ownerLocal,$ownerGlobal,[int]($retireGood -and $ownerWithin)))
    Require ($knownClose) 'DIRECT_OWNER_RETIRE'
    Require ($retireGood -and $ownerWithin) 'DIRECT_RETIRE'
    $script:unknownDirect=$false
    $result=[pscustomobject]@{code=$exitCode;stdout=$script:utf8.GetString($out,0,$states[0].used);stderr=$script:utf8.GetString($err,0,$states[1].used);
        outBytes=$states[0].used;errBytes=$states[1].used;naturalKnown=$true;dualEof=$true;
        stdoutReaderClosed=$true;stderrReaderClosed=$true;processClosed=$true;knownClose=$true}
    Require ($script:directBytes -le (41943040L-$result.outBytes-$result.errBytes)) 'DIRECT_AGGREGATE'
    $script:directBytes+=$result.outBytes+$result.errBytes
    return $result
}


function Dir-Identity([string]$path){
 Chain ([IO.Path]::Combine($path,'closed-role'))
 $d=[IO.DirectoryInfo]::new($path);$d.Refresh()
 Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0) 'DIRECTORY_IDENTITY'
 return ,@($d.CreationTimeUtc.Ticks,[long]$d.Attributes)
}
function Same-Dir($path,$mark){$now=Dir-Identity $path;Need (($now-join ':')-ceq($mark-join ':')) 'DIRECTORY_REPEAT'}
function Output-Roster($path,$mark,[AllowEmptyCollection()][string[]]$expected){
 Same-Dir $path $mark
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 Need ($expected.Count-le4) 'OUTPUT_EXPECTED_CAP'
 foreach($entry in [IO.DirectoryInfo]::new($path).EnumerateFileSystemInfos()){
  Need ($seen.Count-lt4 -and $entry -is [IO.FileInfo] -and $entry.Name-cin$expected -and
        $seen.Add($entry.Name) -and ([long]$entry.Attributes-band 0x455640L)-eq0) 'OUTPUT_FIXED_ROSTER'
 }
 Need ($seen.Count-eq$expected.Count) 'OUTPUT_COUNT'
 foreach($name in $expected){Need ($seen.Contains($name)) 'OUTPUT_EXPECTED_ROLE'}
}
function Scratch-Observe($path,$mark){
 Same-Dir $path $mark
 $n=0
 foreach($entry in [IO.DirectoryInfo]::new($path).EnumerateFileSystemInfos()){
  $n++;Need ($n-le1 -and $entry -is [IO.DirectoryInfo] -and ([long]$entry.Attributes-band 0x455640L)-eq0) 'SCRATCH_FIXED_ROSTER'
 }
 return $n
}
# Fresh exact generated roles, each same-held through all succeeding directs.
# Full raw inspection is separately bounded; no raw output or target launch.
function Generated-Hold([string]$name,[string]$path,[long]$cap){
 Need ($name-cin@('validator.obj','anchor.obj','validator_link.exe','validator_link.map') -and
       $script:outputs.Count-lt4 -and $cap-in@(8388608L,16777216L,33554432L) -and
       $script:paths.Add($path)) 'GENERATED_ROLE'
 $mark=Mark $path
 Need ($mark[0]-gt0 -and $mark[0]-le$cap) 'GENERATED_EXTENT'
 $h=[pscustomobject]@{name=$name;path=$path;mark=$mark;cap=$cap;stream=$null;sha='';closeAttempted=$false;retired=$false}
 $script:outputs.Add($h);$script:earlyCloseUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $script:earlyCloseUnknown=$false
 $h.sha=Hash $h.stream $mark[0];Need (Same $mark (Mark $path)) 'GENERATED_FIRST_MARK'
 return $h
}
function Generated-Raw($h){
 Need ($null-ne$h.stream -and !$h.closeAttempted -and !$h.retired -and $h.mark[0]-gt0 -and
       $h.mark[0]-le$h.cap -and $h.stream.Length-eq$h.mark[0] -and (Same $h.mark (Mark $h.path)) -and
       $script:generatedRawCalls-lt4 -and $script:generatedRawBytes-le(92274688L-$h.mark[0])) 'GENERATED_RAW_ADMISSION'
 $script:generatedRawCalls++;$script:generatedRawBytes+=$h.mark[0]
 $raw=[byte[]]::new([int]$h.mark[0])
 try{
  $h.stream.Position=0;$h.stream.ReadExactly($raw,0,$raw.Length)
  Need ($h.stream.Position-eq$raw.Length -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$h.mark[0] -and
        (Same $h.mark (Mark $h.path)) -and (Sha $raw)-ceq$h.sha) 'GENERATED_RAW_EOF_REPEAT'
  return ,$raw
 }catch{[Array]::Clear($raw,0,$raw.Length);throw}
}
function Repeat-GeneratedOne($h){
 Need ($null-ne$h.stream -and !$h.closeAttempted -and !$h.retired -and
       (Same $h.mark (Mark $h.path)) -and (Hash $h.stream $h.mark[0])-ceq$h.sha -and
       (Same $h.mark (Mark $h.path))) 'GENERATED_HELD_REPEAT'
}
function Repeat-Generated {
 foreach($h in $script:outputs){Repeat-GeneratedOne $h}
}
function Repeat-Post {
 foreach($h in $script:post){
  Need ($null-ne$h.stream -and !$h.closeAttempted -and !$h.retired -and
        (Same $h.mark (Mark $h.path)) -and (Hash $h.stream $h.mark[0])-ceq$h.sha) 'POST_HEADER_REPEAT'
  Access $h.path 'post-observed-header' $h.owner $h.acl
 }
}
function Repeat-BuildInputs {
 Repeat-Inputs;Repeat-Post;Repeat-Generated
}
function Exact-IncludeSet($first,$second){
 Need ($first.Count-eq273 -and $second.Count-eq$first.Count) 'SECOND_INCLUDE_ROSTER'
 foreach($path in $first.Keys){
  Need ($second.ContainsKey($path) -and $second[$path]-ceq$first[$path]) 'SECOND_INCLUDE_EXACT'
 }
}
# Fixed managed serializer role custody; no loaded-image or full loader proof.
# The two body identities were genuinely observed in the separate hosted
# synthetic closed-schema qualification. Their ACL is observed/repeated now.
$terminalManagedSpec=@(
    @('engine/System.Text.Json.dll','System.Text.Json.dll',1890088L,'e80afb8c02be74bed4bf51616fd1e796e516823d77cc58261f8727c06624d675'),
    @('engine/System.Private.CoreLib.dll','System.Private.CoreLib.dll',16033616L,'d13612758547cc809930abb1c3ed60e147576b9d6805d4484c9778952b778a23')
)
function Terminal-ManagedHash([IO.FileStream]$s,[long]$bytes){
    Need ($bytes-in@(1890088L,16033616L) -and $s.Length-eq$bytes -and
          $script:terminalManagedHashCalls-lt6 -and $script:terminalManagedHashBytes-le(53771112L-$bytes)) 'TERMINAL_MANAGED_HASH_CAP'
    $script:terminalManagedHashCalls++;$script:terminalManagedHashBytes+=$bytes
    $buffer=$null;$hash=$null;$script:terminalManagedHashKnown=$false
    try{
        $s.Position=0;$buffer=[byte[]]::new(65536)
        $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        $left=$bytes
        while($left-gt0){
            $take=[int][Math]::Min($left,$buffer.Length)
            $s.ReadExactly($buffer,0,$take);$hash.AppendData($buffer,0,$take);$left-=$take
        }
        Need ($s.Position-eq$bytes -and $s.ReadByte()-eq -1 -and $s.Length-eq$bytes) 'TERMINAL_MANAGED_EOF'
        $digest=[Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
    }finally{
        $cleared=$false;$retired=$false
        try{if($null-ne$buffer){[Array]::Clear($buffer,0,$buffer.Length);$cleared=$true}}catch{}
        try{if($null-ne$hash){$hash.Dispose();$retired=$true}}catch{}
        if($cleared -and $retired){$script:terminalManagedHashKnown=$true}
    }
    Need $script:terminalManagedHashKnown 'TERMINAL_MANAGED_HASH_RETIRE'
    return $digest
}
function Terminal-ManagedRoot {
    Chain ([IO.Path]::Combine($script:psRoot,'closed-role'))
    $d=[IO.DirectoryInfo]::new($script:psRoot);$a=Stock-Access $d 'engine';$d.Refresh()
    $observed=@($d.CreationTimeUtc.Ticks,[long]$d.Attributes,$a.owner,$a.sha256)-join ':'
    Need ($script:rootProof.ContainsKey('engine') -and $script:rootProof['engine']-ceq$observed) 'TERMINAL_MANAGED_ROOT_REPEAT'
}
function Terminal-ManagedLoaded {
    Need ([Environment]::Version.ToString()-ceq'10.0.16' -and
          [object]::ReferenceEquals([System.Text.Json.Utf8JsonWriter].Assembly,[System.Text.Json.JsonSerializer].Assembly)) 'TERMINAL_MANAGED_RUNTIME'
    $assemblies=@([System.Text.Json.Utf8JsonWriter].Assembly,[object].Assembly)
    Need ($assemblies.Count-eq2 -and $script:terminalManagedHeld.Count-eq2) 'TERMINAL_MANAGED_LOADED_ROSTER'
    for($i=0;$i-lt2;$i++){
        $spec=$terminalManagedSpec[$i];$h=$script:terminalManagedHeld[$i];$assembly=$assemblies[$i]
        Need ($h.role-ceq$spec[0] -and $null-ne$h.stream -and !$h.closeAttempted -and
              [string]::Equals($assembly.Location,$h.path,[StringComparison]::OrdinalIgnoreCase) -and
              $assembly.GetName().Name-ceq[IO.Path]::GetFileNameWithoutExtension($spec[1]) -and
              $assembly.GetName().Version.ToString()-ceq'10.0.0.0') 'TERMINAL_MANAGED_LOADED_ROLE'
    }
}
function Terminal-ManagedAcquire {
    $oldAccessRole=$script:result.accessRole
    Terminal-ManagedRoot
    foreach($spec in $terminalManagedSpec){
        $role=$spec[0];$path=[IO.Path]::Combine($script:psRoot,$spec[1]);$mark=Mark $path
        Need ($script:terminalManagedHeld.Count-lt2 -and !$script:paths.Contains($path) -and
              $script:terminalManagedPaths.Add($path) -and $mark[0]-eq$spec[2]) 'TERMINAL_MANAGED_FIXED_ROLE'
        $a=Stock-Access ([IO.FileInfo]::new($path)) $role
        $h=[pscustomobject]@{role=$role;path=$path;mark=$mark;bytes=$spec[2];sha=$spec[3];owner=$a.owner;acl=$a.sha256;
            stream=$null;closeAttempted=$false;retired=$false;post=$false}
        $script:terminalManagedHeld.Add($h);$script:terminalManagedOpenUnknown=$true
        $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $script:terminalManagedOpenUnknown=$false
        Need ((Terminal-ManagedHash $h.stream $h.bytes)-ceq$h.sha -and (Same $h.mark (Mark $path)) -and
              ([Diagnostics.FileVersionInfo]::GetVersionInfo($path)).FileVersionRaw.ToString()-ceq'10.0.1626.57010') 'TERMINAL_MANAGED_FIXED_BODY'
        Access $path $role $h.owner $h.acl
    }
    Terminal-ManagedLoaded
    Need ($script:terminalManagedHeld.Count-eq2 -and $script:terminalManagedPaths.Count-eq2 -and
          !$script:terminalManagedOpenUnknown -and $script:terminalManagedHashCalls-eq2 -and
          $script:terminalManagedHashBytes-eq17923704L -and $script:terminalManagedHashKnown) 'TERMINAL_MANAGED_INITIAL_ROSTER'
    $script:terminalManagedAdmitted=$true
    $script:result.accessRole=$oldAccessRole
}
function Terminal-ManagedRepeat {
    $oldAccessRole=$script:result.accessRole
    Need ($script:terminalManagedAdmitted -and !$script:terminalManagedOpenUnknown -and
          !$script:terminalManagedRetirementAttempted -and $script:terminalManagedHeld.Count-eq2) 'TERMINAL_MANAGED_REPEAT_ROSTER'
    Terminal-ManagedRoot;Terminal-ManagedLoaded
    foreach($h in $script:terminalManagedHeld){
        Need ($null-ne$h.stream -and !$h.closeAttempted -and !$h.retired -and
              (Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.bytes) 'TERMINAL_MANAGED_REPEAT_MARK'
        Access $h.path $h.role $h.owner $h.acl
        Need ((Terminal-ManagedHash $h.stream $h.bytes)-ceq$h.sha -and (Same $h.mark (Mark $h.path)) -and
              ([Diagnostics.FileVersionInfo]::GetVersionInfo($h.path)).FileVersionRaw.ToString()-ceq'10.0.1626.57010') 'TERMINAL_MANAGED_REPEAT_BODY'
    }
    Terminal-ManagedLoaded
    $script:result.accessRole=$oldAccessRole
}
function Terminal-ManagedRetire {
    # Never retry a close, including any earlier partial acquisition.
    # Unknown direct retirement retains all possible input owners.
    if($script:terminalManagedRetirementAttempted -or $script:unknownDirect){return}
    $script:terminalManagedRetirementAttempted=$true
    $oldAccessRole=$script:result.accessRole
    for($i=$script:terminalManagedHeld.Count-1;$i-ge0;$i--){
        $h=$script:terminalManagedHeld[$i]
        if($null-ne$h.stream -and !$h.closeAttempted){
            $h.closeAttempted=$true
            try{$h.stream.Dispose();$h.retired=$true}catch{}
        }
    }
    $retired=0;$post=0
    foreach($h in $script:terminalManagedHeld){
        if($h.retired){
            $retired++
            try{
                Need ((Same $h.mark (Mark $h.path)) -and
                      ([Diagnostics.FileVersionInfo]::GetVersionInfo($h.path)).FileVersionRaw.ToString()-ceq'10.0.1626.57010') 'TERMINAL_MANAGED_POSTCLOSE_MARK'
                Access $h.path $h.role $h.owner $h.acl
                $h.post=$true;$post++
            }catch{$h.post=$false}
        }
    }
    $script:terminalManagedKnown=(!$script:terminalManagedOpenUnknown -and $script:terminalManagedHeld.Count-eq2 -and $retired-eq2)
    if($script:terminalManagedKnown -and $post-eq2){
        try{Terminal-ManagedRoot;$script:terminalManagedPost=$true}catch{$script:terminalManagedPost=$false}
    }
    if($script:terminalManagedKnown -and $script:terminalManagedPost){$script:result.accessRole=$oldAccessRole}
}
function Terminal-ManagedScalar {
    [Console]::WriteLine(('RAM_R7A_LINK_TERMINAL_MANAGED roles={0} expected_prior=2 admitted={1} hashes={2} hash_bytes={3} hash_aux={4} known_close={5} postclose={6} writer_closed={7} runtime_expected=10.0.16 full_loader=UNASSESSED' -f
        $script:terminalManagedHeld.Count,[int]$script:terminalManagedAdmitted,$script:terminalManagedHashCalls,$script:terminalManagedHashBytes,[int]$script:terminalManagedHashKnown,
        [int]$script:terminalManagedKnown,[int]$script:terminalManagedPost,[int]$script:R7TerminalClosed))
}

function Stock-LinkShape($h,[bool]$archive){
 Need ($null-ne$h.stream -and !$h.closeAttempted -and !$h.row.retired -and
       (Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.row.bytes) 'LINK_STOCK_HELD'
 if($archive){
  Need ($h.row.bytes-ge8) 'LINK_ARCHIVE_EXTENT'
  $raw=[byte[]]::new(8);$h.stream.Position=0;$h.stream.ReadExactly($raw,0,8)
  Need ([Convert]::ToHexString($raw)-ceq'213C617263683E0A') 'LINK_ARCHIVE_MAGIC'
 }else{
  Need ($h.row.bytes-ge512) 'LINK_TOOL_EXTENT'
  $raw=[byte[]]::new(64);$h.stream.Position=0;$h.stream.ReadExactly($raw,0,64)
  Need ($raw[0]-eq77 -and $raw[1]-eq90) 'LINK_TOOL_MZ'
  $offset=[long][BitConverter]::ToUInt32($raw,60)
  Need ($offset-ge64 -and $offset-le4096 -and $offset+26L-le$h.row.bytes) 'LINK_TOOL_PE_OFFSET'
  $pe=[byte[]]::new(26);$h.stream.Position=$offset;$h.stream.ReadExactly($pe,0,26)
  $characteristics=[BitConverter]::ToUInt16($pe,22)
  Need ([BitConverter]::ToUInt32($pe,0)-eq17744 -and [BitConverter]::ToUInt16($pe,4)-eq34404 -and
        [BitConverter]::ToUInt16($pe,20)-eq240 -and [BitConverter]::ToUInt16($pe,24)-eq523 -and
        ($characteristics-band2)-ne0 -and ($characteristics-band8192)-eq0) 'LINK_TOOL_AMD64_EXE'
  [Array]::Clear($pe,0,$pe.Length)
 }
 [Array]::Clear($raw,0,$raw.Length)
 Need (Same $h.mark (Mark $h.path)) 'LINK_STOCK_SHAPE_MARK'
}
function Direct-Receipt($direct){
 $stdout=$script:utf8.GetBytes($direct.stdout);$stderr=$script:utf8.GetBytes($direct.stderr)
 Need ($stdout.Length-eq$direct.outBytes -and $stderr.Length-eq$direct.errBytes) 'DIRECT_CAPTURE_ENCODING'
 $codes=[Collections.Generic.List[string]]::new()
 foreach($body in @($direct.stdout,$direct.stderr)){
  $m=[regex]::Match($body,'(?:error|warning) (C[0-9]{4}|LNK[0-9]{4})(?:[: ])')
  while($m.Success -and $codes.Count-lt16){$codes.Add($m.Groups[1].Value);$m=$m.NextMatch()}
 }
 [ordered]@{rc=$direct.code;stdoutBytes=$stdout.Length;stdoutSha256=(Sha $stdout);stderrBytes=$stderr.Length;
   stderrSha256=(Sha $stderr);natural=$direct.naturalKnown;dualEof=$direct.dualEof;
   stdoutReaderClosed=$direct.stdoutReaderClosed;stderrReaderClosed=$direct.stderrReaderClosed;processClosed=$direct.processClosed;
   knownClose=$direct.knownClose;directRetired=($direct.knownClose -and !$script:unknownDirect);diagnosticCodes=$codes.ToArray()}
}
function Close-One($h,[bool]$stock){
 Need (!$h.closeAttempted) 'CLOSE_ONCE'
 $h.closeAttempted=$true;$h.stream.Dispose()
 if($stock){$h.row.retired=$true}else{$h.retired=$true}
}
function After-Close($h,[bool]$stock){
 Need (Same $h.mark (Mark $h.path)) 'POST_CLOSE_REPEAT'
 if($stock){Need $h.row.retired 'STOCK_RETIRED';Access $h.path $h.row.role $h.row.owner $h.row.aclSha256}
 else{Need $h.retired 'ROLE_RETIRED'}
}
try{
    Need ($script:authority-ceq'ADMITTED_LINK_ONLY') 'AUTHORITY_UNADMITTED'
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
          $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'compile-link-only' -and
          $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7a-dxil-native-link.yml@refs/heads/main') 'EXACT_EVENT_GATE'
    $script:result.phase='image'
    Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
          [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
          [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
          $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and [Environment]::Version.ToString()-ceq'10.0.16' -and
          $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
          [string]::Equals($PSHOME,$roots['engine'],[StringComparison]::OrdinalIgnoreCase)) 'EXACT_IMAGE_GATE'

    Observe-Roots
    $script:result.phase='stock-engine'
    $proc=[Diagnostics.Process]::GetCurrentProcess()
    try{Need ($proc.Id-eq$PID -and [string]::Equals($proc.MainModule.FileName,[IO.Path]::Combine($script:psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_ENGINE_PATH'}finally{$proc.Dispose()}
    Need ([string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,[IO.Path]::Combine($script:psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_SMA_PATH'
    for($i=0;$i-lt5;$i++){
        $spec=$known[$i];Need ($spec[1]-ceq'engine' -and $spec[8]-ceq'') 'EXACT_ENGINE_ORDER'
        Admit-Role $spec
    }
    Need ($script:held.Count-eq5) 'EXACT_ENGINE_HELD'
    $script:result.phase='terminal-managed-stock';Terminal-ManagedAcquire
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
    Need ($known.Count-eq56 -and $script:held.Count-eq56 -and $script:paths.Count-eq56 -and
          $script:result.reservedBytes-eq105034325L -and $script:result.hashCalls-eq56 -and $script:result.hashBytes-eq105034325L) 'EXACT_STOCK_ROSTER'
    $script:result.stockRoles=56
    $byRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($h in $script:held){$byRole.Add($h.row.role,$h)}
    $script:result.phase='link-stock-shape'
    foreach($name in @('compiler-bin/link.exe','sdk-bin/rc.exe','sdk-bin/mt.exe','compiler-bin/cvtres.exe')){
        Need ($byRole.ContainsKey($name)) 'LINK_TOOL_ROLE';Stock-LinkShape $byRole[$name] $false
    }
    $linkRole=$byRole['compiler-bin/link.exe']
    Need (([Diagnostics.FileVersionInfo]::GetVersionInfo($linkRole.path)).FileVersionRaw.ToString()-ceq'14.52.37032.0') 'LINK_TOOL_VERSION'
    $libraryRoles=@('vc-lib/msvcprt.lib','vc-lib/msvcrt.lib','vc-lib/vcruntime.lib','vc-lib/oldnames.lib','sdk-ucrt-lib/ucrt.lib','sdk-um-lib/kernel32.lib')
    $libraryNames=@('MSVCPRT','MSVCRT','VCRUNTIME','OLDNAMES','UCRT','KERNEL32_LIB')
    $libraries=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$libraryRoles.Count;$i++){
        $name=$libraryRoles[$i];Need ($byRole.ContainsKey($name)) 'LINK_LIBRARY_ROLE'
        $h=$byRole[$name];Stock-LinkShape $h $true
        $libraries.Add([pscustomobject]@{name=$libraryNames[$i];path=$h.path})
    }
    Need ($libraries.Count-eq6) 'LINK_LIBRARY_ROSTER'
    $script:result.phase='project-preflight'
    $sourceRoot=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
    Need ($sourceRoot.Length-le160 -and $sourceRoot.EndsWith('\FlitzRAM\FlitzRAM',[StringComparison]::OrdinalIgnoreCase) -and
          $sourceRoot-ceq$env:GITHUB_WORKSPACE) 'SOURCE_ROOT'
    $sourceDir=$sourceRoot+'\research\tile_rank';$sourceMark=Dir-Identity $sourceDir
    Need ($projectSpec.Count-eq5) 'PROJECT_SPEC_COUNT'
    foreach($spec in $projectSpec){Open-Project $sourceRoot $spec}
    Need ($script:project.Count-eq5 -and $script:sourceBytes-eq58591L -and $script:paths.Count-eq61) 'PROJECT_SOURCE_ROSTER'
    $script:result.projectRoles=5;$script:result.phase='private-output'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP)
    Need ($temp-ceq$env:RUNNER_TEMP -and $temp.Length-le160 -and !$temp.StartsWith($sourceRoot+'\',[StringComparison]::OrdinalIgnoreCase) -and
          !$sourceRoot.StartsWith($temp+'\',[StringComparison]::OrdinalIgnoreCase)) 'PRIVATE_TEMP_ROOT'
    $tempMark=Dir-Identity $temp
    $suffix='flitz-ram-r7a-link-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT
    $outRoot=$temp+'\'+$suffix+'-out';$scratch=$temp+'\'+$suffix+'-scratch'
    Chain $outRoot;Chain $scratch
    Need (![IO.Directory]::Exists($outRoot) -and ![IO.File]::Exists($outRoot) -and
          ![IO.Directory]::Exists($scratch) -and ![IO.File]::Exists($scratch)) 'PRIVATE_NEW_OUTPUT'
    $null=[IO.Directory]::CreateDirectory($outRoot);$null=[IO.Directory]::CreateDirectory($scratch)
    $outMark=Dir-Identity $outRoot;$scratchMark=Dir-Identity $scratch
    $expected=[Collections.Generic.List[string]]::new()
    Output-Roster $outRoot $outMark ($expected.ToArray());Need ((Scratch-Observe $scratch $scratchMark)-eq0) 'SCRATCH_FRESH'
    $fixedEnv=@{SystemRoot='C:\Windows';WINDIR='C:\Windows';SystemDrive='C:';
        PATH=($roots['compiler-bin']+';'+$roots['sdk-bin']+';C:\Windows\System32;C:\Windows');TEMP=$scratch;TMP=$scratch;VSLANG='1033'}
    $cl=[IO.Path]::Combine($roots['compiler-bin'],'cl.exe')
    $compileRows=[Collections.Generic.List[object]]::new()
    $tuRoles=@('research/tile_rank/tile_native_validator_compile_only.cpp','research/tile_rank/tile_native_validator_link_only.cpp')
    $objectNames=@('validator.obj','anchor.obj');$firstIncludes=$null
    for($ordinal=1;$ordinal-le2;$ordinal++){
        $script:ordinal=$ordinal;$script:result.phase='pre-compile-repeat';Repeat-BuildInputs
        Same-Dir $sourceDir $sourceMark;Same-Dir $temp $tempMark
        Output-Roster $outRoot $outMark ($expected.ToArray());$null=Scratch-Observe $scratch $scratchMark
        if($ordinal-eq1){Need ($script:result.hashCalls-eq112 -and $script:result.hashBytes-eq210068650L) 'FIRST_PRE_DIRECT_REPEAT'}
        $script:result.phase='compile-direct'
        $tu=$script:project[$tuRoles[$ordinal-1]];$objectName=$objectNames[$ordinal-1];$objectPath=$outRoot+'\'+$objectName
        $argv=@('/nologo','/c','/TP','/std:c++20','/Zc:__cplusplus','/permissive-','/utf-8','/X','/W4','/WX','/EHsc','/MD','/O2','/GS','/sdl','/guard:cf','/showIncludes','/FC',
                ('/I'+$roots['vc-include']),('/I'+$roots['sdk-ucrt']),('/I'+$roots['sdk-shared']),('/I'+$roots['sdk-um']),('/I'+$roots['sdk-winrt']),('/Fo'+$objectPath),$tu.path)
        Need ($argv.Count-eq25 -and $script:directCount-eq($ordinal-1)) 'COMPILE_FIXED_ARGV'
        $script:result.compilerAttempted=$true
        $direct=Invoke-Fixed $cl $argv $scratch $fixedEnv 120000 2097152
        $script:result.compiler=$true;$script:result.compilerDirect=Direct-Receipt $direct
        Actor-DirectScalar 'COMPILE' $ordinal $script:result.compilerDirect
        Need ($direct.code-eq0 -and $script:directCount-eq$ordinal -and !$script:unknownDirect) 'COMPILER_RESULT'
        if($ordinal-eq1){
            Need ($script:result.compilerDirect.stdoutBytes-eq38578 -and
                  $script:result.compilerDirect.stdoutSha256-ceq'9c87c7d37ac6bc935de985137ffbb65e4cf6225321d278ccf0b34f0f344adbb0' -and
                  $script:result.compilerDirect.stderrBytes-eq0) 'CORE_PRIOR_INCLUDE_CAPTURE'
        }
        $script:result.phase='post-direct-repeat';Repeat-BuildInputs
        Same-Dir $sourceDir $sourceMark;Same-Dir $temp $tempMark
        $expected.Add($objectName);Output-Roster $outRoot $outMark ($expected.ToArray());$null=Scratch-Observe $scratch $scratchMark
        $script:result.phase='include-relation'
        $script:result.includeAliasCount=0;$script:result.includeAlias=$null;$script:result.includeRefusal=$null
        $stockIncludes=Observe-Includes $direct $sourceRoot $tu
        if($ordinal-eq1){
            Need ($script:result.includeRows-eq350 -and $script:result.projectEdges-eq3 -and $script:result.includeAliasCount-eq1 -and $stockIncludes.Count-eq273) 'CORE_PRIOR_INCLUDE_RELATION'
            Post-Headers $stockIncludes
            Need ($script:result.postHeaderRoles-eq268 -and $script:result.postHeaderBytes-eq14070045L -and
                  $script:result.postHeaderDigest-ceq'165790ef12a5180b518cdb55cccc69f7974f70a6f23e23263125f2f572cbeca0') 'CORE_PRIOR_POST_HEADER_RELATION'
            $firstIncludes=$stockIncludes
        }else{
            Need ($script:result.projectEdges-eq3 -and $script:result.includeAliasCount-eq1) 'ANCHOR_INCLUDE_RELATION'
            Exact-IncludeSet $firstIncludes $stockIncludes
        }
        $script:result.phase='object-metadata'
        $obj=Generated-Hold $objectName $objectPath 33554432L
        $raw=Generated-Raw $obj
        $script:defaultlibCandidate=$null;$script:defaultlibObject=$null
        try{
            $coff=Validator-Coff $raw ($ordinal-eq1)
        }catch{
            if($script:result.predicate-ceq'COFF_DEFAULTLIB' -and $null-ne$script:defaultlibCandidate){
                try{
                    Repeat-GeneratedOne $obj
                    $script:defaultlibCandidate['heldRepeat']=$true
                    $script:defaultlibCandidate['objectRole']=if($ordinal-eq1){'CORE'}else{'ANCHOR'}
                    $script:defaultlibCandidate['objectBytes']=$obj.mark[0]
                    $script:defaultlibCandidate['objectSha256']=$obj.sha
                    $script:defaultlibObject=$obj
                }catch{$script:defaultlibCandidate=$null;$script:defaultlibObject=$null}
                finally{$script:result['predicate']='COFF_DEFAULTLIB'}
            }
            throw
        }finally{[Array]::Clear($raw,0,$raw.Length)}
        Repeat-GeneratedOne $obj
        $compileRows.Add([ordered]@{ordinal=$ordinal;role=$tuRoles[$ordinal-1];direct=$script:result.compilerDirect;
            includeRows=$script:result.includeRows;projectEdges=$script:result.projectEdges;aliasCount=$script:result.includeAliasCount;
            alias=$script:result.includeAlias;stockIncludeRoles=$stockIncludes.Count;object=$objectName;
            bytes=$obj.mark[0];sha256=$obj.sha;coff=$coff})
        $script:result.compileRows=$compileRows.ToArray()
    }
    Need ($compileRows.Count-eq2 -and $script:outputs.Count-eq2 -and $script:directCount-eq2 -and !$script:unknownDirect) 'TWO_OBJECTS_HELD'
    $script:ordinal=3;$script:result.phase='pre-link-repeat';Repeat-BuildInputs
    Same-Dir $sourceDir $sourceMark;Same-Dir $temp $tempMark
    Output-Roster $outRoot $outMark ($expected.ToArray());$null=Scratch-Observe $scratch $scratchMark
    Need (([Diagnostics.FileVersionInfo]::GetVersionInfo($linkRole.path)).FileVersionRaw.ToString()-ceq'14.52.37032.0') 'LINK_TOOL_VERSION_REPEAT'
    $exeName='validator_link.exe';$mapName='validator_link.map'
    $exePath=$outRoot+'\'+$exeName;$mapPath=$outRoot+'\'+$mapName
    $argv=@('/NOLOGO','/MACHINE:X64','/WX','/INCREMENTAL:NO','/NODEFAULTLIB','/DYNAMICBASE','/HIGHENTROPYVA','/NXCOMPAT','/GUARD:CF',
           '/OPT:NOREF','/OPT:NOICF','/MANIFEST:EMBED',"/MANIFESTUAC:level='asInvoker' uiAccess='false'",'/SUBSYSTEM:CONSOLE','/VERBOSE:LIB',
           ('/MAP:'+$mapPath),('/OUT:'+$exePath),$script:outputs[0].path,$script:outputs[1].path)
    foreach($h in $libraries){$argv+=@($h.path)}
    Need ($argv.Count-eq25 -and $libraries.Count-eq6 -and $script:directCount-eq2 -and
          $argv[4]-ceq'/NODEFAULTLIB' -and ($libraryNames-join ',')-ceq'MSVCPRT,MSVCRT,VCRUNTIME,OLDNAMES,UCRT,KERNEL32_LIB') 'FIXED_LINK_ARGV'
    $script:result.phase='link-direct';$script:result.linkAttempted=$true
    $direct=Invoke-Fixed $linkRole.path $argv $scratch $fixedEnv 120000 8388608
    $script:result.linkDirect=Direct-Receipt $direct
    Actor-DirectScalar 'LINK' 3 $script:result.linkDirect
    Need ($direct.code-eq0 -and $direct.errBytes-eq0 -and $script:directCount-eq3 -and !$script:unknownDirect) 'LINK_RESULT'
    $script:result.link=$true
    $script:result.phase='post-link-repeat';Repeat-BuildInputs
    Same-Dir $sourceDir $sourceMark;Same-Dir $temp $tempMark
    $expected.Add($exeName);$expected.Add($mapName);Output-Roster $outRoot $outMark ($expected.ToArray());$null=Scratch-Observe $scratch $scratchMark
    $trace=Link-Trace $direct ($libraries.ToArray())
    Need ($trace.searched.Count-eq6 -and $trace.unknown-eq0) 'LINK_FIXED_SEARCH_TRACE'
    $typed=[Collections.Generic.List[string]]::new()
    foreach($member in $trace.selected){$typed.Add($member.role+':'+$member.member+':'+$member.symbol)}
    $script:result.linkTrace=[ordered]@{searched=$trace.searched.Count;observedPairs=$trace.selected.Count;
       pairSha256=(Sha ($script:utf8.GetBytes(($typed.ToArray()-join [string][char]10))));unknownLines=$trace.unknown;memberRelation='UNASSESSED'}
    $script:result.phase='image-metadata'
    $exe=Generated-Hold $exeName $exePath 16777216L;$raw=Generated-Raw $exe
    try{$pe=Validator-Pe $raw}finally{[Array]::Clear($raw,0,$raw.Length)}
    $script:result.pe=[ordered]@{bytes=$exe.mark[0];sha256=$exe.sha;coffMachine='AMD64';sections=$pe.sections;
        subsystem=$pe.subsystem;mitigations=$pe.mitigationBits;importRows=$pe.imports.rows;symbols=$pe.imports.symbols;
        delay=$pe.imports.delay;manifest=$pe.manifest;tls=$pe.tls;loadConfig=$pe.loadConfig;
        scope='TARGETED_PE_IMPORT_MANIFEST_ONLY'}
    $map=Generated-Hold $mapName $mapPath 8388608L;$raw=Generated-Raw $map
    try{$script:result.mapAnchors=Validator-Map $raw}finally{[Array]::Clear($raw,0,$raw.Length)}
    Repeat-Generated
    $allGenerated=[Collections.Generic.List[object]]::new();$rawTotal=0L
    foreach($h in $script:outputs){$allGenerated.Add([ordered]@{role=$h.name;bytes=$h.mark[0];sha256=$h.sha});$rawTotal+=$h.mark[0]}
    $script:result.generated=$allGenerated.ToArray()
    $exactHashBytes=735240275L+84420270L+7L*$script:outputs[0].mark[0]+5L*$script:outputs[1].mark[0]+2L*$exe.mark[0]+2L*$map.mark[0]
    Need ($script:outputs.Count-eq4 -and $script:generatedRawCalls-eq4 -and $script:generatedRawBytes-eq$rawTotal -and
          $script:result.hashCalls-eq2016 -and $script:result.hashBytes-eq$exactHashBytes -and $script:result.knownHashAuxClose -and $script:result.knownWireAuxClose) 'COMPLETE_LINK_HASH_ROSTER'
    $script:result.phase='known-close'
    for($i=$script:outputs.Count-1;$i-ge0;$i--){Close-One $script:outputs[$i] $false}
    for($i=$script:post.Count-1;$i-ge0;$i--){Close-One $script:post[$i] $false}
    for($i=$script:projectOrder.Count-1;$i-ge0;$i--){Close-One $script:projectOrder[$i] $false}
    for($i=$script:held.Count-1;$i-ge0;$i--){Close-One $script:held[$i] $true}
    Need (!$script:earlyCloseUnknown) 'EARLY_CLOSE_KNOWN'
    $script:result.knownClose=$true
    foreach($h in $script:outputs){After-Close $h $false}
    foreach($h in $script:post){After-Close $h $false;Access $h.path 'post-observed-header' $h.owner $h.acl}
    foreach($h in $script:projectOrder){After-Close $h $false}
    foreach($h in $script:held){After-Close $h $true}
    Observe-Roots;Same-Dir $sourceDir $sourceMark;Same-Dir $temp $tempMark
    Output-Roster $outRoot $outMark ($expected.ToArray());$null=Scratch-Observe $scratch $scratchMark
    $script:result.postClose=$true
    $rows=[Collections.Generic.List[object]]::new()
    foreach($h in $script:held){$rows.Add($h.row)}
    $script:result.rows=$rows.ToArray();$script:result.phase='complete';$script:result.state='COMPILE_LINK_ONLY_IMAGE_HELD'
}catch{
    if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED_LINK_ERROR'}
    $script:result.state='HOLD'
    try{
        $script:actorFailureClass=Actor-ExceptionClass $_.Exception
        $script:actorFailureInner=Actor-ExceptionClass $_.Exception.InnerException
    }catch{$script:actorFailureClass='DIAGNOSTIC_UNKNOWN';$script:actorFailureInner='DIAGNOSTIC_UNKNOWN'}
}finally{
    # Unknown direct retirement forbids any successor or explicit holder release.
    # Otherwise dispose only exact still-live own holders, never retry unknown close.
    if(!$script:unknownDirect){
        for($i=$script:outputs.Count-1;$i-ge0;$i--){if($null-ne$script:outputs[$i].stream -and !$script:outputs[$i].closeAttempted){try{Close-One $script:outputs[$i] $false}catch{}}}
        for($i=$script:post.Count-1;$i-ge0;$i--){if($null-ne$script:post[$i].stream -and !$script:post[$i].closeAttempted){try{Close-One $script:post[$i] $false}catch{}}}
        for($i=$script:projectOrder.Count-1;$i-ge0;$i--){if($null-ne$script:projectOrder[$i].stream -and !$script:projectOrder[$i].closeAttempted){try{Close-One $script:projectOrder[$i] $false}catch{}}}
        for($i=$script:held.Count-1;$i-ge0;$i--){if(!$script:held[$i].closeAttempted){try{Close-One $script:held[$i] $true}catch{}}}
    }
    if($script:result.predicate-ceq'COFF_DEFAULTLIB' -and !$script:unknownDirect -and
       $null-ne$script:defaultlibCandidate -and $null-ne$script:defaultlibObject){
        try{
            if(!$script:defaultlibObject.closeAttempted -or !$script:defaultlibObject.retired){throw 'fixed diagnostic object retirement'}
            After-Close $script:defaultlibObject $false
            $script:defaultlibCandidate['objectCloseKnown']=$true
            $script:defaultlibCandidate['objectPostClose']=$true
            $script:result['coffDefaultlibRefusal']=$script:defaultlibCandidate
        }catch{$script:result['coffDefaultlibRefusal']=$null}
        finally{$script:result['predicate']='COFF_DEFAULTLIB'}
    }
    $terminalStage='MODULE_RESTORE'
    try{
        if($modulePathChanged){$env:PSModulePath=$oldModulePath;$modulePathChanged=$false}
        $terminalStage='ACTOR_HOLD_RECEIPT'
        if($script:result.state-ceq'HOLD'){
            Actor-HoldScalar $terminalStage $script:actorFailureClass $script:actorFailureInner
        }
        $terminalStage='MANAGED_PRE_ENCODE'
        Need (!$script:unknownDirect -and $script:terminalManagedAdmitted) 'TERMINAL_MANAGED_ADMITTED'
        Terminal-ManagedRepeat
        $terminalStage='JSON_SERIALIZE'
        $terminalText=R7-TerminalEncode $script:result
        R7-TerminalNeed $script:R7TerminalClosed
        $terminalStage='MANAGED_POST_ENCODE'
        Terminal-ManagedRepeat
        Need ($script:terminalManagedHashCalls-eq6 -and $script:terminalManagedHashBytes-eq53771112L -and
              $script:terminalManagedHashKnown) 'TERMINAL_MANAGED_FINAL_ROSTER'
        $terminalStage='MANAGED_RETIRE'
        Terminal-ManagedRetire
        Need ($script:terminalManagedKnown -and $script:terminalManagedPost) 'TERMINAL_MANAGED_RETIRE'
        Terminal-ManagedScalar
        $terminalStage='JSON_WRITE'
        [Console]::WriteLine($terminalText)
        $script:terminalReady=$true
    }catch{
        $terminalClass='DIAGNOSTIC_UNKNOWN';$terminalInner='DIAGNOSTIC_UNKNOWN'
        try{$terminalClass=Actor-ExceptionClass $_.Exception;$terminalInner=Actor-ExceptionClass $_.Exception.InnerException}catch{}
        try{Actor-HoldScalar $terminalStage $terminalClass $terminalInner}catch{}
        $script:result.state='HOLD';$script:terminalReady=$false
    }finally{
        if(!$script:terminalManagedRetirementAttempted -and !$script:unknownDirect){Terminal-ManagedRetire}
        if(!$script:terminalReady){
            try{Terminal-ManagedScalar}catch{}
        }
        $terminalText=$null
    }
}
if($script:terminalReady -and $script:result.state-ceq'COMPILE_LINK_ONLY_IMAGE_HELD' -and $script:result.knownClose -and $script:result.postClose -and !$script:unknownDirect -and $script:terminalManagedKnown -and $script:terminalManagedPost -and $script:R7TerminalClosed){return 0}
return 78
