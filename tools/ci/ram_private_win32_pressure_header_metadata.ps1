# Original fixed four SDK26100 pressure-session direct headers, metadata-only.
# No compiler, pressure API, pressure notification handle, trust provider,
# signature cmdlet, module import, stock execution, loader, device, supplier-body export or rights authority.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_METADATA_ONLY'
$script:expectedParent='13712d9eb7c670c7bc3bf4675aefbecdb9ec25c96ffa319c7a7a2b7bf1da8603'
$script:result=[ordered]@{
 state='HOLD';phase='admission';predicate='NONE';accessRole='NONE';deniedAccess=$null
 rows=@();knownClose=$false;postClose=$false;acquireUnknown=$false;closeUnknown=$false
 hashCalls=0;hashBytes=0L;chargedBytes=0L;stockRoles=0;rootCount=0;auxKnownClose=$true;auxSlotEmpty=$true
 fileId='UNASSESSED';hardLinks='UNASSESSED';rights='UNASSESSED';signatureInternals='UNASSESSED';dependencyClosure='UNASSESSED';internalRuntimeActivity='UNASSESSED';trustNetwork='UNASSESSED'
 compiler=$false;fxc=$false;link=$false;loader=$false;device=$false;fileWrites=$false
 trustProvider=$false;signatureCmdlet=$false;moduleImport=$false;directNetwork=$false;stockExecution=$false;pressureApi=$false;pressureHandle=$false;osPressure=$false
}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:aux=[pscustomobject]@{kind='NONE';value=$null;reserved=$false;known=$false;closeAttempted=$false}
$script:utf8=[Text.UTF8Encoding]::new($false,$true)
$script:rootProof=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
$script:roles=@(
 [pscustomobject]@{role='sdk-um/windows.h';base='sdk-um';leaf='Windows.h';kind='HEADER';cap=7511L}
 [pscustomobject]@{role='sdk-um/memoryapi.h';base='sdk-um';leaf='memoryapi.h';kind='HEADER';cap=262144L}
 [pscustomobject]@{role='sdk-um/sysinfoapi.h';base='sdk-um';leaf='sysinfoapi.h';kind='HEADER';cap=262144L}
 [pscustomobject]@{role='sdk-um/handleapi.h';base='sdk-um';leaf='handleapi.h';kind='HEADER';cap=262144L}
)
$script:roots=[ordered]@{
 'sdk-um'='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um'
}
# Exact parent-first fixed ancestors only; no supplier-derived or name search.
$script:ancestors=@(
 'C:\'
 'C:\Program Files (x86)'
 'C:\Program Files (x86)\Windows Kits'
 'C:\Program Files (x86)\Windows Kits\10'
 'C:\Program Files (x86)\Windows Kits\10\Include'
 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um'
)
$script:rootAcl='52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767'
$script:fileAcl='240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'
function Need([bool]$ok,[string]$reason){
 if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed pressure-session direct header metadata predicate')}
}
# Retain each explicit returned managed auxiliary until a known Dispose.
# First uncertain acquisition/retirement stops all later side effects.
function Aux-Reserve([string]$kind){
 Need ($kind-cin@('CURRENT_IDENTITY','STOCK_HASH') -and !$script:result.acquireUnknown -and !$script:result.closeUnknown -and
   $script:aux.kind-ceq'NONE' -and !$script:aux.reserved -and !$script:aux.known -and !$script:aux.closeAttempted -and $null-eq$script:aux.value) 'AUX_STATE'
 $script:aux.kind=$kind;$script:aux.reserved=$true;$script:result.acquireUnknown=$true
 $script:result.auxKnownClose=$false;$script:result.auxSlotEmpty=$false
}
function Aux-Admit([string]$kind,[type]$type){
 Need ($script:aux.kind-ceq$kind -and $script:aux.reserved -and !$script:aux.known -and
   $null-ne$script:aux.value -and $type.IsInstanceOfType($script:aux.value)) 'AUX_OWNER'
 $script:aux.known=$true;$script:aux.reserved=$false;$script:result.acquireUnknown=$false
}
function Aux-Retire([string]$kind){
 if($script:result.acquireUnknown -or $script:result.closeUnknown){return $false}
 if($script:aux.kind-cne$kind -or $script:aux.reserved -or !$script:aux.known -or
   $script:aux.closeAttempted -or $null-eq$script:aux.value){$script:result.closeUnknown=$true;return $false}
 $script:aux.closeAttempted=$true
 try{$script:aux.value.Dispose()}catch{$script:result.closeUnknown=$true;return $false}
 $script:aux.value=$null;$script:aux.kind='NONE';$script:aux.known=$false;$script:aux.closeAttempted=$false
 $script:result.auxKnownClose=$true;$script:result.auxSlotEmpty=$true
 return $true
}
function OwnerClass([string]$sid){
 if($sid-ceq'S-1-5-18'){return 'SYSTEM'}
 if($sid-ceq'S-1-5-32-544'){return 'ADMINISTRATORS'}
 if($sid-ceq'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'){return 'TRUSTED_INSTALLER'}
 return 'OTHER'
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
                Aux-Reserve 'CURRENT_IDENTITY'
                $identityClosed=$false
                try{
                    $script:aux.value=[Security.Principal.WindowsIdentity]::GetCurrent()
                    Aux-Admit 'CURRENT_IDENTITY' ([Security.Principal.WindowsIdentity])
                    $current=$script:aux.value
                    $isCurrent=$null -ne $current.User -and $sid -ceq $current.User.Value
                }finally{$identityClosed=Aux-Retire 'CURRENT_IDENTITY'}
                Need $identityClosed 'IDENTITY_CLOSE'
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
    return ,([ordered]@{ownerClass=(OwnerClass $owner);sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sddl))).ToLowerInvariant()})
}

function Root-Marks {
 foreach($path in $script:ancestors){
   Need ($path.Length-le220 -and [IO.Path]::GetFullPath($path)-ceq$path) 'FIXED_DIRECTORY'
   $d=[IO.DirectoryInfo]::new($path);$d.Refresh()
   Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0 -and $null-eq$d.LinkTarget -and
       [string]::Equals($d.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_DIRECTORY'
   [string]$mark=($d.CreationTimeUtc.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)+':'+([long]$d.Attributes).ToString([Globalization.CultureInfo]::InvariantCulture))
   $rootRole='NONE'
   foreach($entry in $script:roots.GetEnumerator()){
    if($path-ceq$entry.Value){Need ($rootRole-ceq'NONE') 'ROOT_ALIAS';$rootRole=[string]$entry.Key}
   }
   if($rootRole-cne'NONE'){
    $a=Stock-Access $d $rootRole
    Need ($a.ownerClass-ceq'SYSTEM' -and $a.sha256-ceq$script:rootAcl) 'EXACT_SDK_ROOT_ACL'
    $mark+=':'+$a.ownerClass+':'+$a.sha256
   }
   if($script:rootProof.ContainsKey($path)){Need ($script:rootProof[$path]-ceq$mark) 'DIRECTORY_REPEAT'}
   else{$script:rootProof.Add($path,$mark)}
 }
 Need ($script:roots.Count-eq1 -and $script:rootProof.Count-eq7) 'DIRECTORY_ROSTER'
 $script:result.rootCount=7
}
function Mark([string]$path,[string]$role){
 Need ($path.Length-le220 -and [IO.Path]::GetFullPath($path)-ceq$path) 'FIXED_FILE_PATH'
 $f=[IO.FileInfo]::new($path);$f.Refresh()
 Need ($f.Exists -and ([long]$f.Attributes-band 0x455640L)-eq0 -and $null-eq$f.LinkTarget -and
    [string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_FILE'
 $a=Stock-Access $f $role
 Need ($a.ownerClass-ceq'SYSTEM' -and $a.sha256-ceq$script:fileAcl) 'EXACT_SDK_FILE_ACL'
 return ,@([long]$f.Length,[long]$f.CreationTimeUtc.Ticks,[long]$f.LastWriteTimeUtc.Ticks,[long]$f.Attributes,$a.sha256,$a.ownerClass)
}
function Same($left,$right){
 $left.Count-eq6 -and $right.Count-eq6 -and ($left-join ':')-ceq($right-join ':')
}
function Hash-One($h){
 Need ($h.known -and !$h.closeAttempted -and $null-ne$h.stream -and
    !$h.stream.SafeFileHandle.IsClosed -and !$h.stream.SafeFileHandle.IsInvalid -and
    $h.mark[0]-gt0 -and $h.cap-is[long] -and $h.mark[0]-le$h.cap -and $h.stream.Length-eq$h.mark[0] -and
    $script:result.hashCalls-lt8 -and $script:result.hashBytes-le(1587886L-$h.mark[0])) 'HASH_ROSTER'
 $script:result.hashCalls++;$script:result.hashBytes+=$h.mark[0]
 $buffer=[byte[]]::new(65536);$auxClosed=$false
 Aux-Reserve 'STOCK_HASH'
 try{
  $script:aux.value=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  Aux-Admit 'STOCK_HASH' ([Security.Cryptography.IncrementalHash])
  $hash=$script:aux.value
  $h.stream.Position=0;$left=[long]$h.mark[0]
  while($left-gt0){
   $take=[int][Math]::Min($left,$buffer.Length)
   $h.stream.ReadExactly($buffer,0,$take);$hash.AppendData($buffer,0,$take);$left-=$take
  }
  Need ($h.stream.Position-eq$h.mark[0] -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$h.mark[0]) 'EXACT_EOF'
  $digest=[Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
 }finally{
  [Array]::Clear($buffer,0,$buffer.Length)
  $auxClosed=Aux-Retire 'STOCK_HASH'
 }
 Need ($auxClosed -and !$script:result.closeUnknown -and $digest-cmatch '\A[a-f0-9]{64}\z') 'HASH_RETIRE'
 return $digest
}
function Acquire($spec){
 Need (!$script:result.acquireUnknown -and !$script:result.closeUnknown -and $script:roles.Count-eq4 -and
   $script:held.Count-lt4 -and [object]::ReferenceEquals($spec,$script:roles[$script:held.Count]) -and $script:roots.Contains($spec.base) -and
   $spec.base-ceq'sdk-um' -and $spec.kind-ceq'HEADER' -and $spec.cap-is[long] -and
   (($spec.role-ceq'sdk-um/windows.h' -and $spec.leaf-ceq'Windows.h' -and $spec.cap-eq7511L) -or
    ($spec.role-ceq'sdk-um/memoryapi.h' -and $spec.leaf-ceq'memoryapi.h' -and $spec.cap-eq262144L) -or
    ($spec.role-ceq'sdk-um/sysinfoapi.h' -and $spec.leaf-ceq'sysinfoapi.h' -and $spec.cap-eq262144L) -or
    ($spec.role-ceq'sdk-um/handleapi.h' -and $spec.leaf-ceq'handleapi.h' -and $spec.cap-eq262144L))) 'ACQUIRE_ROSTER'
 Root-Marks
 $path=$script:roots[$spec.base]+'\'+$spec.leaf
 $mark=Mark $path $spec.role
 Need ($mark[0]-gt0 -and $mark[0]-le$spec.cap -and
    ($spec.role-cne'sdk-um/windows.h' -or $mark[0]-eq7511L) -and
    $script:result.chargedBytes-le(793943L-$mark[0])) 'FILE_EXTENT'
 $script:result.chargedBytes+=$mark[0]
 $h=[pscustomobject]@{path=$path;mark=$mark;role=$spec.role;kind=$spec.kind;cap=$spec.cap;stream=$null;known=$false;reserved=$true;closeAttempted=$false;retired=$false;sha256=''}
 $script:held.Add($h);$script:result.acquireUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 Need ($h.stream-is[IO.FileStream] -and $h.stream.CanRead -and $h.stream.CanSeek -and $h.stream.Length-eq$mark[0]) 'KNOWN_STREAM'
 foreach($other in $script:held){if(![object]::ReferenceEquals($other,$h)){Need (![object]::ReferenceEquals($other.stream,$h.stream)) 'STREAM_ALIAS'}}
 $h.known=$true;$h.reserved=$false;$script:result.acquireUnknown=$false
 $h.sha256=Hash-One $h
 if($h.role-ceq'sdk-um/windows.h'){
  Need ($h.sha256-ceq'b337d661d03a4abefb7b86a2742ce1ad5d19b57cd8b858bd13e7bbcc1dbeeaaa') 'KNOWN_WINDOWS_HEADER'
 }
 Need (Same $h.mark (Mark $h.path $h.role)) 'FIRST_MARK_REPEAT'
}
function Retire-All {
 # Once any acquisition or auxiliary/stream close is unknown, retain all slots.
 # No further close, retry, successor or postclose observation is authorized.
 if($script:result.acquireUnknown -or $script:result.closeUnknown){
  $script:result.knownClose=$false
  return
 }
 for($i=$script:held.Count-1;$i-ge0;--$i){
  $h=$script:held[$i]
  if($h.reserved -or !$h.known -or ($h.closeAttempted -and !$h.retired)){
   $script:result.closeUnknown=$true
   $script:result.knownClose=$false
   return
  }
  if(!$h.closeAttempted){
   $h.closeAttempted=$true
   try{$h.stream.Dispose();$h.retired=$true}catch{
    $script:result.closeUnknown=$true
    $script:result.knownClose=$false
    return
   }
  }
 }
 $script:result.knownClose=$true
}
try{
 Need ($script:authority-ceq'ADMITTED_METADATA_ONLY' -and $script:expectedParent-cmatch '\A[a-f0-9]{64}\z' -and
   $script:expectedParent-cne('0'*64)) 'AUTHORITY_UNADMITTED'
 Need ($env:GITHUB_REPOSITORY-ceq'strmt7/FlitzRAM' -and $env:GITHUB_REF-ceq'refs/heads/main' -and
   $env:GITHUB_ACTIONS-ceq'true' -and $env:GITHUB_EVENT_NAME-ceq'push' -and
   $env:GITHUB_ACTOR-ceq'strmt7' -and $env:GITHUB_TRIGGERING_ACTOR-ceq'strmt7' -and
   $env:GITHUB_RUN_ATTEMPT-ceq'1' -and $env:REPOSITORY_PRIVATE-ceq'false' -and
   $env:FLITZ_EXPECTED_PARENT-ceq$script:expectedParent -and $env:FLITZ_EVENT_BEFORE-ceq$script:expectedParent -and
   $env:FLITZ_EVENT_CREATED-ceq'false' -and $env:FLITZ_EVENT_DELETED-ceq'false' -and $env:FLITZ_EVENT_FORCED-ceq'false' -and
   $env:FLITZ_EVENT_HEAD_COMMIT-ceq$env:GITHUB_SHA -and $env:FLITZ_EVENT_FIRST-ceq$env:GITHUB_SHA -and
   $env:FLITZ_EVENT_SECOND_NULL-ceq'true' -and $env:GITHUB_SHA-cmatch '\A[a-f0-9]{64}\z' -and
   $env:GITHUB_SHA-cne$script:expectedParent -and $env:FLITZ_EXPECTED_HEAD-ceq$env:GITHUB_SHA -and
   $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'pressure-header-metadata-only' -and
   $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-private-win32-pressure-header-metadata.yml@refs/heads/main' -and
   $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64') 'EVENT'
 Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
   [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
   [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
   $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and
   $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
   [string]::Equals($PSHOME,'C:\Program Files\PowerShell\7',[StringComparison]::OrdinalIgnoreCase)) 'IMAGE'
 $script:result.phase='fixed-pressure-header-metadata'
 Need ($script:roles.Count-eq4 -and $script:roots.Count-eq1 -and $script:ancestors.Count-eq7 -and
   ($script:roles[0].cap+$script:roles[1].cap+$script:roles[2].cap+$script:roles[3].cap)-eq793943L) 'FIXED_ROLE_CAPS'
 Root-Marks
 foreach($spec in $script:roles){Acquire $spec}
 Need ($script:held.Count-eq4 -and $script:result.hashCalls-eq4 -and
   $script:result.hashBytes-eq$script:result.chargedBytes) 'FULL_FIRST_ROSTER'
 $digests=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($h in $script:held){Need ($digests.Add($h.sha256)) 'DISTINCT_STOCK_BODIES'}
 foreach($h in $script:held){
  Root-Marks
  Need ((Same $h.mark (Mark $h.path $h.role)) -and (Hash-One $h)-ceq$h.sha256 -and
    (Same $h.mark (Mark $h.path $h.role))) 'EXACT_HELD_REPEAT'
 }
 Need ($script:result.hashCalls-eq8 -and $script:result.hashBytes-eq(2L*$script:result.chargedBytes)) 'FULL_HASH_ROSTER'
 $script:result.phase='known-close'
 Retire-All
 Need $script:result.knownClose 'KNOWN_CLOSE'
 Root-Marks
 $rows=[Collections.Generic.List[object]]::new()
 foreach($h in $script:held){
  Need ($h.retired -and (Same $h.mark (Mark $h.path $h.role))) 'POSTCLOSE_MARK'
  $rows.Add([ordered]@{role=$h.role;bytes=$h.mark[0];sha256=$h.sha256;ownerClass=$h.mark[5];aclSha256=$h.mark[4];declaration='HEADER_HASH_ONLY';kind='HEADER';fileVersion='NOT_APPLICABLE';repeat=$true;retired=$true;signature='UNASSESSED';dependencyClosure='UNASSESSED'})
 }
 $script:result.rows=$rows.ToArray();$script:result.stockRoles=4;$script:result.postClose=$true
 $script:result.state='METADATA_ONLY_PASS';$script:result.phase='complete'
}catch{
 if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED'}
 $script:result.state='HOLD'
}finally{
 if(!$script:result.knownClose){Retire-All}
 [Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$script:result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
}
if($script:result.state-ceq'METADATA_ONLY_PASS' -and $script:result.knownClose -and $script:result.postClose -and $script:result.auxKnownClose -and $script:result.auxSlotEmpty){return 0}
return 78
