# Original R7c fixed two Windows SDK headers, metadata-only.
# No compiler, shell child, GPU, install, supplier-body export or rights authority.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_METADATA_ONLY'
$script:expectedParent='154edab6d4cdb09d34c3c5099f051ed2ba0f82d573c392f6ffb5f03659383b9f'
$script:result=[ordered]@{
 state='HOLD';phase='admission';predicate='NONE';accessRole='NONE';deniedAccess=$null
 rows=@();knownClose=$false;postClose=$false;acquireUnknown=$false;closeUnknown=$false
 hashCalls=0;hashBytes=0L;chargedBytes=0L;headerCount=0;rootCount=0
 fileId='UNASSESSED';hardLinks='UNASSESSED';rights='UNASSESSED'
 compiler=$false;fxc=$false;link=$false;loader=$false;device=$false;fileWrites=$false
}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:utf8=[Text.UTF8Encoding]::new($false,$true)
$script:rootProof=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
$script:roles=@(
 [pscustomobject]@{role='sdk-um/d3d12.h';root='um';leaf='d3d12.h'}
 [pscustomobject]@{role='sdk-shared/dxgi1_4.h';root='shared';leaf='dxgi1_4.h'}
)
$script:base='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$script:ancestors=@(
 'C:\'
 'C:\Program Files (x86)'
 'C:\Program Files (x86)\Windows Kits'
 'C:\Program Files (x86)\Windows Kits\10'
 'C:\Program Files (x86)\Windows Kits\10\Include'
 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
)
$script:rootAcl='52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767'
$script:fileAcl='240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'
function Need([bool]$ok,[string]$reason){
 if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7c header metadata predicate')}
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

function Root-Marks {
 foreach($root in @('um','shared')){
  foreach($path in ($script:ancestors+@($script:base+'\'+$root))){
   Need ($path.Length-le220 -and [IO.Path]::GetFullPath($path)-ceq$path) 'FIXED_DIRECTORY'
   $d=[IO.DirectoryInfo]::new($path);$d.Refresh()
   Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0 -and $null-eq$d.LinkTarget -and
       [string]::Equals($d.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_DIRECTORY'
   [string]$mark=($d.CreationTimeUtc.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)+':'+([long]$d.Attributes).ToString([Globalization.CultureInfo]::InvariantCulture))
   if($path-ceq($script:base+'\'+$root)){
    $a=Stock-Access $d ('sdk-'+$root)
    Need ($a.owner-ceq'S-1-5-18' -and $a.sha256-ceq$script:rootAcl) 'EXACT_SDK_ROOT_ACL'
    $mark+=':'+$a.sha256
   }
   if($script:rootProof.ContainsKey($path)){Need ($script:rootProof[$path]-ceq$mark) 'DIRECTORY_REPEAT'}
   else{$script:rootProof.Add($path,$mark)}
  }
 }
 Need ($script:rootProof.Count-eq8) 'DIRECTORY_ROSTER'
 $script:result.rootCount=8
}
function Mark([string]$path,[string]$role){
 Need ($path.Length-le220 -and [IO.Path]::GetFullPath($path)-ceq$path) 'FIXED_FILE_PATH'
 $f=[IO.FileInfo]::new($path);$f.Refresh()
 Need ($f.Exists -and ([long]$f.Attributes-band 0x455640L)-eq0 -and $null-eq$f.LinkTarget -and
    [string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_FILE'
 $a=Stock-Access $f $role
 Need ($a.owner-ceq'S-1-5-18' -and $a.sha256-ceq$script:fileAcl) 'EXACT_SDK_FILE_ACL'
 return ,@([long]$f.Length,[long]$f.CreationTimeUtc.Ticks,[long]$f.LastWriteTimeUtc.Ticks,[long]$f.Attributes,$a.sha256)
}
function Same($left,$right){
 $left.Count-eq5 -and $right.Count-eq5 -and ($left-join ':')-ceq($right-join ':')
}
function Hash-One($h){
 Need ($h.known -and !$h.closeAttempted -and $null-ne$h.stream -and
    !$h.stream.SafeFileHandle.IsClosed -and !$h.stream.SafeFileHandle.IsInvalid -and
    $h.mark[0]-gt0 -and $h.mark[0]-le4194304L -and $h.stream.Length-eq$h.mark[0] -and
    $script:result.hashCalls-lt4 -and $script:result.hashBytes-le(16777216L-$h.mark[0])) 'HASH_ROSTER'
 $script:result.hashCalls++;$script:result.hashBytes+=$h.mark[0]
 $buffer=[byte[]]::new(65536);$hash=$null;$auxUnknown=$true
 try{
  $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  Need ($null-ne$hash) 'HASH_CREATE'
  $auxUnknown=$false
  $h.stream.Position=0;$left=[long]$h.mark[0]
  while($left-gt0){
   $take=[int][Math]::Min($left,$buffer.Length)
   $h.stream.ReadExactly($buffer,0,$take);$hash.AppendData($buffer,0,$take);$left-=$take
  }
  Need ($h.stream.Position-eq$h.mark[0] -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$h.mark[0]) 'EXACT_EOF'
  $digest=[Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
 }finally{
  [Array]::Clear($buffer,0,$buffer.Length)
  if($null-ne$hash){try{$hash.Dispose()}catch{$auxUnknown=$true}}
  if($auxUnknown){$script:result.closeUnknown=$true}
 }
 Need (!$script:result.closeUnknown -and $digest-cmatch '\A[a-f0-9]{64}\z') 'HASH_RETIRE'
 return $digest
}
function Acquire($spec){
 Need (!$script:result.acquireUnknown -and !$script:result.closeUnknown -and $script:held.Count-lt2 -and
   $spec.role-cin@('sdk-um/d3d12.h','sdk-shared/dxgi1_4.h')) 'ACQUIRE_ROSTER'
 Root-Marks
 $path=$script:base+'\'+$spec.root+'\'+$spec.leaf
 $mark=Mark $path $spec.role
 Need ($mark[0]-gt0 -and $mark[0]-le4194304L -and
    $script:result.chargedBytes-le(8388608L-$mark[0])) 'FILE_EXTENT'
 $script:result.chargedBytes+=$mark[0]
 $h=[pscustomobject]@{path=$path;mark=$mark;role=$spec.role;stream=$null;known=$false;reserved=$true;closeAttempted=$false;retired=$false;sha256=''}
 $script:held.Add($h);$script:result.acquireUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 Need ($null-ne$h.stream -and $h.stream.CanRead -and $h.stream.CanSeek) 'KNOWN_STREAM'
 $h.known=$true;$h.reserved=$false;$script:result.acquireUnknown=$false
 $h.sha256=Hash-One $h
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
   $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'headers-only' -and
   $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7c-native-stock-headers.yml@refs/heads/main' -and
   $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64') 'EVENT'
 Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
   [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
   [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
   $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and
   $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
   [string]::Equals($PSHOME,'C:\Program Files\PowerShell\7',[StringComparison]::OrdinalIgnoreCase)) 'IMAGE'
 $script:result.phase='fixed-headers'
 Root-Marks
 foreach($spec in $script:roles){Acquire $spec}
 Need ($script:held.Count-eq2 -and $script:result.hashCalls-eq2 -and
   $script:result.hashBytes-eq$script:result.chargedBytes -and
   $script:held[0].sha256-cne$script:held[1].sha256) 'DISTINCT_HEADER_BODIES'
 foreach($h in $script:held){
  Root-Marks
  Need ((Same $h.mark (Mark $h.path $h.role)) -and (Hash-One $h)-ceq$h.sha256 -and
    (Same $h.mark (Mark $h.path $h.role))) 'EXACT_HELD_REPEAT'
 }
 Need ($script:result.hashCalls-eq4 -and $script:result.hashBytes-eq(2L*$script:result.chargedBytes)) 'FULL_HASH_ROSTER'
 $script:result.phase='known-close'
 Retire-All
 Need $script:result.knownClose 'KNOWN_CLOSE'
 Root-Marks
 $rows=[Collections.Generic.List[object]]::new()
 foreach($h in $script:held){
  Need ($h.retired -and (Same $h.mark (Mark $h.path $h.role))) 'POSTCLOSE_MARK'
  $rows.Add([ordered]@{role=$h.role;bytes=$h.mark[0];sha256=$h.sha256;owner='SYSTEM';aclSha256=$h.mark[4];repeat=$true;retired=$true})
 }
 $script:result.rows=$rows.ToArray();$script:result.headerCount=2;$script:result.postClose=$true
 $script:result.state='METADATA_ONLY_PASS';$script:result.phase='complete'
}catch{
 if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED'}
 $script:result.state='HOLD'
}finally{
 if(!$script:result.knownClose){Retire-All}
 [Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$script:result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
}
if($script:result.state-ceq'METADATA_ONLY_PASS' -and $script:result.knownClose -and $script:result.postClose){return 0}
return 78
