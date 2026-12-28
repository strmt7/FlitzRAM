# Original R7c fixed nine linker and library declarations, metadata-only.
# No compiler, linker, shell child, GPU, install, supplier-body export or rights authority.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_METADATA_ONLY'
$script:expectedParent='3d00c8e7bcb7472993b59a958261ab5a1efe54316b33c4577767810d1bcaa671'
$script:result=[ordered]@{
 state='HOLD';phase='admission';predicate='NONE';accessRole='NONE';deniedAccess=$null
 rows=@();knownClose=$false;postClose=$false;acquireUnknown=$false;closeUnknown=$false
 hashCalls=0;hashBytes=0L;chargedBytes=0L;toolCount=0;rootCount=0;auxKnownClose=$true;auxSlotEmpty=$true
 fileId='UNASSESSED';hardLinks='UNASSESSED';rights='UNASSESSED'
 compiler=$false;fxc=$false;link=$false;loader=$false;device=$false;fileWrites=$false
}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:aux=[pscustomobject]@{kind='NONE';value=$null;reserved=$false;known=$false;closeAttempted=$false}
$script:utf8=[Text.UTF8Encoding]::new($false,$true)
$script:rootProof=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
$script:roles=@(
 [pscustomobject]@{role='compiler-bin/link.exe';base='compiler-bin';leaf='link.exe';kind='PE_EXE'}
 [pscustomobject]@{role='sdk-um-x64/d3d12.lib';base='sdk-um-x64';leaf='d3d12.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='sdk-um-x64/dxgi.lib';base='sdk-um-x64';leaf='dxgi.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='sdk-um-x64/kernel32.lib';base='sdk-um-x64';leaf='kernel32.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='sdk-ucrt-x64/ucrt.lib';base='sdk-ucrt-x64';leaf='ucrt.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='vc-lib-x64/msvcrt.lib';base='vc-lib-x64';leaf='msvcrt.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='vc-lib-x64/vcruntime.lib';base='vc-lib-x64';leaf='vcruntime.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='vc-lib-x64/msvcprt.lib';base='vc-lib-x64';leaf='msvcprt.lib';kind='COFF_ARCHIVE'}
 [pscustomobject]@{role='vc-lib-x64/oldnames.lib';base='vc-lib-x64';leaf='oldnames.lib';kind='COFF_ARCHIVE'}
)
$script:roots=[ordered]@{
 'compiler-bin'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64'
 'sdk-um-x64'='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64'
 'sdk-ucrt-x64'='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\ucrt\x64'
 'vc-lib-x64'='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\lib\x64'
}
$script:ancestors=@(
 'C:\'
 'C:\Program Files'
 'C:\Program Files (x86)'
 'C:\Program Files (x86)\Windows Kits'
 'C:\Program Files\Microsoft Visual Studio'
 'C:\Program Files (x86)\Windows Kits\10'
 'C:\Program Files\Microsoft Visual Studio\18'
 'C:\Program Files (x86)\Windows Kits\10\Lib'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise'
 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC'
 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\ucrt'
 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools'
 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\ucrt\x64'
 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\lib'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\lib\x64'
 'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64'
)
function Need([bool]$ok,[string]$reason){
 if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7c linker-library metadata predicate')}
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
    Need ($a.ownerClass-cin@('SYSTEM','ADMINISTRATORS','TRUSTED_INSTALLER') -and $a.sha256-cmatch '\A[a-f0-9]{64}\z') 'OBSERVED_SDK_ROOT_ACL'
    $mark+=':'+$a.ownerClass+':'+$a.sha256
   }
   if($script:rootProof.ContainsKey($path)){Need ($script:rootProof[$path]-ceq$mark) 'DIRECTORY_REPEAT'}
   else{$script:rootProof.Add($path,$mark)}
 }
 Need ($script:roots.Count-eq4 -and $script:rootProof.Count-eq23) 'DIRECTORY_ROSTER'
 $script:result.rootCount=23
}
function Mark([string]$path,[string]$role){
 Need ($path.Length-le220 -and [IO.Path]::GetFullPath($path)-ceq$path) 'FIXED_FILE_PATH'
 $f=[IO.FileInfo]::new($path);$f.Refresh()
 Need ($f.Exists -and ([long]$f.Attributes-band 0x455640L)-eq0 -and $null-eq$f.LinkTarget -and
    [string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_FILE'
 $a=Stock-Access $f $role
 Need ($a.ownerClass-cin@('SYSTEM','ADMINISTRATORS','TRUSTED_INSTALLER') -and $a.sha256-cmatch '\A[a-f0-9]{64}\z') 'OBSERVED_SDK_FILE_ACL'
 return ,@([long]$f.Length,[long]$f.CreationTimeUtc.Ticks,[long]$f.LastWriteTimeUtc.Ticks,[long]$f.Attributes,$a.sha256,$a.ownerClass)
}
function Same($left,$right){
 $left.Count-eq6 -and $right.Count-eq6 -and ($left-join ':')-ceq($right-join ':')
}
function ReadAt($h,[long]$offset,[int]$count){
 Need ($h.known -and !$h.closeAttempted -and $null-ne$h.stream -and $offset-ge0 -and
    $count-ge1 -and $count-le64 -and $offset-le$h.stream.Length -and $count-le($h.stream.Length-$offset)) 'PE_EXTENT'
 $h.stream.Position=$offset;$b=[byte[]]::new($count);$h.stream.ReadExactly($b,0,$count)
 return ,$b
}
function PeDeclaration($h){
 Need ([BitConverter]::IsLittleEndian) 'PE_ENDIAN'
 $b=ReadAt $h 0 64
 Need ($b[0]-eq77 -and $b[1]-eq90) 'PE_MZ'
 $offset=[BitConverter]::ToUInt32($b,60)
 Need ($offset-ge64 -and $offset-le1048576 -and $offset-le($h.stream.Length-26)) 'PE_OFFSET'
 $p=ReadAt $h $offset 26
 # PE32+ fixed standard and Windows-specific fields occupy 24+88 bytes.
 # This declaration gate is not a loader, section, directory or signature parser.
 $optional=[BitConverter]::ToUInt16($p,20)
 Need ($optional-ge112 -and $optional-le($h.stream.Length-$offset-24)) 'PE_OPTIONAL_EXTENT'
 Need ($p[0]-eq80 -and $p[1]-eq69 -and $p[2]-eq0 -and $p[3]-eq0 -and
    [BitConverter]::ToUInt16($p,4)-eq0x8664 -and [BitConverter]::ToUInt16($p,24)-eq0x20b) 'AMD64_PE32_PLUS'
 $characteristics=[BitConverter]::ToUInt16($p,22)
 Need ($h.kind-ceq'PE_EXE' -and ($characteristics-band 2)-ne0 -and ($characteristics-band 0x2000)-eq0) 'PE_ROLE_KIND'
 return 'AMD64_PE32_PLUS'
}
# Only the fixed linker-system archive signature and the first two special
# member header extents are declared. No member body/symbol/import/loader proof.
function ArchiveMemberExtent($h,[long]$offset,[int]$minimum){
 $header=ReadAt $h $offset 60
 Need ([Convert]::ToHexString([byte[]]$header[0..15])-ceq'2F202020202020202020202020202020' -and
   $header[58]-eq96 -and $header[59]-eq10) 'ARCHIVE_LINKER_HEADER'
 for($i=48;$i-lt58;$i++){Need ($header[$i]-eq32 -or ($header[$i]-ge48 -and $header[$i]-le57)) 'ARCHIVE_SIZE_ASCII'}
 $sizeText=[Text.Encoding]::ASCII.GetString($header,48,10)
 Need ($sizeText-cmatch '\A[0-9]{1,10} *\z') 'ARCHIVE_SIZE_SYNTAX'
 $size=[long]0
 Need ([long]::TryParse($sizeText.TrimEnd([char]32),[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$size) -and
   $size-ge$minimum -and $size-le($h.stream.Length-$offset-60)) 'ARCHIVE_MEMBER_EXTENT'
 $next=$offset+60L+$size
 if(($next-band1L)-ne0){
  $pad=ReadAt $h $next 1
  Need ($pad[0]-eq10) 'ARCHIVE_PAD';$next++
 }
 return $next
}
function ArchiveDeclaration($h){
 Need ($h.kind-ceq'COFF_ARCHIVE' -and [Convert]::ToHexString((ReadAt $h 0 8))-ceq'213C617263683E0A') 'ARCHIVE_SIGNATURE'
 $next=ArchiveMemberExtent $h 8 4
 $after=ArchiveMemberExtent $h $next 8
 Need ($after-le($h.stream.Length-60)) 'ARCHIVE_FOLLOWING_HEADER_EXTENT'
 return 'COFF_ARCHIVE_LINKER_HEADER_PAIR'
}
function Declaration($h){
 if($h.kind-ceq'PE_EXE'){return (PeDeclaration $h)}
 Need ($h.kind-ceq'COFF_ARCHIVE') 'DECLARATION_ROLE'
 return (ArchiveDeclaration $h)
}
function VersionParts([string]$path){
 $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($path)
 $parts=@($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart)
 Need ($parts.Count-eq4) 'VERSION_SHAPE'
 foreach($n in $parts){Need ($n-is[int] -and $n-ge0 -and $n-le65535) 'VERSION_PART'}
 return ,$parts
}
function Hash-One($h){
 Need ($h.known -and !$h.closeAttempted -and $null-ne$h.stream -and
    !$h.stream.SafeFileHandle.IsClosed -and !$h.stream.SafeFileHandle.IsInvalid -and
    $h.mark[0]-gt0 -and $h.mark[0]-le67108864L -and $h.stream.Length-eq$h.mark[0] -and
    $script:result.hashCalls-lt18 -and $script:result.hashBytes-le(268435456L-$h.mark[0])) 'HASH_ROSTER'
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
 Need (!$script:result.acquireUnknown -and !$script:result.closeUnknown -and $script:roles.Count-eq9 -and
   $script:held.Count-lt9 -and [object]::ReferenceEquals($spec,$script:roles[$script:held.Count]) -and $script:roots.Contains($spec.base) -and
   $spec.role-ceq($spec.base+'/'+$spec.leaf) -and $spec.leaf-cmatch '\A[a-z0-9_]+\.(?:exe|lib)\z' -and
   (($spec.kind-ceq'PE_EXE' -and $spec.role-ceq'compiler-bin/link.exe') -or
    ($spec.kind-ceq'COFF_ARCHIVE' -and $spec.leaf.EndsWith('.lib',[StringComparison]::Ordinal)))) 'ACQUIRE_ROSTER'
 Root-Marks
 $path=$script:roots[$spec.base]+'\'+$spec.leaf
 $mark=Mark $path $spec.role
 Need ($mark[0]-gt0 -and $mark[0]-le67108864L -and
    $script:result.chargedBytes-le(134217728L-$mark[0])) 'FILE_EXTENT'
 $script:result.chargedBytes+=$mark[0]
 $h=[pscustomobject]@{path=$path;mark=$mark;role=$spec.role;kind=$spec.kind;stream=$null;known=$false;reserved=$true;closeAttempted=$false;retired=$false;sha256='';pe='';version=@()}
 $script:held.Add($h);$script:result.acquireUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 Need ($h.stream-is[IO.FileStream] -and $h.stream.CanRead -and $h.stream.CanSeek -and $h.stream.Length-eq$mark[0]) 'KNOWN_STREAM'
 foreach($other in $script:held){if(![object]::ReferenceEquals($other,$h)){Need (![object]::ReferenceEquals($other.stream,$h.stream)) 'STREAM_ALIAS'}}
 $h.known=$true;$h.reserved=$false;$script:result.acquireUnknown=$false
 $h.pe=Declaration $h
 if($h.kind-ceq'PE_EXE'){$h.version=VersionParts $path}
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
   $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'link-metadata-only' -and
   $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7c-native-link-metadata.yml@refs/heads/main' -and
   $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64') 'EVENT'
 Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
   [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
   [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
   $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and
   $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
   [string]::Equals($PSHOME,'C:\Program Files\PowerShell\7',[StringComparison]::OrdinalIgnoreCase)) 'IMAGE'
 $script:result.phase='fixed-linker-library-metadata'
 Root-Marks
 foreach($spec in $script:roles){Acquire $spec}
 Need ($script:held.Count-eq9 -and $script:result.hashCalls-eq9 -and
   $script:result.hashBytes-eq$script:result.chargedBytes) 'FULL_FIRST_ROSTER'
 $digests=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($h in $script:held){Need ($digests.Add($h.sha256)) 'DISTINCT_TOOL_BODIES'}
 foreach($h in $script:held){
  Root-Marks
  Need ((Same $h.mark (Mark $h.path $h.role)) -and (Hash-One $h)-ceq$h.sha256 -and
    (Same $h.mark (Mark $h.path $h.role)) -and
    (Declaration $h)-ceq$h.pe) 'EXACT_HELD_REPEAT'
  if($h.kind-ceq'PE_EXE'){Need (((VersionParts $h.path)-join '.')-ceq($h.version-join '.')) 'EXACT_LINK_VERSION_REPEAT'}
 }
 Need ($script:result.hashCalls-eq18 -and $script:result.hashBytes-eq(2L*$script:result.chargedBytes)) 'FULL_HASH_ROSTER'
 $script:result.phase='known-close'
 Retire-All
 Need $script:result.knownClose 'KNOWN_CLOSE'
 Root-Marks
 $rows=[Collections.Generic.List[object]]::new()
 foreach($h in $script:held){
  Need ($h.retired -and (Same $h.mark (Mark $h.path $h.role))) 'POSTCLOSE_MARK'
  $rows.Add([ordered]@{role=$h.role;bytes=$h.mark[0];sha256=$h.sha256;ownerClass=$h.mark[5];aclSha256=$h.mark[4];declaration=$h.pe;kind=$h.kind;fileVersion=$(if($h.kind-ceq'PE_EXE'){$h.version-join '.'}else{'NOT_APPLICABLE'});repeat=$true;retired=$true;signature='UNASSESSED';dependencyClosure='UNASSESSED'})
 }
 $script:result.rows=$rows.ToArray();$script:result.toolCount=9;$script:result.postClose=$true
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
