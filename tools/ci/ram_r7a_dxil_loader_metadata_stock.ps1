# Original R7a N0 fixed stock provider export/nominal import metadata only.
# Source-transport N0 module and synthetic fixture functions before this actor.
# No compiler, linker, native loader, target/device, install, supplier copy,
# redistribution, full loader validation or rights claim.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_N0'
$script:expectedParent='51bed0504c9c315274ac0863d703537ef278742f4b82e7bfbb0601cc6c3c9bc0'
$script:result=[ordered]@{phase='admission';predicate='NONE';accessRole='NONE';deniedAccess=$null;
 hashCalls=0;hashBytes=0L;knownHashAuxClose=$false}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:psRoot='C:\Program Files\PowerShell\7'
$script:held=[Collections.Generic.List[object]]::new()
$script:paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:rootProof=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
$script:openUnknown=$false;$script:knownClose=$false;$script:postClose=$false
$script:rawClearKnown=$false;$script:rawCalls=0;$script:rawBytes=0L
$script:purePass=$false;$script:exportRows=[Collections.Generic.List[object]]::new()
$script:getSig=$null;$moduleChanged=$false;$moduleKnown=$false;$oldModulePath=$env:PSModulePath
$script:processMetadataKnown=$false
$script:certCalls=0;$script:certKnown=0;$script:certAuxKnown=$false
function Need([bool]$ok,[string]$reason){
 if(!$ok){if($script:result.predicate-ceq'NONE'){$script:result.predicate=$reason};throw [InvalidOperationException]::new('fixed R7a N0 stock predicate')}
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
          $script:result.hashCalls-lt50 -and $script:result.hashBytes-le(238363220L-$bytes)) 'EXACT_HELD_EXTENT'
    $script:result.hashCalls++;$script:result.hashBytes+=$bytes
    $buffer=$null;$hash=$null;$script:result.knownHashAuxClose=$false
    try{
        $s.Position=0;$buffer=[byte[]]::new(65536)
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
        try{if($null-ne$buffer){[Array]::Clear($buffer,0,$buffer.Length);$cleared=$true}}catch{}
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

$fixed=@(
    @('engine/pwsh.exe','engine','pwsh.exe',301344L,'d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/System.Management.Automation.dll','engine','System.Management.Automation.dll',19674936L,'f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1','engine','Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1',15415L,'fcf6ceab40a322289e03dbbf5ec67b66f0d1e28b3fa36c17d24aba58cf0fb1e0','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('engine/Microsoft.PowerShell.Security.dll','engine','Microsoft.PowerShell.Security.dll',345888L,'d74f408d35e40acbecdd44901ec9cf203ad7ecfc8bf11d4fbf8918a7f08f1651','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/Modules/Microsoft.PowerShell.Security/Security.types.ps1xml','engine','Modules\Microsoft.PowerShell.Security\Security.types.ps1xml',20149L,'0f6fbb5936c00f2dd5a572158c8bc6984037ad0b88d11a342dbf9156e7c0f871','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','',''),
    @('sdk-bin/dxc.exe','sdk-bin','dxc.exe',278440L,'073a5d88b2643622905677ef463d1ca3d4dcc7ae4a8295431d36377a57e599d8','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','1.9.2602.17','0ba22e4765f7a160178ec90535c37f024916fbce0d9da63118d69662b5fed7eb'),
    @('sdk-bin/dxcompiler.dll','sdk-bin','dxcompiler.dll',14261232L,'495033935c058fc6d318ac257afdfa910795bf41b7e5ba905a0e7191dc8bd4fa','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','1.9.2602.17','f2540c63525e9566ffbbe630b860674a115ce2ce14dd8399ed53c376c920912f'),
    @('sdk-bin/dxil.dll','sdk-bin','dxil.dll',1503656L,'db108ffef7bcecb984bdccf2b4725719d65b2ce7f1ebc40019dbe6c5a7016e09','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','1.9.2602.17','0ba22e4765f7a160178ec90535c37f024916fbce0d9da63118d69662b5fed7eb'),
    @('system32/kernel32.dll','system32','kernel32.dll',857856L,'ea6ea7ae7fc4c8231e8703a20c669381ef0573122d28cda85fed8ba9d739313b','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.33822 (WinBuild.160101.0800)',''),
    @('system32/ole32.dll','system32','ole32.dll',1708056L,'7c04e298bf478b5081d2d4305f933c9b7006e778a83a91ba80f757d4b62ecf7d','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.6725 (WinBuild.160101.0800)',''),
    @('system32/oleaut32.dll','system32','oleaut32.dll',911968L,'30d217947638f7a574e27327748a07b0bb6b4bd9c3eb11112daaf8fa7ac97ebc','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.34029 (WinBuild.160101.0800)',''),
    @('system32/advapi32.dll','system32','advapi32.dll',766072L,'a6ca21a4a4eebe07cc74dddcc0c9b1373c3947cac4cc22b8ac1eadd54463f014','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.3624 (WinBuild.160101.0800)','')
)
$runtime=@(
 @('system32/vcruntime140.dll','system32','vcruntime140.dll',8388608L),
 @('system32/vcruntime140_1.dll','system32','vcruntime140_1.dll',8388608L),
 @('system32/msvcp140.dll','system32','msvcp140.dll',8388608L),
 @('system32/ucrtbase.dll','system32','ucrtbase.dll',8388608L)
)
$roots=[ordered]@{
 engine=$script:psRoot
 'sdk-bin'='C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
 system32='C:\Windows\System32'
}
function Observe-Roots {
 $exact=@{
  'sdk-bin'=@('S-1-5-18','52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767')
  'system32'=@('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','76df4d7bffd291b13d653fdda9ec51e51b101b1e2964d023f2f2ce023557724b')
 }
 foreach($name in @('engine','sdk-bin','system32')){
  $path=$roots[$name];Chain ([IO.Path]::Combine($path,'closed-role'))
  $d=[IO.DirectoryInfo]::new($path);$a=Stock-Access $d $name;$d.Refresh()
  if($exact.ContainsKey($name)){
   Need ($a.owner-ceq$exact[$name][0] -and $a.sha256-ceq$exact[$name][1]) 'EXACT_STOCK_ROOT'
  }
  $row=@($d.CreationTimeUtc.Ticks,[long]$d.Attributes,$a.owner,$a.sha256)-join ':'
  if($script:rootProof.ContainsKey($name)){Need ($script:rootProof[$name]-ceq$row) 'STOCK_ROOT_REPEAT'}
  else{$script:rootProof.Add($name,$row)}
 }
 Need ($script:rootProof.Count-eq3) 'ROOT_ROSTER'
}
function Observe-Engine {
 $proc=$null;$known=$false;$script:processMetadataKnown=$false
 try{
  $proc=[Diagnostics.Process]::GetCurrentProcess()
  Need ($proc.Id-eq$PID -and [string]::Equals($proc.MainModule.FileName,[IO.Path]::Combine($script:psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_ENGINE_PATH'
 }finally{try{if($null-ne$proc){$proc.Dispose();$known=$true}}catch{};$script:processMetadataKnown=$known}
 Need ($script:processMetadataKnown -and [string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,
  [IO.Path]::Combine($script:psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_ENGINE_METADATA'
}
function Fixed-Version($h){
 if($h.versionMode-ceq'NONE'){return 'NONE'}
 $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($h.path)
 if($h.versionMode-ceq'RAW'){return $v.FileVersionRaw.ToString()}
 Need ($v.FileVersion-ceq$h.expectedVersion) 'EXACT_FILE_VERSION'
 return $v.FileVersionRaw.ToString()
}
function Fixed-Signer([string]$path){
 Need ($null-ne$script:getSig -and $script:certCalls-lt21) 'QUALIFIED_SECURITY_CMDLET'
 $script:certCalls++;$script:certAuxKnown=$false
 $sig=$null;$signer=$null;$stamp=$null;$raw=$null
 $signerRead=$false;$stampRead=$false;$digest=''
 try{
  $sig=& $script:getSig -LiteralPath $path
  Need ($sig-is[System.Management.Automation.Signature]) 'EXACT_SIGNATURE_RESULT'
  # The public Signature getters return stored caller certificate owners.
  # Observe both independently before any status predicate; retire each once.
  $signer=$sig.SignerCertificate;$signerRead=$true
  $stamp=$sig.TimeStamperCertificate;$stampRead=$true
  Need ($sig.Status-eq[System.Management.Automation.SignatureStatus]::Valid -and
   $signer-is[Security.Cryptography.X509Certificates.X509Certificate2] -and
   ($null-eq$stamp -or $stamp-is[Security.Cryptography.X509Certificates.X509Certificate2])) 'KNOWN_SIGNER_PRESENT'
  $raw=$signer.RawData
  Need ($raw-is[byte[]] -and $raw.Length-gt0 -and $raw.Length-le16384) 'BOUNDED_SIGNER_CERT'
  $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
 }finally{
  $rawKnown=$false;$signerKnown=$false;$stampKnown=$false
  try{if($null-ne$raw){[Array]::Clear($raw,0,$raw.Length);$rawKnown=$true}}catch{}
  $same=($signerRead -and $stampRead -and $null-ne$signer -and $null-ne$stamp -and
   [object]::ReferenceEquals($signer,$stamp))
  if($stampRead){
   if($null-eq$stamp){$stampKnown=$true}
   elseif(!$same){try{$stamp.Dispose();$stampKnown=$true}catch{}}
  }
  if($signerRead){
   if($null-eq$signer){$signerKnown=$true}
   else{try{$signer.Dispose();$signerKnown=$true}catch{}}
  }
  if($same -and $signerKnown){$stampKnown=$true}
  if($rawKnown -and $signerKnown -and $stampKnown){$script:certAuxKnown=$true;$script:certKnown++}
 }
 Need ($script:certAuxKnown -and $digest-cmatch'\A[a-f0-9]{64}\z') 'CERT_AUX_RETIRE'
 return $digest
}
function Acquire-Stock($spec,[bool]$prior){
 $role=$spec[0];$base=$spec[1];$path=[IO.Path]::Combine($roots[$base],$spec[2]);$script:result.accessRole=$role
 Need ($script:held.Count-lt16 -and $script:paths.Add($path)) 'FIXED_ROLE_CAP'
 $mark=Mark $path;$n=[long]$mark[0]
 Need ($n-gt0 -and ($prior -and $n-eq$spec[3] -or !$prior -and $n-le$spec[3])) 'FIXED_EXTENT'
 $a=Stock-Access ([IO.FileInfo]::new($path)) $role
 if($prior){Need ($a.owner-ceq$spec[5] -and $a.sha256-ceq$spec[6]) 'PRIOR_ACL'}
 else{Need ($role-cin@('system32/vcruntime140.dll','system32/vcruntime140_1.dll','system32/msvcp140.dll','system32/ucrtbase.dll')) 'FIXED_RUNTIME_CANDIDATE'}
 $mode=if(!$prior){'RAW'}elseif($spec[7]-ceq''){'NONE'}else{'EXACT'}
 $expectedVersion=if($prior){$spec[7]}else{''}
 $needSigner=if($prior){$spec[8]-cne''}else{$true}
 $expectedSigner=if($prior){$spec[8]}else{''}
 $h=[pscustomobject]@{role=$role;path=$path;mark=$mark;bytes=$n;owner=$a.owner;acl=$a.sha256;
  prior=$prior;sha='';versionMode=$mode;expectedVersion=$expectedVersion;version='';signer='NONE';
  needSigner=$needSigner;stream=$null;closeAttempted=$false;retired=$false;post=$false}
 $script:held.Add($h);$script:openUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $script:openUnknown=$false
 $h.sha=Hash $h.stream $n
 Need ((Same $h.mark (Mark $path)) -and (!$prior -or $h.sha-ceq$spec[4])) 'STOCK_STRONG'
 $h.version=Fixed-Version $h
 Need ($h.version-ceq'NONE' -or $h.version-cmatch'\A[0-9]{1,5}(?:\.[0-9]{1,8}){3}\z') 'VERSION_NUMERIC'
 if($needSigner){$h.signer=Fixed-Signer $path;Need (!$prior -or $h.signer-ceq$expectedSigner) 'EXACT_PRIOR_SIGNER'}
 Access $path $role $h.owner $h.acl
}
function Repeat-Stock {
 Observe-Roots;Observe-Engine
 Need ($script:held.Count-eq16 -and $script:paths.Count-eq16 -and !$script:openUnknown) 'STOCK_ROSTER'
 foreach($h in $script:held){
  Need ($null-ne$h.stream -and !$h.closeAttempted -and (Same $h.mark (Mark $h.path)) -and
   $h.stream.Length-eq$h.bytes) 'STOCK_REPEAT_MARK'
  Access $h.path $h.role $h.owner $h.acl
  Need ((Hash $h.stream $h.bytes)-ceq$h.sha -and (Same $h.mark (Mark $h.path)) -and
   (Fixed-Version $h)-ceq$h.version) 'STOCK_REPEAT_BODY'
  if($h.needSigner){Need ((Fixed-Signer $h.path)-ceq$h.signer) 'SIGNER_REPEAT'}
 }
}
function Observe-Dll($h,[string]$role){
 Need ($role-cin@('DXCOMPILER','DXIL') -and $h.role-ceq('sdk-bin/'+(N0-Spec $role).dll) -and
  $h.prior -and !$h.closeAttempted -and $h.bytes-in@(14261232L,1503656L) -and
  $script:rawCalls-lt2 -and $script:rawBytes-le(15764888L-$h.bytes) -and
  $script:result.hashCalls-lt50 -and $script:result.hashBytes-le(238363220L-$h.bytes)) 'FIXED_DLL_RAW_ROLE'
 $script:rawCalls++;$script:rawBytes+=$h.bytes;$script:result.hashCalls++;$script:result.hashBytes+=$h.bytes
 $raw=$null;$script:rawClearKnown=$false
 try{
  Need ((Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.bytes) 'DLL_RAW_MARK'
  $raw=[byte[]]::new([int]$h.bytes)
  $h.stream.Position=0;$h.stream.ReadExactly($raw,0,$raw.Length)
  Need ($h.stream.Position-eq$h.bytes -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$h.bytes -and
   [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()-ceq$h.sha -and
   (Same $h.mark (Mark $h.path))) 'DLL_RAW_STRONG_EOF'
  $row=N0-Inspect $raw $role $false
  Need (!$row.synthetic -and $row.export.direct) 'DLL_TARGETED_EXPORT'
 }finally{
  try{if($null-ne$raw){[Array]::Clear($raw,0,$raw.Length);$script:rawClearKnown=$true}}catch{}
 }
 Need $script:rawClearKnown 'DLL_RAW_CLEAR'
 $script:exportRows.Add($row)
}
$code=78
try{
 Need ($script:authority-ceq'ADMITTED_N0') 'AUTHORITY_UNADMITTED'
 Need ($env:GITHUB_REPOSITORY-ceq'strmt7/FlitzRAM' -and $env:GITHUB_REF-ceq'refs/heads/main' -and
  $env:GITHUB_ACTIONS-ceq'true' -and $env:GITHUB_EVENT_NAME-ceq'push' -and $env:GITHUB_ACTOR-ceq'strmt7' -and
  $env:GITHUB_TRIGGERING_ACTOR-ceq'strmt7' -and $env:GITHUB_RUN_ATTEMPT-ceq'1' -and
  $env:REPOSITORY_PRIVATE-ceq'false' -and $env:FLITZ_EXPECTED_PARENT-ceq$script:expectedParent -and
  $env:FLITZ_EVENT_BEFORE-ceq$script:expectedParent -and $env:FLITZ_EVENT_CREATED-ceq'false' -and
  $env:FLITZ_EVENT_DELETED-ceq'false' -and $env:FLITZ_EVENT_FORCED-ceq'false' -and
  $env:FLITZ_EVENT_HEAD_COMMIT-ceq$env:GITHUB_SHA -and $env:FLITZ_EVENT_FIRST-ceq$env:GITHUB_SHA -and
  $env:FLITZ_EVENT_SECOND_NULL-ceq'true' -and $env:GITHUB_SHA-cmatch'\A[a-f0-9]{64}\z' -and
  $env:GITHUB_SHA-cne$script:expectedParent -and $env:FLITZ_EXPECTED_HEAD-ceq$env:GITHUB_SHA -and
  $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'fixed-loader-metadata' -and
  $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7a-dxil-loader-metadata.yml@refs/heads/main' -and
  $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64' -and
  $env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
  [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
  [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
  $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and [Environment]::Version.ToString()-ceq'10.0.16' -and
  $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
  [string]::Equals($PSHOME,$script:psRoot,[StringComparison]::OrdinalIgnoreCase)) 'EXACT_EVENT_IMAGE'
 $script:result.phase='engine'
 Observe-Roots;Observe-Engine
 for($i=0;$i-lt5;$i++){Need ($fixed[$i][1]-ceq'engine') 'ENGINE_ORDER';Acquire-Stock $fixed[$i] $true}
 Need ($script:held.Count-eq5) 'ENGINE_HELD'
 $script:result.phase='pure'
 Invoke-N0PureFixture;$script:purePass=$true
 $script:result.phase='security-cmdlet'
 $moduleChanged=$true;$env:PSModulePath=[IO.Path]::Combine($script:psRoot,'Modules')
 $import=CommandIdentity 'Microsoft.PowerShell.Core\Import-Module' 'Import-Module' 'Microsoft.PowerShell.Core' 'System.Management.Automation.dll'
 & $import -Name ([IO.Path]::Combine($script:psRoot,'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')) -Scope Local -ErrorAction Stop
 $script:getSig=CommandIdentity 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature' 'Get-AuthenticodeSignature' 'Microsoft.PowerShell.Security' 'Microsoft.PowerShell.Security.dll'
 Need ($PSModuleAutoLoadingPreference-ceq'None' -and $env:PSModulePath-ceq[IO.Path]::Combine($script:psRoot,'Modules')) 'EXACT_MODULE_RESOLUTION'
 $script:result.phase='stock'
 for($i=5;$i-lt$fixed.Count;$i++){Acquire-Stock $fixed[$i] $true}
 foreach($spec in $runtime){Acquire-Stock $spec $false}
 Need ($fixed.Count-eq12 -and $runtime.Count-eq4 -and $script:held.Count-eq16 -and $script:result.hashCalls-eq16) 'FULL_STOCK_ROSTER'
 $total=0L;foreach($h in $script:held){$total+=$h.bytes}
 Need ($total-ge40645012L -and $total-le74199444L -and $script:result.hashBytes-eq$total) 'STOCK_INITIAL_HASH_TOTAL'
 Repeat-Stock
 $script:result.phase='inert-export'
 Observe-Dll $script:held[6] 'DXCOMPILER';Observe-Dll $script:held[7] 'DXIL'
 Need ($script:exportRows.Count-eq2 -and $script:rawCalls-eq2 -and $script:rawBytes-eq15764888L -and $script:rawClearKnown) 'FIXED_EXPORT_ROSTER'
 Repeat-Stock
 Need ($script:result.hashCalls-eq50 -and $script:result.hashBytes-eq(3L*$total+15764888L) -and
  $script:result.knownHashAuxClose -and !$script:openUnknown -and $script:processMetadataKnown -and
  $script:certCalls-eq21 -and $script:certKnown-eq21 -and $script:certAuxKnown) 'STOCK_FINAL_HASH_TOTAL'
 $script:result.phase='complete';$code=0
}catch{
 if($script:result.predicate-ceq'NONE'){
  $m=$_.Exception.Message
  $script:result.predicate=if($m-cmatch'\AN0_[A-Z_]{1,48}\z'){$m}else{'UNEXPECTED'}
 }
 $code=78
}finally{
 try{if($moduleChanged){$env:PSModulePath=$oldModulePath;$moduleChanged=$false};$moduleKnown=$true}catch{$moduleKnown=$false}
 for($i=$script:held.Count-1;$i-ge0;$i--){
  $h=$script:held[$i]
  if($null-ne$h.stream -and !$h.closeAttempted){$h.closeAttempted=$true;try{$h.stream.Dispose();$h.retired=$true}catch{}}
 }
 $retired=0;$post=0
 foreach($h in $script:held){
  if($h.retired){
   $retired++
   try{
    Need ((Same $h.mark (Mark $h.path)) -and (Fixed-Version $h)-ceq$h.version) 'STOCK_POSTCLOSE'
    Access $h.path $h.role $h.owner $h.acl;$h.post=$true;$post++
   }catch{$h.post=$false}
  }
 }
 $script:knownClose=(!$script:openUnknown -and $script:held.Count-eq16 -and $retired-eq16)
 if($script:knownClose -and $post-eq16){
  try{Observe-Roots;$script:postClose=$true}catch{$script:postClose=$false}
 }
}
if($code-eq0 -and $script:purePass -and $script:knownClose -and $script:postClose -and $moduleKnown){
 foreach($h in $script:held){
  [Console]::WriteLine(('RAM_R7A_N0_STOCK role={0} prior={1} bytes={2} sha256={3} version={4} owner={5} acl_sha256={6} signer_sha256={7} retired=1 postclose=1' -f
   $h.role,[int]$h.prior,$h.bytes,$h.sha,$h.version,$h.owner,$h.acl,$h.signer))
 }
 foreach($r in $script:exportRows){
  [Console]::WriteLine(('RAM_R7A_N0_EXPORT role={0} sections={1} imports={2} delay=0 certificate_bytes={3} functions={4} names={5} name_index={6} eat_index={7} ordinal={8} rva={9} direct=1' -f
   $r.role,$r.sections,$r.nominalImports,$r.certificateBytes,$r.export.functions,$r.export.names,$r.export.nameIndex,$r.export.eatIndex,$r.export.ordinal,$r.export.rva))
 }
 [Console]::WriteLine(('RAM_R7A_N0_STOCK_EXPORT PASS roles=16 prior=12 observed_runtime=4 hashes={0} hash_bytes={1} raw_roles=2 raw_bytes={2} cert_calls=21 cert_known=21 cert_close=1 known_close=1 postclose=1 module_restored=1 loader=NO native=NO target=NO device=NO full_loader=UNASSESSED rights=UNASSESSED' -f
  $script:result.hashCalls,$script:result.hashBytes,$script:rawBytes))
 return 0
}
$phase=if($script:result.phase-cin@('admission','engine','pure','security-cmdlet','stock','inert-export','complete')){$script:result.phase}else{'OTHER'}
$predicate=if($script:result.predicate-cmatch'\A[A-Z_]{1,64}\z'){$script:result.predicate}else{'OTHER'}
[Console]::WriteLine(('RAM_R7A_N0_HOLD phase={0} predicate={1} pure={2} holders={3} hashes={4} raw_roles={5} known_close={6} postclose={7} module_restored={8} cert_calls={9} cert_known={10} cert_last={11}' -f
 $phase,$predicate,[int]$script:purePass,$script:held.Count,$script:result.hashCalls,$script:rawCalls,
 [int]$script:knownClose,[int]$script:postClose,[int]$moduleKnown,$script:certCalls,$script:certKnown,[int]$script:certAuxKnown))
return 78
