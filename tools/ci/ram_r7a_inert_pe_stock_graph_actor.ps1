# Original R7a N1Q fixed10 prior-stock inert partial PE declaration observation.
# Source transport exact N0 module/fixture and N1P/N1G/N1Q dependency functions.
# All 16 stock identities must repeat; only ten predeclared raw PE candidates parsed.
# Never opens a dependency-derived path or invokes a provider; no loader authority.
# No compiler, linker, native loader, target/device, install, supplier copy,
# redistribution, full loader validation or rights claim.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_N1Q_STOCK'
$script:expectedParent='811671d0c8795bad3a5989bbd03bf4791f7994a1f0b1ba8765c68f62078b745b'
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
$script:candidateRows=[Collections.Generic.List[object]]::new()
$script:candidateImports=0L;$script:candidateExports=0L
$script:graph=$null;$script:graphDigest='NONE';$script:graphHashKnown=$false
$script:aliasProbeActive=$false;$script:aliasIntervalCall=0;$script:aliasDiagnostic=$null
$script:aliasOwners=$null;$script:aliasPe=$null;$script:aliasOwnerKnown=$false;$script:aliasRelation=$null;$script:aliasBinding=$null
$script:getSig=$null;$moduleChanged=$false;$moduleKnown=$false;$oldModulePath=$env:PSModulePath
$script:processMetadataKnown=$false
$script:certCalls=0;$script:certKnown=0;$script:certAuxKnown=$false
function Need([bool]$ok,[string]$reason){
 if(!$ok){if($script:result.predicate-ceq'NONE'){$script:result.predicate=$reason};throw [InvalidOperationException]::new('fixed R7a N1Q stock predicate')}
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
          $script:result.hashCalls-lt58 -and $script:result.hashBytes-le(151042404L-$bytes)) 'EXACT_HELD_EXTENT'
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
 @('system32/vcruntime140.dll','system32','vcruntime140.dll',176488L,'eb1ee979bf02324712346e5bdbfc59c785388bc50d18cc2688aae4b0734915a0','S-1-5-18','084ec1004d6e9f1d772cb67fb3df72c77c17c4d64cfb01a45b19d1e93d5f0cb1','14.52.37029.0','20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45'),
 @('system32/vcruntime140_1.dll','system32','vcruntime140_1.dll',50544L,'a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','14.52.37029.0','20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45'),
 @('system32/msvcp140.dll','system32','msvcp140.dll',652136L,'59d325227321d52b9a523ea401ce6787a5d59f78229a0ff3a6f124e5d3445685','S-1-5-18','084ec1004d6e9f1d772cb67fb3df72c77c17c4d64cfb01a45b19d1e93d5f0cb1','14.52.37029.0','20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45'),
 @('system32/ucrtbase.dll','system32','ucrtbase.dll',1395464L,'ebdb6391c6f8bff7e5ebf4d3f5d84fca941207cb22feff6e2151136fff7d11d5','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464','7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f','10.0.26100.34029','e984867eeb6c36df23ac5d84af2c0cf8553d7e6bd5af63f8ccb02de97841f07a')
)
$exactRawVersions=@(
 '7.6.11.500',
 '7.6.11.500',
 'NONE',
 '7.6.11.500',
 'NONE',
 '1.9.2602.17',
 '1.9.2602.17',
 '1.9.2602.17',
 '10.0.26100.34029',
 '10.0.26100.34029',
 '10.0.26100.34029',
 '10.0.26100.33822',
 '14.52.37029.0',
 '14.52.37029.0',
 '14.52.37029.0',
 '10.0.26100.34029'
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
 Need ($n-gt0 -and $n-eq$spec[3]) 'FIXED_EXTENT'
 $a=Stock-Access ([IO.FileInfo]::new($path)) $role
 Need ($a.owner-ceq$spec[5] -and $a.sha256-ceq$spec[6]) 'EXACT_FIXED_ACL'
 if(!$prior){Need ($role-cin@('system32/vcruntime140.dll','system32/vcruntime140_1.dll','system32/msvcp140.dll','system32/ucrtbase.dll')) 'FIXED_RUNTIME_CANDIDATE'}
 $mode=if(!$prior){'RAW'}elseif($spec[7]-ceq''){'NONE'}else{'EXACT'}
 $expectedVersion=$spec[7]
 $needSigner=$spec[8]-cne''
 $expectedSigner=$spec[8]
 $h=[pscustomobject]@{role=$role;path=$path;mark=$mark;bytes=$n;owner=$a.owner;acl=$a.sha256;
  prior=$prior;sha='';versionMode=$mode;expectedVersion=$expectedVersion;version='';signer='NONE';
  needSigner=$needSigner;stream=$null;closeAttempted=$false;retired=$false;post=$false}
 $script:held.Add($h);$script:openUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $script:openUnknown=$false
 $h.sha=Hash $h.stream $n
 Need ((Same $h.mark (Mark $path)) -and ($h.sha-ceq$spec[4])) 'STOCK_STRONG'
 $h.version=Fixed-Version $h
 Need ($h.version-ceq'NONE' -or $h.version-cmatch'\A[0-9]{1,5}(?:\.[0-9]{1,8}){3}\z') 'VERSION_NUMERIC'
 Need ($script:held.Count-le$exactRawVersions.Length -and $h.version-ceq$exactRawVersions[$script:held.Count-1]) 'EXACT_RAW_VERSION'
 if($needSigner){$h.signer=Fixed-Signer $path;Need ($h.signer-ceq$expectedSigner) 'EXACT_PRIOR_SIGNER'}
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
# Actor-private failure-only derivative of exact prior N1P interval predicate.
# Active solely during the independently pinned fourth raw role; never dumps
# addresses, path, body, names or raw exception. Old predicate remains sticky.
function N1QD-KindOrdinal($range) {
    if($range-isnot[Collections.Specialized.OrderedDictionary] -or !$range.Contains('kind') -or $range['kind']-isnot[string]){return 0}
    $kinds=@('import-symbol','import-thunks','import-iat','other-directory','import-descriptors','delay-module','import-module','delay-iat',
        'export-header','export-eat','export-module','export-forwarder','export-names','export-ordinals','export-name')
    for($i=0;$i-lt$kinds.Length;$i++){if($range['kind']-ceq$kinds[$i]){return $i+1}}
    return 0
}
function N1QD-RecordAlias($ranges,[long]$cap,[long[]]$starts,[long[]]$ends,[int]$index){
    $call=$script:aliasIntervalCall
    if(!$script:aliasProbeActive -or $null-ne$script:aliasDiagnostic -or $call-lt1 -or $call-gt5){return}
    $caps=@(97L,97L,3L,33792L,32773L)
    if($cap-ne$caps[$call-1] -or $ranges.Count-lt2 -or $ranges.Count-gt$cap -or
      $starts.Length-ne$ranges.Count -or $ends.Length-ne$ranges.Count -or $index-lt1 -or $index-ge$starts.Length){return}
    $as=$starts[$index-1];$ae=$ends[$index-1];$bs=$starts[$index];$be=$ends[$index]
    if($as-lt0 -or $ae-le$as -or $bs-lt$as -or $be-le$bs -or $bs-ge$ae -or
      $ae-gt536870912L -or $be-gt536870912L){return}
    $leftExtent=$ae-$as;$rightExtent=$be-$bs;$overlap=[Math]::Min($ae,$be)-$bs
    if($overlap-le0 -or $overlap-gt$leftExtent -or $overlap-gt$rightExtent){return}
    $leftCount=0;$rightCount=0;$leftIndex=0;$rightIndex=0;$leftKind=0;$rightKind=0
    for($i=0;$i-lt$ranges.Count;$i++){
        $range=$ranges[$i]
        if($range.start-eq$as -and $range.end-eq$ae){
            $leftCount++;$leftIndex=$i+1;$leftKind=N1QD-KindOrdinal $range
        }
        if($range.start-eq$bs -and $range.end-eq$be){
            $rightCount++;$rightIndex=$i+1;$rightKind=N1QD-KindOrdinal $range
        }
    }
    if($leftCount-lt1 -or $rightCount-lt1){return}
    if($leftCount-ne1){$leftIndex=0;$leftKind=0}
    if($rightCount-ne1){$rightIndex=0;$rightKind=0}
    $script:aliasDiagnostic=[ordered]@{
        call=$call;cap=$cap;count=$ranges.Count;sortedPair=$index;leftMatches=$leftCount;rightMatches=$rightCount;
        leftOrdinal=$leftIndex;rightOrdinal=$rightIndex;leftKind=$leftKind;rightKind=$rightKind;
        leftExtent=$leftExtent;rightExtent=$rightExtent;overlap=$overlap;
        sameStart=($as-eq$bs);sameEnd=($ae-eq$be);leftContains=($ae-ge$be);rightContains=($as-eq$bs -and $be-ge$ae)
    }
    try{N1QD-RecordOptionalRelation $ranges $script:aliasDiagnostic}catch{$script:aliasRelation=$null}
}
# Actor-private finite optional-table ownership relation. The already-held
# PE data is borrowed only while the exact role guard is active. No output
# includes any address, path, raw value or symbol/name text.
function N1QD-AddOptionalOwner($pe,$interval,[int]$descriptor,[int]$field,[long]$iat,[long]$int,[string]$module,$symbols,[long]$timestamp){
    if(!$script:aliasProbeActive -or !$script:aliasOwnerKnown){return}
    try{
        if($null-eq$script:aliasOwners -or $script:aliasOwners.Count-ge512 -or
           $descriptor-lt1 -or $descriptor-gt256 -or $field-cnotin@(5,6) -or
           $interval.kind-cne'delay-iat' -or $timestamp-lt0 -or $timestamp-gt4294967295L -or $symbols.Length-lt1 -or $symbols.Length-gt16384){throw [InvalidOperationException]::new('PRIVATE_OWNER_SHAPE')}
        $extent=$interval.end-$interval.start
        if($extent-ne8L*($symbols.Length+1L) -or $extent-le0){throw [InvalidOperationException]::new('PRIVATE_OWNER_EXTENT')}
        if($null-eq$script:aliasPe){$script:aliasPe=$pe}
        if(![object]::ReferenceEquals($script:aliasPe,$pe)){throw [InvalidOperationException]::new('PRIVATE_OWNER_PE')}
        $script:aliasOwners.Add([ordered]@{range=$interval;descriptor=$descriptor;field=$field;
            iat=$iat;int=$int;module=$module;symbols=$symbols;timestampZero=($timestamp-eq0)})
    }catch{$script:aliasOwnerKnown=$false}
}
function N1QD-WordPair($pe,$map,[long]$slot){
    $offset=$map.at+8L*$slot
    return [ordered]@{lo=(N0-U32 $pe.raw $offset);hi=(N0-U32 $pe.raw ($offset+4L))}
}
function N1QD-PairEqual($a,$b){return (($a.lo-eq$b.lo)-and($a.hi-eq$b.hi))}
function N1QD-PairZero($a){return (($a.lo-eq0)-and($a.hi-eq0))}
function N1QD-RecordOptionalRelation($ranges,$base){
    if(!$script:aliasOwnerKnown -or $null-eq$script:aliasPe -or $null-eq$script:aliasOwners -or
       $base.call-ne4 -or $base.cap-ne33792 -or $base.count-ne1058 -or $base.sortedPair-ne346 -or
       $base.leftMatches-ne1 -or $base.rightMatches-ne1 -or $base.leftOrdinal-ne675 -or $base.rightOrdinal-ne682 -or
       $base.leftKind-ne8 -or $base.rightKind-ne8 -or $base.leftExtent-ne160 -or $base.rightExtent-ne24 -or
       $base.overlap-ne24 -or $base.sameStart -or $base.sameEnd -or !$base.leftContains -or $base.rightContains){return}
    $left=$ranges[$base.leftOrdinal-1];$right=$ranges[$base.rightOrdinal-1]
    $l=$null;$r=$null;$lc=0;$rc=0
    foreach($owner in $script:aliasOwners){
        if([object]::ReferenceEquals($owner.range,$left)){$lc++;$l=$owner}
        if([object]::ReferenceEquals($owner.range,$right)){$rc++;$r=$owner}
    }
    if($lc-ne1 -or $rc-ne1 -or [object]::ReferenceEquals($l,$r)){return}
    $pe=$script:aliasPe
    $le=$left.end-$left.start;$re=$right.end-$right.start
    $delta=$right.start-$left.start;$over=[Math]::Min($left.end,$right.end)-$right.start
    if($le%8-ne0 -or $re%8-ne0 -or $delta-lt0 -or $delta%8-ne0 -or $over%8-ne0){return}
    $ln=[long]($le/8);$rn=[long]($re/8);$ls=[long]($delta/8);$rs=0L;$n=[long]($over/8)
    if($ln-ne$l.symbols.Length+1L -or $rn-ne$r.symbols.Length+1L -or $ln-gt16385 -or $rn-gt16385 -or
       $n-lt1 -or $ls-lt0 -or $ls-ge$ln -or $n-gt$ln-$ls -or $n-gt$rn-$rs){return}
    $lo=N0-Map $pe $left.start $le;$ro=N0-Map $pe $right.start $re
    # Same virtual interval must map to the exact same raw slot start;
    # equality of values alone does not establish this relation.
    if($lo.at+8L*$ls-ne$ro.at+8L*$rs){return}
    $li=N0-Map $pe $l.iat $le;$ri=N0-Map $pe $r.iat $re
    $lt=N0-Map $pe $l.int $le;$rt=N0-Map $pe $r.int $re
    $lTerm=(N1QD-PairZero (N1QD-WordPair $pe $lo ($ln-1L))) -and
        (N1QD-PairZero (N1QD-WordPair $pe $li ($ln-1L))) -and (N1QD-PairZero (N1QD-WordPair $pe $lt ($ln-1L)))
    $rTerm=(N1QD-PairZero (N1QD-WordPair $pe $ro ($rn-1L))) -and
        (N1QD-PairZero (N1QD-WordPair $pe $ri ($rn-1L))) -and (N1QD-PairZero (N1QD-WordPair $pe $rt ($rn-1L)))
    if(!$lTerm -or !$rTerm){return}
    $sameUnderlying=0L;$zeros=0L;$nonzeros=0L;$lat=0L;$rat=0L;$lint=0L;$rint=0L
    $symbols=0L;$sameSymbol=0L;$sameKind=0L;$bothTerm=0L;$termMismatch=0L
    for($i=0L;$i-lt$n;$i++){
        $a=$ls+$i;$b=$rs+$i
        $lv=N1QD-WordPair $pe $lo $a;$rv=N1QD-WordPair $pe $ro $b
        if(N1QD-PairEqual $lv $rv){$sameUnderlying++}
        if(N1QD-PairZero $lv){$zeros++}else{$nonzeros++}
        if(N1QD-PairEqual $lv (N1QD-WordPair $pe $li $a)){$lat++}
        if(N1QD-PairEqual $rv (N1QD-WordPair $pe $ri $b)){$rat++}
        if(N1QD-PairEqual $lv (N1QD-WordPair $pe $lt $a)){$lint++}
        if(N1QD-PairEqual $rv (N1QD-WordPair $pe $rt $b)){$rint++}
        $aTerm=($a-eq$ln-1L);$bTerm=($b-eq$rn-1L)
        if($aTerm-and$bTerm){$bothTerm++}
        elseif($aTerm-or$bTerm){$termMismatch++}
        else{
            $symbols++;$leftSymbol=$l.symbols[[int]$a];$rightSymbol=$r.symbols[[int]$b]
            if($leftSymbol-ceq$rightSymbol){$sameSymbol++}
            if($leftSymbol[0]-ceq$rightSymbol[0]){$sameKind++}
        }
    }
    if($sameUnderlying-ne$n -or $zeros+$nonzeros-ne$n -or $symbols+$bothTerm+$termMismatch-ne$n){return}
    $script:aliasRelation=[ordered]@{
        leftDescriptor=$l.descriptor;rightDescriptor=$r.descriptor;leftField=$l.field;rightField=$r.field;
        sameDescriptor=($l.descriptor-eq$r.descriptor);sameModule=($l.module-ceq$r.module);
        leftSlots=$ln;rightSlots=$rn;leftSlotOffset=$ls;rightSlotOffset=$rs;overlapSlots=$n;
        leftTerminal=$lTerm;rightTerminal=$rTerm;underlyingEqual=$sameUnderlying;zeros=$zeros;nonzeros=$nonzeros;
        leftIatEqual=$lat;rightIatEqual=$rat;leftIntEqual=$lint;rightIntEqual=$rint;
        symbolPairs=$symbols;sameSymbol=$sameSymbol;sameKind=$sameKind;bothTerminal=$bothTerm;terminalMismatch=$termMismatch
    }
    # Diagnostic-only exact observed pair. Full optional BIAT extents, not active IAT/INT.
    # Preserve the earlier relation even if this additional scalar observation fails.
    try{
        if($l.descriptor-ne1 -or $r.descriptor-ne2 -or $l.field-ne5 -or $r.field-ne5 -or
           $l.module-ceq$r.module -or $ln-ne20 -or $rn-ne3 -or $ls-ne3 -or $rs-ne0 -or
           $n-ne3 -or !$lTerm -or !$rTerm -or $zeros-ne3 -or $nonzeros-ne0 -or $sameUnderlying-ne3 -or
           $lat-ne0 -or $rat-ne1 -or $lint-ne0 -or $rint-ne1 -or
           $symbols-ne2 -or $sameSymbol-ne0 -or $sameKind-ne0 -or $bothTerm-ne0 -or $termMismatch-ne1){return}
        $lz=0L;$rz=0L
        for($i=0L;$i-lt$ln;$i++){if(N1QD-PairZero (N1QD-WordPair $pe $lo $i)){$lz++}}
        for($i=0L;$i-lt$rn;$i++){if(N1QD-PairZero (N1QD-WordPair $pe $ro $i)){$rz++}}
        $script:aliasBinding=[ordered]@{
            leftTimestampZero=$l.timestampZero;rightTimestampZero=$r.timestampZero;
            leftSlots=$ln;rightSlots=$rn;leftZero=$lz;rightZero=$rz;
            leftNonzero=($ln-$lz);rightNonzero=($rn-$rz)
        }
    }catch{$script:aliasBinding=$null}
}
# Exact original import parser with one diagnostic-only owner capture.
function N1P-Imports($pe) {
    $ranges=[Collections.Generic.List[object]]::new()
    $out=[Collections.Generic.List[object]]::new()
    $total=0L
    # Import references may reside outside their descriptor directory, but
    # cannot overlap the selected complete export directory.
    if($pe.export.size-gt0){N1P-Ranged $ranges $pe.export.rva $pe.export.size 'other-directory'}
    foreach($lane in @('import','delay')){
        $dir=$pe[$lane]
        if($dir.size-eq0){continue}
        $width=if($lane-ceq'import'){20L}else{32L}
        N1P-Need ($dir.size-ge2L*$width) 'N1_IMPORT_DIRECTORY'
        $base=N0-Map $pe $dir.rva $dir.size
        $cap=[Math]::Min(257L,[long][Math]::Floor($dir.size/[double]$width));$ended=$false
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        for($i=0;$i-lt$cap;$i++){
            $at=$base.at+$width*$i;$fields=[long[]]::new([int]($width/4))
            $nonzero=$false
            for($j=0;$j-lt$fields.Length;$j++){
                $fields[$j]=N0-U32 $pe.raw ($at+4L*$j)
                if($fields[$j]-ne0){$nonzero=$true}
            }
            if(!$nonzero){
                N1P-Ranged $ranges $dir.rva ($width*($i+1)) 'import-descriptors'
                $ended=$true;break
            }
            N1P-Need ($i-lt256 -and $out.Count-lt512) 'N1_IMPORT_CAP'
            if($lane-ceq'import'){
                $nameRva=$fields[3];$iat=$fields[4]
                $int=if($fields[0]-gt0){$fields[0]}else{$iat}
                # Bound FirstThunk without a separate ILT lacks static names.
                N1P-Need ($fields[0]-gt0 -or $fields[1]-eq0) 'N1_BOUND_WITHOUT_ILT'
            }else{
                N1P-Need ($fields[0]-eq1 -and $fields[2]-gt0 -and $fields[4]-gt0) 'N1_DELAY_RVA_CLASS'
                $nameRva=$fields[1];$iat=$fields[3];$int=$fields[4]
                $null=N1P-Virtual $pe $fields[2] 8
                N1P-Ranged $ranges $fields[2] 8 'delay-module'
            }
            $name=N0-String $pe $nameRva 96L $null
            N1P-Ranged $ranges $nameRva ($name.range.end-$name.range.start) 'import-module'
            $mod=N1P-ModuleName $name.value
            N1P-Need ($seen.Add($mod.name)) 'N1_IMPORT_DUPLICATE'
            $th=N1P-Thunks $pe $int $iat $ranges (16384L-$total)
            if($lane-ceq'delay'){
                foreach($j in @(5,6)){
                    if($fields[$j]-gt0){
                        N1P-Need ($fields[$j]%8-eq0) 'N1_DELAY_IAT_ALIGNMENT'
                        $m=N0-Map $pe $fields[$j] $th.extent
                        N1P-Need ((N0-U32 $pe.raw ($m.at+$th.extent-8))-eq0 -and
                            (N0-U32 $pe.raw ($m.at+$th.extent-4))-eq0) 'N1_DELAY_IAT_TERMINAL'
                        N1P-Ranged $ranges $fields[$j] $th.extent 'delay-iat'
                        if($script:aliasProbeActive){
                            N1QD-AddOptionalOwner $pe ($ranges[$ranges.Count-1]) ($i+1) $j $iat $int $mod.name $th.symbols $fields[7]
                        }
                    }
                }
            }
            N1P-Need ($th.symbols.Count-le16384L-$total) 'N1_IMPORT_SYMBOL_CAP'
            $total += $th.symbols.Count
            $out.Add([ordered]@{lane=$lane;module=$mod.name;contract=$mod.contract;symbols=$th.symbols})
        }
        N1P-Need ($ended) 'N1_IMPORT_TERMINAL'
    }
    N1P-UniqueRanges $ranges 33792L
    return [ordered]@{rows=$out.ToArray();symbols=$total}
}
function N1P-Intervals($ranges,[long]$cap) {
    if($script:aliasProbeActive){$script:aliasIntervalCall++}
    N1P-Need ($ranges.Count-le$cap) 'N1_RANGE_COUNT'
    $starts=[long[]]::new($ranges.Count);$ends=[long[]]::new($ranges.Count)
    for($i=0;$i-lt$ranges.Count;$i++){
        $starts[$i]=$ranges[$i].start;$ends[$i]=$ranges[$i].end
    }
    [Array]::Sort($starts,$ends)
    for($i=1;$i-lt$starts.Length;$i++){
        if($script:aliasProbeActive -and $starts[$i]-lt$ends[$i-1]){
            try{N1QD-RecordAlias $ranges $cap $starts $ends $i}catch{$script:aliasDiagnostic=$null}
        }
        N1P-Need ($starts[$i]-ge$ends[$i-1]) 'N1_RANGE_ALIAS'
    }
}
# Exact predeclared order, never obtained from a PE import or forwarder.
$fixedCandidateIndices=@(6,7,8,9,10,11,12,13,14,15)
function Observe-FixedCandidate([int]$index){
 Need ($script:rawCalls-lt10 -and $index-eq$fixedCandidateIndices[$script:rawCalls]) 'FIXED_CANDIDATE_ORDER'
 $h=$script:held[$index];$fixedRow=N1Q-Roster $false
 $expected=$fixedRow[$script:rawCalls]
 Need ($h.role-ceq$expected.role -and $h.bytes-eq$expected.bytes -and $h.sha-ceq$expected.sha256 -and
  !$h.closeAttempted -and $null-ne$h.stream -and
  $script:rawBytes-le(22283472L-$h.bytes) -and $script:result.hashCalls-lt58 -and
  $script:result.hashBytes-le(151042404L-$h.bytes)) 'FIXED_CANDIDATE_RAW_ROLE'
 $script:result.accessRole=$h.role
 $script:rawCalls++;$script:rawBytes+=$h.bytes;$script:result.hashCalls++;$script:result.hashBytes+=$h.bytes
 $raw=$null;$script:rawClearKnown=$false;$row=$null;$export=$null
 try{
  Need ((Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.bytes) 'DLL_RAW_MARK'
  $raw=[byte[]]::new([int]$h.bytes)
  $h.stream.Position=0;$h.stream.ReadExactly($raw,0,$raw.Length)
  Need ($h.stream.Position-eq$h.bytes -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$h.bytes -and
   [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()-ceq$h.sha -and
   (Same $h.mark (Mark $h.path))) 'DLL_RAW_STRONG_EOF'
  if($index-eq6 -or $index-eq7){
   $fixedProvider=if($index-eq6){'DXCOMPILER'}else{'DXIL'}
   $export=N0-Inspect $raw $fixedProvider $false
   Need (!$export.synthetic -and $export.export.direct) 'DLL_TARGETED_EXPORT'
  }
  $module=$expected.role.Substring($expected.role.IndexOf('/')+1)
  $script:aliasProbeActive=($index-eq9 -and $h.role-ceq'system32/ole32.dll' -and $h.bytes-eq1708056L -and
   $h.sha-ceq'7c04e298bf478b5081d2d4305f933c9b7006e778a83a91ba80f757d4b62ecf7d' -and
   $script:rawCalls-eq4 -and $script:rawBytes-eq18330800L)
  if($script:aliasProbeActive){
   $script:aliasIntervalCall=0;$script:aliasDiagnostic=$null;$script:aliasRelation=$null;$script:aliasBinding=$null
   $script:aliasOwners=$null;$script:aliasPe=$null;$script:aliasOwnerKnown=$false
   try{$script:aliasOwners=[Collections.Generic.List[object]]::new();$script:aliasOwnerKnown=$true}catch{}
  }
  try{$row=N1P-Inspect $raw $h.role $module}finally{
   $script:aliasProbeActive=$false
   try{if($null-ne$script:aliasOwners){$script:aliasOwners.Clear()}}catch{$script:aliasRelation=$null;$script:aliasBinding=$null}
   finally{$script:aliasOwners=$null;$script:aliasPe=$null;$script:aliasOwnerKnown=$false}
  }
  Need ($row.role-ceq$h.role -and $row.bytes-eq$h.bytes -and
   $row.importSymbols-le65536L-$script:candidateImports -and
   ($row.slots.Length+$row.names.Length)-le131072L-$script:candidateExports) 'FIXED_CANDIDATE_AGGREGATE'
 }finally{
  try{if($null-ne$raw){[Array]::Clear($raw,0,$raw.Length);$script:rawClearKnown=$true}}catch{}
 }
 Need $script:rawClearKnown 'DLL_RAW_CLEAR'
 $script:candidateImports+=$row.importSymbols;$script:candidateExports+=$row.slots.Length+$row.names.Length
 $script:candidateRows.Add([ordered]@{metadata=$row;sha256=$h.sha})
 if($null-ne$export){$script:exportRows.Add($export)}
}
function Add-GraphField([Security.Cryptography.IncrementalHash]$hash,[string]$field){
 Need ($field-cmatch'\A[\x20-\x7e]{0,514}\z') 'GRAPH_DIGEST_FIELD'
 $bytes=$null;$length=$null
 try{
  $bytes=[Text.Encoding]::ASCII.GetBytes($field);$length=[byte[]]::new(4)
  [uint32]$n=$bytes.Length
  $length[0]=[byte]($n-band255);$length[1]=[byte](($n-shr8)-band255)
  $length[2]=[byte](($n-shr16)-band255);$length[3]=[byte](($n-shr24)-band255)
  $hash.AppendData($length);$hash.AppendData($bytes)
 }finally{
  if($null-ne$bytes){[Array]::Clear($bytes,0,$bytes.Length)}
  if($null-ne$length){[Array]::Clear($length,0,$length.Length)}
 }
}
function Add-GraphNumber([Security.Cryptography.IncrementalHash]$hash,[long]$n){
 Need ($n-ge0) 'GRAPH_DIGEST_NUMBER'
 Add-GraphField $hash ($n.ToString([Globalization.CultureInfo]::InvariantCulture))
}
function Graph-Digest($g){
 $hash=$null;$script:graphHashKnown=$false;$digest='NONE'
 try{
  $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  Add-GraphField $hash 'N1Q_FIXED10_PARTIAL_GRAPH_V1'
  Add-GraphNumber $hash $g.roles.Length;Add-GraphNumber $hash $g.bodyBytes
  Add-GraphNumber $hash $g.importSymbols;Add-GraphNumber $hash $g.exportRows
  for($i=0;$i-lt$g.roles.Length;$i++){
   Add-GraphField $hash $g.roles[$i];Add-GraphField $hash $script:candidateRows[$i].sha256
  }
  Add-GraphNumber $hash $g.edgeCount
  foreach($e in $g.edges){
   Add-GraphField $hash $e.from;Add-GraphField $hash $e.lane;Add-GraphNumber $hash $e.depth
   Add-GraphField $hash $e.module;Add-GraphField $hash $e.symbol
   Add-GraphField $hash $e.kind;Add-GraphField $hash $e.physical
  }
  Add-GraphNumber $hash $g.unresolvedContracts.Length
  foreach($contract in $g.unresolvedContracts){Add-GraphField $hash $contract}
  Add-GraphNumber $hash $g.unresolvedPhysical.Length
  foreach($name in $g.unresolvedPhysical){Add-GraphField $hash $name}
  $digest=[Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
 }finally{
  try{if($null-ne$hash){$hash.Dispose();$script:graphHashKnown=$true}}catch{}
 }
 Need $script:graphHashKnown 'GRAPH_HASH_RETIRE'
 return $digest
}
# Closed fixture/parser predicate vocabulary, not arbitrary exception text.
$parserPredicates=@(
 'N0_CERT_OFFSET',
 'N0_DELAY_CERT_GEOMETRY',
 'N0_DIRECTORY_RANGE',
 'N0_EXPORT_COUNT',
 'N0_EXPORT_DLL',
 'N0_EXPORT_DUPLICATE',
 'N0_EXPORT_EXECUTABLE_CODE',
 'N0_EXPORT_FLAGS',
 'N0_EXPORT_NAME_ORDER',
 'N0_EXPORT_NO_FORWARDER',
 'N0_EXPORT_ORDINAL',
 'N0_EXPORT_RVA_ALIAS',
 'N0_EXPORT_UNIQUE_TARGET',
 'N0_FILE_RANGE',
 'N0_FIXED_ROLE',
 'N0_IMPORT_DESCRIPTOR',
 'N0_IMPORT_FIXED_ORDER',
 'N0_IMPORT_TERMINAL',
 'N0_INTERVAL',
 'N0_INTERVAL_COUNT',
 'N0_INTERVAL_OVERLAP',
 'N0_PE_DIRECTORY',
 'N0_PE_DLL_CLASS',
 'N0_PE_EXTENT_MZ',
 'N0_PE_HEADER',
 'N0_PE_HEADER_EXTENT',
 'N0_PE_RAW_HEADER',
 'N0_PE_VIRTUAL',
 'N0_RVA',
 'N0_RVA_ALIAS',
 'N0_RVA_MISSING',
 'N0_STRING_ASCII',
 'N0_STRING_TERMINATOR',
 'N0_SYNTHETIC_CERT',
 'N0_TEST_CENSUS',
 'N0_TEST_KAT_SHA',
 'N0_TEST_POSITIVE',
 'N0_TEST_REFUSAL',
 'N1G_AGGREGATE_CAP',
 'N1G_ARRAY',
 'N1G_CONTRACT_CAP',
 'N1G_DIRECT_TARGET',
 'N1G_EDGE_CAP',
 'N1G_EXPORT_HOLE',
 'N1G_EXTRA_UNREACHED',
 'N1G_FORWARD_CYCLE',
 'N1G_FORWARD_DEPTH',
 'N1G_FORWARD_SUM',
 'N1G_HELD_IDENTITY',
 'N1G_IMPORT_COUNT',
 'N1G_IMPORT_DUPLICATE',
 'N1G_IMPORT_EMPTY',
 'N1G_IMPORT_LANE_CAP',
 'N1G_IMPORT_SUM',
 'N1G_KEYS',
 'N1G_LANE',
 'N1G_MAP',
 'N1G_MISSING_NAME',
 'N1G_MISSING_ORDINAL',
 'N1G_MISSING_PHYSICAL',
 'N1G_MODULE',
 'N1G_NAME_ORDER',
 'N1G_NAME_SLOT',
 'N1G_NUMBER',
 'N1G_OWNER_ALIAS',
 'N1G_REACH_CAP',
 'N1G_ROLE',
 'N1G_ROOTS',
 'N1G_SCOPE',
 'N1G_SDK_ALIAS',
 'N1G_SDK_DEPENDENCY',
 'N1G_SELF_EXPORT',
 'N1G_SLOT_KIND',
 'N1G_SLOT_ORDER',
 'N1G_SYMBOL',
 'N1G_TEXT',
 'N1Q_AGGREGATE_CAP',
 'N1Q_CONTRACT_INSERT',
 'N1Q_EXPORT_HOLE',
 'N1Q_FORWARD_CYCLE',
 'N1Q_FORWARD_DEPTH',
 'N1Q_HELD_STRONG',
 'N1Q_LOGICAL',
 'N1Q_MISSING_NAME',
 'N1Q_MISSING_ORDINAL',
 'N1Q_PHYSICAL_INSERT',
 'N1Q_ROLE_OR_BODY_ALIAS',
 'N1Q_ROSTER_COUNT',
 'N1Q_ROSTER_ORDER',
 'N1Q_SDK_DEPENDENCY',
 'N1Q_STRONG_STOCK',
 'N1Q_UNRESOLVED_CAP',
 'N1_API_CONTRACT',
 'N1_BOUND_WITHOUT_ILT',
 'N1_CERT_OFFSET',
 'N1_DELAY_IAT_ALIGNMENT',
 'N1_DELAY_IAT_TERMINAL',
 'N1_DELAY_RVA_CLASS',
 'N1_DIRECTORY_CAP',
 'N1_DIRECTORY_PAIR',
 'N1_EXACT_ALIAS',
 'N1_EXPORT_COUNT',
 'N1_EXPORT_DIRECTORY',
 'N1_EXPORT_FLAGS',
 'N1_EXPORT_MODULE',
 'N1_EXPORT_NAME_ORDER',
 'N1_EXPORT_NAME_SLOT',
 'N1_EXPORT_NO_NAMES',
 'N1_FIXED_ROLE',
 'N1_FORWARDER_EXTENSION_ALIAS',
 'N1_FORWARDER_ORDINAL',
 'N1_FORWARDER_SHAPE',
 'N1_GLOBALPTR_SIZE',
 'N1_IAT_TERMINAL',
 'N1_IMPORT_CAP',
 'N1_IMPORT_DIRECTORY',
 'N1_IMPORT_DUPLICATE',
 'N1_IMPORT_NAME_MAP',
 'N1_IMPORT_SYMBOL_CAP',
 'N1_IMPORT_TERMINAL',
 'N1_MODULE_NAME',
 'N1_ORDINAL',
 'N1_PE_CLASS',
 'N1_PE_HEADER',
 'N1_PE_HEADER_EXTENT',
 'N1_PE_MZ',
 'N1_PE_SECTION',
 'N1_RANGE_ALIAS',
 'N1_RANGE_COUNT',
 'N1_RAW_HEADER',
 'N1_RESERVED_DIRECTORY',
 'N1_SELF_EXPORT',
 'N1_SELF_MODULE',
 'N1_SYMBOL_KEY',
 'N1_SYMBOL_NAME',
 'N1_THUNK_BASE',
 'N1_THUNK_BUDGET',
 'N1_THUNK_CAP_IAT',
 'N1_THUNK_RESERVED',
 'N1_THUNK_TERMINAL',
 'N1_VIRTUAL_ALIAS',
 'N1_VIRTUAL_MISSING',
 'N1_VIRTUAL_RANGE'
)
$code=78
try{
 Need ($script:authority-ceq'ADMITTED_N1Q_STOCK') 'AUTHORITY_UNADMITTED'
 Need ($env:GITHUB_REPOSITORY-ceq'strmt7/FlitzRAM' -and $env:GITHUB_REF-ceq'refs/heads/main' -and
  $env:GITHUB_ACTIONS-ceq'true' -and $env:GITHUB_EVENT_NAME-ceq'push' -and $env:GITHUB_ACTOR-ceq'strmt7' -and
  $env:GITHUB_TRIGGERING_ACTOR-ceq'strmt7' -and $env:GITHUB_RUN_ATTEMPT-ceq'1' -and
  $env:REPOSITORY_PRIVATE-ceq'false' -and $env:FLITZ_EXPECTED_PARENT-ceq$script:expectedParent -and
  $env:FLITZ_EVENT_BEFORE-ceq$script:expectedParent -and $env:FLITZ_EVENT_CREATED-ceq'false' -and
  $env:FLITZ_EVENT_DELETED-ceq'false' -and $env:FLITZ_EVENT_FORCED-ceq'false' -and
  $env:FLITZ_EVENT_HEAD_COMMIT-ceq$env:GITHUB_SHA -and $env:FLITZ_EVENT_FIRST-ceq$env:GITHUB_SHA -and
  $env:FLITZ_EVENT_SECOND_NULL-ceq'true' -and $env:GITHUB_SHA-cmatch'\A[a-f0-9]{64}\z' -and
  $env:GITHUB_SHA-cne$script:expectedParent -and $env:FLITZ_EXPECTED_HEAD-ceq$env:GITHUB_SHA -and
  $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'fixed-inert-stock-graph' -and
  $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7a-inert-pe-stock-graph.yml@refs/heads/main' -and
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
 Need ($total-eq42919644L -and $script:result.hashBytes-eq$total) 'STOCK_INITIAL_HASH_TOTAL'
 Repeat-Stock
 $script:result.phase='inert-parse'
 foreach($index in $fixedCandidateIndices){Observe-FixedCandidate $index}
 Need ($script:exportRows.Count-eq2 -and $script:candidateRows.Count-eq10 -and $script:rawCalls-eq10 -and
  $script:rawBytes-eq22283472L -and $script:rawClearKnown) 'FIXED_GRAPH_ROSTER'
 $script:result.phase='partial-graph'
 $script:result.accessRole='NONE'
 # The actual stock relation must use the literal false; synthetic identities forbidden.
 $script:graph=N1Q-PartialGraph ($script:candidateRows.ToArray()) $false
 Need ($script:graph.allFixedParsed -and $script:graph.bodyBytes-eq22283472L -and
  $script:graph.importSymbols-eq$script:candidateImports -and $script:graph.exportRows-eq$script:candidateExports -and
  $script:graph.edgeCount-eq$script:graph.edges.Length -and $script:graph.fileIdentity-ceq'UNASSESSED' -and
  $script:graph.physicalClosure-ceq'PARTIAL') 'FIXED_PARTIAL_GRAPH'
 $script:graphDigest=Graph-Digest $script:graph
 $counts=[ordered]@{DIRECT_RAW=0L;DIRECT_VIRTUAL=0L;FORWARD=0L;API_UNMAPPED=0L;PHYSICAL_UNOBSERVED=0L}
 foreach($e in $script:graph.edges){
  Need ($counts.Contains($e.kind)) 'GRAPH_RESULT_KIND';$counts[$e.kind]++
 }
 Repeat-Stock
 Need ($script:result.hashCalls-eq58 -and $script:result.hashBytes-eq151042404L -and
  $script:result.hashBytes-eq(3L*$total+22283472L) -and
  $script:result.knownHashAuxClose -and $script:graphHashKnown -and !$script:openUnknown -and $script:processMetadataKnown -and
  $script:certCalls-eq21 -and $script:certKnown-eq21 -and $script:certAuxKnown) 'STOCK_FINAL_HASH_TOTAL'
 $script:result.phase='complete';$code=0
}catch{
 if($script:result.predicate-ceq'NONE'){
  $m=$_.Exception.Message
  $script:result.predicate=if($m-cin$parserPredicates){$m}else{'UNEXPECTED'}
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
if($code-eq0 -and $script:purePass -and $script:knownClose -and $script:postClose -and $moduleKnown -and $script:graphHashKnown){
 
 [Console]::WriteLine(('RAM_R7A_N1Q_STOCK_PARTIAL PASS stock=16 prior_exact=16 raw_roles=10 raw_bytes=22283472 hashes={0} hash_bytes={1} imports={2} exports={3} edges={4} direct_raw={5} direct_virtual={6} forward={7} api_edges={8} unobserved_edges={9} api_contracts={10} unresolved_physical={11} graph_sha256={12} cert_calls=21 cert_known=21 cert_close=1 known_close=1 postclose=1 module_restored=1 graph_hash_close=1 file_identity=UNASSESSED physical_closure=PARTIAL windows_resolution=UNASSESSED dynamic_initializers=UNASSESSED loader=NO factory=NO native=NO target=NO device=NO rights=UNASSESSED' -f
  $script:result.hashCalls,$script:result.hashBytes,$script:graph.importSymbols,$script:graph.exportRows,$script:graph.edgeCount,
  $counts['DIRECT_RAW'],$counts['DIRECT_VIRTUAL'],$counts['FORWARD'],$counts['API_UNMAPPED'],$counts['PHYSICAL_UNOBSERVED'],
  $script:graph.unresolvedContracts.Length,$script:graph.unresolvedPhysical.Length,$script:graphDigest))
 return 0
}
$phase=if($script:result.phase-cin@('admission','engine','pure','security-cmdlet','stock','inert-parse','partial-graph','complete')){$script:result.phase}else{'OTHER'}
$predicate=if($script:result.predicate-cmatch'\A[A-Z_]{1,64}\z'){$script:result.predicate}else{'OTHER'}
$ordinal=0
 for($i=0;$i-lt$fixed.Length;$i++){if($fixed[$i][0]-ceq$script:result.accessRole){$ordinal=$i+1;break}}
 if($ordinal-eq0){for($i=0;$i-lt$runtime.Length;$i++){if($runtime[$i][0]-ceq$script:result.accessRole){$ordinal=$i+13;break}}}
if($code-ne0 -and $script:result.predicate-ceq'N1_RANGE_ALIAS' -and $null-ne$script:aliasDiagnostic -and
   $script:knownClose -and $script:postClose -and !$script:aliasProbeActive -and $script:rawClearKnown){
 $d=$script:aliasDiagnostic
 [Console]::WriteLine(('RAM_R7A_N1Q_STOCK_RANGE_DIAG raw_ordinal=4 call={0} cap={1} ranges={2} sorted_pair={3} left_matches={4} right_matches={5} left_ordinal={6} right_ordinal={7} left_kind={8} right_kind={9} left_extent={10} right_extent={11} overlap={12} same_start={13} same_end={14} left_contains={15} right_contains={16} predicate_sticky=1' -f
  $d.call,$d.cap,$d.count,$d.sortedPair,$d.leftMatches,$d.rightMatches,$d.leftOrdinal,$d.rightOrdinal,$d.leftKind,$d.rightKind,
  $d.leftExtent,$d.rightExtent,$d.overlap,[int]$d.sameStart,[int]$d.sameEnd,[int]$d.leftContains,[int]$d.rightContains))
 if($null-ne$script:aliasRelation -and $null-eq$script:aliasPe -and $null-eq$script:aliasOwners -and !$script:aliasOwnerKnown){
  $r=$script:aliasRelation
  [Console]::WriteLine(('RAM_R7A_N1Q_STOCK_OPTIONAL_RELATION raw_ordinal=4 left_descriptor={0} right_descriptor={1} left_field={2} right_field={3} same_descriptor={4} same_module={5} left_slots={6} right_slots={7} left_offset={8} right_offset={9} overlap_slots={10} left_terminal={11} right_terminal={12} underlying_equal={13} zero={14} nonzero={15} left_iat_equal={16} right_iat_equal={17} left_int_equal={18} right_int_equal={19} symbol_pairs={20} same_symbol={21} same_kind={22} both_terminal={23} terminal_mismatch={24} predicate_sticky=1' -f
   $r.leftDescriptor,$r.rightDescriptor,$r.leftField,$r.rightField,[int]$r.sameDescriptor,[int]$r.sameModule,
   $r.leftSlots,$r.rightSlots,$r.leftSlotOffset,$r.rightSlotOffset,$r.overlapSlots,[int]$r.leftTerminal,[int]$r.rightTerminal,
   $r.underlyingEqual,$r.zeros,$r.nonzeros,$r.leftIatEqual,$r.rightIatEqual,$r.leftIntEqual,$r.rightIntEqual,
   $r.symbolPairs,$r.sameSymbol,$r.sameKind,$r.bothTerminal,$r.terminalMismatch))
 }else{
  [Console]::WriteLine('RAM_R7A_N1Q_STOCK_OPTIONAL_RELATION unavailable=1 predicate_sticky=1')
 }
 if($null-ne$script:aliasBinding){
  $b=$script:aliasBinding
  [Console]::WriteLine(('RAM_R7A_N1Q_STOCK_BIAT_BINDING raw_ordinal=4 left_descriptor=1 right_descriptor=2 field=5 left_timestamp_zero={0} right_timestamp_zero={1} left_slots={2} right_slots={3} left_zero={4} right_zero={5} left_nonzero={6} right_nonzero={7} predicate_sticky=1' -f
   [int]$b.leftTimestampZero,[int]$b.rightTimestampZero,$b.leftSlots,$b.rightSlots,$b.leftZero,$b.rightZero,$b.leftNonzero,$b.rightNonzero))
 }else{
  [Console]::WriteLine('RAM_R7A_N1Q_STOCK_BIAT_BINDING unavailable=1 predicate_sticky=1')
 }
}
[Console]::WriteLine(('RAM_R7A_N1Q_STOCK_HOLD phase={0} predicate={1} stock_ordinal={2} pure={3} holders={4} hashes={5} raw_roles={6} known_close={7} postclose={8} module_restored={9} cert_calls={10} cert_known={11} cert_last={12} graph_hash_close={13} loader=NO factory=NO native=NO target=NO device=NO' -f
 $phase,$predicate,$ordinal,[int]$script:purePass,$script:held.Count,$script:result.hashCalls,$script:rawCalls,
 [int]$script:knownClose,[int]$script:postClose,[int]$moduleKnown,$script:certCalls,$script:certKnown,[int]$script:certAuxKnown,
 [int]$script:graphHashKnown))
return 78
