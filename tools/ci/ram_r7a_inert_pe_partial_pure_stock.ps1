# Original fixed R7a N1Q partial inert synthetic PE relation and engine custody.
# Exact prior four managed/engine bodies; last two ACLs are current protected
# observations, not prior ACL pins. No provider DLL/body, compiler, linker,
# tool child, loader, target, factory, validator, DllMain, device or rights.
param([string]$n0Source,[string]$peSource,[string]$graphSource,[string]$fixtureSource,[string]$partialSource,[string]$partialFixtureSource)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_PURE_N1Q_PARTIAL'
$script:expectedParent='c06fa003d09e6da1bfca90e8cc626ba46aa96102faa362d7f204a7528d2ddf67'
$script:result=[ordered]@{phase='admission';predicate='NONE';accessRole='NONE';deniedAccess=$null;hashCalls=0;hashBytes=0L;knownHashAuxClose=$false}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:psRoot='C:\Program Files\PowerShell\7'
$roots=@{'engine'=$script:psRoot}
$script:stockOpenUnknown=$false
$script:stockKnown=$false;$script:stockPost=$false;$script:stockPure=$false
$script:processMetadataKnown=$false
$script:failureClass='NONE';$script:failureInner='NONE'
$script:rootProof=$null
$utf8=[Text.UTF8Encoding]::new($false,$true)
function Need([bool]$ok,[string]$reason){if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7a N1 inert pure predicate')}}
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

function Pure-ExceptionClass($exceptionValue){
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
function Engine-Version([string]$path,[bool]$prior){
    $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($path)
    if($prior){return $v.FileVersion}
    return $v.FileVersionRaw.ToString()
}
function Observe-EngineRoot {
    Chain ([IO.Path]::Combine($script:psRoot,'closed-role'))
    $d=[IO.DirectoryInfo]::new($script:psRoot);$a=Stock-Access $d 'engine';$d.Refresh()
    $observed=@($d.CreationTimeUtc.Ticks,[long]$d.Attributes,$a.owner,$a.sha256)-join ':'
    if($null-eq$script:rootProof){$script:rootProof=$observed}
    else{Need ($script:rootProof-ceq$observed) 'STOCK_ROOT_REPEAT'}
}
function Observe-Loaded {
    $proc=$null;$known=$false
    $script:processMetadataKnown=$false
    try{
        $proc=[Diagnostics.Process]::GetCurrentProcess()
        Need ($proc.Id-eq$PID -and [string]::Equals($proc.MainModule.FileName,[IO.Path]::Combine($script:psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_ENGINE_PATH'
    }finally{
        try{if($null-ne$proc){$proc.Dispose();$known=$true}}catch{}
        $script:processMetadataKnown=$known
    }
    Need $script:processMetadataKnown 'PROCESS_METADATA_CLOSE'
    $observed=@(
        @([System.Management.Automation.Language.Parser].Assembly,'System.Management.Automation.dll'),
        @([System.Text.Json.JsonSerializer].Assembly,'System.Text.Json.dll'),
        @([object].Assembly,'System.Private.CoreLib.dll')
    )
    for($i=0;$i-lt$observed.Count;$i++){
        $assembly=$observed[$i][0];$leaf=$observed[$i][1]
        Need ([string]::Equals($assembly.Location,[IO.Path]::Combine($script:psRoot,$leaf),[StringComparison]::OrdinalIgnoreCase) -and
              $assembly.GetName().Name-ceq[IO.Path]::GetFileNameWithoutExtension($leaf)) 'EXACT_LOADED_MANAGED_ROLE'
        $h=$script:held[$i+1]
        Need ($h.role-ceq('engine/'+$leaf) -and !$h.closeAttempted -and $null-ne$h.stream) 'LOADED_ROLE_HELD'
        $v=$assembly.GetName().Version.ToString()
        Need ($v-cmatch'\A[0-9]{1,5}(?:\.[0-9]{1,5}){3}\z' -and $v-ceq$h.expectedAssemblyVersion) 'MANAGED_VERSION'
        if($h.assemblyVersion-ceq''){$h.assemblyVersion=$v}
        else{Need ($h.assemblyVersion-ceq$v) 'MANAGED_VERSION_REPEAT'}
    }
}
$known=@(
    @('engine/pwsh.exe','engine','pwsh.exe',301344L,'d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500',''),
    @('engine/System.Management.Automation.dll','engine','System.Management.Automation.dll',19674936L,'f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e','7.6.11.500','7.6.0.500'),
    @('engine/System.Text.Json.dll','engine','System.Text.Json.dll',1890088L,'e80afb8c02be74bed4bf51616fd1e796e516823d77cc58261f8727c06624d675','','','10.0.1626.57010','10.0.0.0'),
    @('engine/System.Private.CoreLib.dll','engine','System.Private.CoreLib.dll',16033616L,'d13612758547cc809930abb1c3ed60e147576b9d6805d4484c9778952b778a23','','','10.0.1626.57010','10.0.0.0')
)
function Acquire-Engine($spec,[int]$ordinal) {
    $prior=$ordinal-lt2;$role=$spec[0];$path=[IO.Path]::Combine($script:psRoot,$spec[2])
    Need ($ordinal-eq$script:held.Count -and $ordinal-lt4 -and $spec[1]-ceq'engine' -and $script:paths.Add($path)) 'FIXED_ENGINE_ROLE'
    $mark=Mark $path;$n=[long]$mark[0]
    Need ($n-gt0 -and $n-le32MB -and $n-eq$spec[3]) 'FIXED_ENGINE_EXTENT'
    Chain $path;$a=Stock-Access ([IO.FileInfo]::new($path)) $role
    Need (!$prior -or ($a.owner-ceq$spec[5] -and $a.sha256-ceq$spec[6])) 'PRIOR_ENGINE_ACL'
    $h=[pscustomobject]@{role=$role;path=$path;mark=$mark;bytes=$n;sha='';owner=$a.owner;acl=$a.sha256;prior=$prior;
        fileVersion='';assemblyVersion='';expectedAssemblyVersion=$spec[8];stream=$null;closeAttempted=$false;retired=$false;post=$false}
    $script:held.Add($h);$script:stockOpenUnknown=$true
    $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $script:stockOpenUnknown=$false
    $h.sha=Hash $h.stream $n
    Need ((Same $h.mark (Mark $path)) -and ($h.sha-ceq$spec[4])) 'ENGINE_STRONG'
    $h.fileVersion=Engine-Version $path $prior
    Need ($null-ne$h.fileVersion -and $h.fileVersion.Length-gt0 -and $h.fileVersion.Length-le96 -and
          $h.fileVersion-cmatch'\A[0-9]{1,5}(?:\.[0-9]{1,8}){2,3}\z' -and ($h.fileVersion-ceq$spec[7])) 'ENGINE_FILE_VERSION'
    Access $path $role $h.owner $h.acl
}
function Repeat-Engine {
    Observe-EngineRoot
    Need ($script:held.Count-eq4 -and $script:paths.Count-eq4 -and !$script:stockOpenUnknown) 'ENGINE_ROSTER'
    foreach($h in $script:held){
        Need ($null-ne$h.stream -and !$h.closeAttempted -and (Same $h.mark (Mark $h.path)) -and $h.stream.Length-eq$h.bytes) 'ENGINE_REPEAT_MARK'
        Access $h.path $h.role $h.owner $h.acl
        Need ((Hash $h.stream $h.bytes)-ceq$h.sha -and (Same $h.mark (Mark $h.path)) -and
              (Engine-Version $h.path $h.prior)-ceq$h.fileVersion) 'ENGINE_REPEAT_BODY'
    }
}
function Source-Pin([string]$source,[int]$extent,[string]$sha){
    Need ($source.Length-gt0 -and $source[0]-ne[char]0xfeff -and $source.IndexOf([char]13)-lt0 -and
          $utf8.GetByteCount($source)-eq$extent) 'PURE_SOURCE_TEXT'
    $raw=$utf8.GetBytes($source)
    try{Need ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()-ceq$sha) 'PURE_SOURCE_STRONG'}
    finally{[Array]::Clear($raw,0,$raw.Length)}
}
$code=78
try{
    Need ($script:authority-ceq'ADMITTED_PURE_N1Q_PARTIAL') 'AUTHORITY_UNADMITTED'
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
          $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'pure-inert-pe-partial' -and
          $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7a-inert-pe-partial-pure.yml@refs/heads/main') 'EXACT_EVENT_GATE'
    $script:result.phase='image'
    $imageExact=($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
          [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
          [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
          $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and [Environment]::Version.ToString()-ceq'10.0.16' -and
          $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
          [string]::Equals($PSHOME,$roots['engine'],[StringComparison]::OrdinalIgnoreCase))
    if(!$imageExact){
        # Failure-only finite observations. No additional gate evaluation
        # on an accepted image, no new authority or raw path/version text.
        try{
            $runtime=[Environment]::Version
            $validRuntime=($runtime.Major-ge0 -and $runtime.Major-le65535 -and $runtime.Minor-ge0 -and $runtime.Minor-le65535 -and
                $runtime.Build-ge-1 -and $runtime.Build-le65535 -and $runtime.Revision-ge-1 -and $runtime.Revision-le65535)
            $major=-1;$minor=-1;$build=-1;$revision=-1
            if($validRuntime){$major=$runtime.Major;$minor=$runtime.Minor;$build=$runtime.Build;$revision=$runtime.Revision}
            [Console]::WriteLine(('RAM_R7A_N1Q_PARTIAL_IMAGE_DIAGNOSTIC known=1 os={0} image={1} arch={2} build={3} process64={4} ps={5} runtime={6} language={7} pshome={8} runtime_numeric={9} runtime_major={10} runtime_minor={11} runtime_build={12} runtime_revision={13}' -f
                [int]($env:ImageOS-ceq'win25-vs2026'),[int]($env:ImageVersion-ceq'20261213.340.1'),
                [int]([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64),
                [int]([Environment]::OSVersion.Version.Build-eq26100),[int]([Environment]::Is64BitProcess),
                [int]($PSVersionTable.PSVersion.ToString()-ceq'7.6.11'),[int]($runtime.ToString()-ceq'10.0.16'),
                [int]($ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage'),
                [int]([string]::Equals($PSHOME,$roots['engine'],[StringComparison]::OrdinalIgnoreCase)),
                [int]$validRuntime,$major,$minor,$build,$revision))
        }catch{[Console]::WriteLine('RAM_R7A_N1Q_PARTIAL_IMAGE_DIAGNOSTIC known=0')}
    }
    Need $imageExact 'EXACT_IMAGE_GATE'
    $script:result.phase='source-pin'
    Source-Pin $n0Source 10693 '637364cd71cb01afc80afb1aeb7fb21a566be62793cc42a8b3d9b3df7a96c71e'
    Source-Pin $peSource 17400 '1633a57592185b2c6d4e636952169b47089a4673f39f014850190bf10a4f746a'
    Source-Pin $graphSource 11448 '466b0a4bba759b0e466b72838a3cd58a04991b96ad8a04d09ba31ba809444535'
    Source-Pin $fixtureSource 15247 'd5302c9d4272c600ee7900e14ed7b15acab1ecdb1731450b97a77f216ee41f2c'
    Source-Pin $partialSource 10670 '35c6d809593c5a385154433d6ad1c2db0411c243f6b42c8e06a0609ce126225b'
    Source-Pin $partialFixtureSource 4290 'd6b6198f599dea43f81c45b7336bf49558d69c5b0a10e1abda6f4f3278a4b90d'
    $lf=[string][char]10
    $combined=$n0Source+$lf+$peSource+$lf+$graphSource+$lf+$fixtureSource+$lf+$partialSource+$lf+$partialFixtureSource+$lf+'$q=N1QT-Run;N1T-Need ($q.state-ceq''PASS'');[Console]::WriteLine(''RAM_R7A_N1Q_PARTIAL_PURE PASS synthetic_rows=3 logical=24576 edges=5 known_direct=1 unresolved_physical=1 altered_api=1 refused=12 file_identity=UNASSESSED stock=NO loader=NO factory=NO device=NO'')'+$lf
    Source-Pin $combined 70016 '25f52752c6c12dd56f56876b6fa29ff3199efa75b7c3390867598563f8173216'
    $tokens=$null;$errors=$null
    $ast=[System.Management.Automation.Language.Parser]::ParseInput($combined,[ref]$tokens,[ref]$errors)
    Need ($null-ne$ast -and $errors.Count-eq0 -and $tokens.Count-gt0 -and $tokens.Count-le40000) 'PURE_AST'
    $script:result.phase='stock'
    Observe-EngineRoot
    Need ($known.Count-eq4) 'FIXED_ENGINE_SPEC'
    for($i=0;$i-lt4;$i++){Acquire-Engine $known[$i] $i}
    Observe-Loaded
    Repeat-Engine
    $script:result.phase='synthetic'
    $block=[ScriptBlock]::Create($combined)
    $unwanted=& $block
    Need ($null-eq$unwanted) 'PURE_PIPELINE_OUTPUT'
    $script:result.phase='post-pure'
    Observe-Loaded
    Repeat-Engine
    $total=0L
    foreach($h in $script:held){$total+=$h.bytes}
    Need ($script:result.hashCalls-eq12 -and $script:result.hashBytes-eq3L*$total -and
          $script:result.knownHashAuxClose -and $script:processMetadataKnown) 'ENGINE_HASH_ROSTER'
    $script:stockPure=$true
    $code=0
}catch{
    $code=78
    if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED_PURE'}
    try{$script:failureClass=Pure-ExceptionClass $_.Exception;$script:failureInner=Pure-ExceptionClass $_.Exception.InnerException}catch{}
}finally{
    for($i=$script:held.Count-1;$i-ge0;$i--){
        $h=$script:held[$i]
        if($null-ne$h.stream -and !$h.closeAttempted){
            $h.closeAttempted=$true
            try{$h.stream.Dispose();$h.retired=$true}catch{$code=78}
        }
    }
    $retired=0;$post=0
    foreach($h in $script:held){
        if($h.retired){
            $retired++
            try{
                Need ((Same $h.mark (Mark $h.path)) -and
                      (Engine-Version $h.path $h.prior)-ceq$h.fileVersion) 'ENGINE_POST_CLOSE_MARK'
                Access $h.path $h.role $h.owner $h.acl
                $h.post=$true;$post++
            }catch{$code=78}
        }
    }
    $script:stockKnown=(!$script:stockOpenUnknown -and $script:held.Count-eq4 -and $retired-eq4)
    if($script:stockKnown -and $post-eq4){
        try{Observe-EngineRoot;$script:stockPost=$true}catch{$code=78}
    }
}
if($code-eq0 -and $script:stockPure -and $script:stockKnown -and $script:stockPost){
    foreach($h in $script:held){
        $kind=if($h.prior){'PRIOR_EXACT'}else{'PRIOR_BODY_CURRENT_ACL'}
        [Console]::WriteLine(('RAM_R7A_N1Q_PARTIAL_STOCK role={0} kind={1} bytes={2} sha256={3} file_version={4} assembly_version={5} retired=1 postclose=1' -f
            $h.role,$kind,$h.bytes,$h.sha,$h.fileVersion,$h.assemblyVersion))
    }
    [Console]::WriteLine(('RAM_R7A_N1Q_PARTIAL_STOCK_PURE PASS roles=4 prior_body=4 prior_acl=2 observed_acl=2 hashes={0} hash_bytes={1} known_close=1 postclose=1 powershell=7.6.11 runtime=10.0.16 full_loader=UNASSESSED native=NO target=NO loader=NO factory=NO device=NO' -f
        $script:result.hashCalls,$script:result.hashBytes))
    return 0
}
$predicate=if($script:result.predicate-cmatch'\A[A-Z_]{1,64}\z'){$script:result.predicate}else{'OTHER'}
[Console]::WriteLine(('RAM_R7A_N1Q_PARTIAL_STOCK_PURE HOLD phase={0} predicate={1} roles={2} hashes={3} known_close={4} postclose={5} pure={6} class={7} inner={8}' -f
    $script:result.phase,$predicate,$script:held.Count,$script:result.hashCalls,[int]$script:stockKnown,[int]$script:stockPost,[int]$script:stockPure,$script:failureClass,$script:failureInner))
return 78
