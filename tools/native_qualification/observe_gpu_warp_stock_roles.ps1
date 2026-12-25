# Original nonshipping WARP fixed UCRT archive metadata completion only.
# No module import, signature-provider call, compiler, linker, shader, device or runtime.
Microsoft.PowerShell.Core\Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Need([bool]$ok,[string]$reason){if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed admission predicate')}}
function Stamp([IO.FileInfo]$f){
    $f.Refresh()
    Need ($f.Exists -and (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) 'regular stable file'
    return ('{0}|{1}|{2}|{3}' -f $f.Length,$f.CreationTimeUtc.Ticks,$f.LastWriteTimeUtc.Ticks,[int]$f.Attributes)
}
function Parents([string]$p){
    $d=[IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($p));$n=0
    while($null -ne $d){
        $d.Refresh();Need ($d.Exists -and (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) 'exact non-reparse ancestor'
        $d=$d.Parent;$n++;Need ($n -le 16) 'ancestor bound'
    }
}
function Hash([IO.FileStream]$s,[long]$n){
    Need ($s.Length -eq $n) 'exact held extent'
    $s.Position=0;$h=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($s)).ToLowerInvariant()
    Need ($s.Position -eq $n -and $s.Length -eq $n) 'exact held read'
    return $h
}
function Hold([string]$p,[long]$n,[string]$sha,[string]$role){
    Parents $p;$f=[IO.FileInfo]::new($p);$stamp=Stamp $f
    Need ($f.Length -eq $n -and $n -gt 0 -and $n -le 32MB) 'exact selected role extent'
    $stream=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $hash=Hash $stream $n;Need ($hash -ceq $sha) 'exact selected role SHA'
        $row=[ordered]@{role=$role;bytes=$n;sha256=$hash;stamp=$stamp;repeat=$false}
        $script:held.Add([ordered]@{file=$f;stream=$stream;row=$row})
        return ,$row
    }catch{$stream.Dispose();throw}
}
function Repeat($heldRole){
    Need ((Hash $heldRole.stream $heldRole.row.bytes) -ceq $heldRole.row.sha256 -and (Stamp $heldRole.file) -ceq $heldRole.row.stamp) 'same exact held body'
    Parents $heldRole.file.FullName;$heldRole.row.repeat=$true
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
                    Need ($script:nonEffectiveCreatorOwner.Count -lt 64) 'bounded non-effective directory placeholder receipts'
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
function Stock-Role([string]$p,[string]$name,[long]$expectedBytes,[string]$expectedHash,[string]$version){
    Need ([IO.Path]::IsPathFullyQualified($p) -and [IO.Path]::GetFullPath($p) -ceq $p) 'exact stock path'
    Parents $p;$f=[IO.FileInfo]::new($p);$stamp=Stamp $f;$n=$f.Length
    Need ($n -gt 0 -and $n -le 32MB -and $script:stockBytes+$n -le 192MB -and $script:stock.Count -lt 64) 'bounded selected stock extent'
    Need ($expectedBytes -eq 0 -or $n -eq $expectedBytes) 'exact prior selected stock extent'
    $access=Stock-Access $f 'selected-stock-file'
    $fh=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $hash=Hash $fh $n
        Need ($expectedHash -ceq '' -or $hash -ceq $expectedHash) 'exact prior selected stock hash'
        $actualVersion=[Diagnostics.FileVersionInfo]::GetVersionInfo($p).FileVersion
        Need ($version -ceq '' -or $actualVersion -ceq $version) 'exact prior stock version'
        Need ($null -eq $actualVersion -or $actualVersion -ceq '' -or $actualVersion -cmatch '^[\x20-\x7e]{1,160}$') 'bounded stock version'
        $entry=[ordered]@{role=$name;bytes=$n;sha256=$hash;stamp=$stamp;owner=$access.owner;aclSha256=$access.sha256;fileVersion=$actualVersion;repeat=$false}
        $h=[ordered]@{file=$f;stream=$fh;row=$entry}
        $script:stock.Add($h);$script:stockRows.Add($entry);$script:stockBytes+=$n
        return ,$h
    }catch{$fh.Dispose();throw}
}
function Repeat-Stock($h){
    Repeat $h
    $a=Stock-Access $h.file 'repeat-stock-file'
    Need ($a.owner -ceq $h.row.owner -and $a.sha256 -ceq $h.row.aclSha256 -and [Diagnostics.FileVersionInfo]::GetVersionInfo($h.file.FullName).FileVersion -ceq $h.row.fileVersion) 'same held stock ACL and version'
}
function Failure-Type($e){
    $name=$e.Exception.GetType().FullName
    return $(if($name -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$name}else{'OTHER'})
}
$held=[Collections.Generic.List[object]]::new()
$sourceRows=[Collections.Generic.List[object]]::new()
$stock=[Collections.Generic.List[object]]::new()
$stockRows=[Collections.Generic.List[object]]::new()
$nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$stockBytes=0L;$reserved=0L
$psRoot='C:\Program Files\PowerShell\7'
$PSModuleAutoLoadingPreference='None'
$result=[ordered]@{schema='FLITZ_RAM_WARP_UCRT_ARCHIVE_METADATA_R1B';status='HOLD';phase='host';source=$env:GITHUB_SHA;
    image=$env:ImageVersion;predicate=$null;accessRole=$null;deniedAccess=$null;sourceRoles=@();stockRoles=@();
    directory=$null;archive=$null;nonEffectiveCreatorOwner=@();postFailures=@();reservedBytes=0L;observedBytes=0L;
    priorSelectedPlusEngineBytes=109150118L;combinedAggregateBound=192MB;combinedObservedBytes=$null;
    stockSignatureProvider='NO';futureRoleAdmission='UNASSESSED';
    compiler='NO';link='NO';shader='NO';device='NO';runtime='NO';driver='NO';policy='NO';artifactUpload='NO';
    SDKDistributionRights='UNASSESSED';completeLoaderGraph='UNASSESSED';SACOn='UNASSESSED';physical='NO'}
$postFailures=[Collections.Generic.List[object]]::new()
try{
    Need ($IsWindows -and [Environment]::Is64BitProcess -and $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and
        [Environment]::OSVersion.Version.Build -eq 26100 -and $env:ImageOS -ceq 'win25-vs2026' -and $env:ImageVersion -ceq '20261213.340.1') 'exact prior genuine standard hosted image'
    Need ($env:GITHUB_REPOSITORY -ceq 'strmt7/FlitzRAM' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and
        $env:GITHUB_ACTOR -ceq 'strmt7' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and
        $env:REPOSITORY_PRIVATE -ceq 'false' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:RUNNER_OS -ceq 'Windows' -and
        $env:RUNNER_ARCH -ceq 'X64' -and $env:GITHUB_SHA -cmatch '^[0-9a-f]{64}$' -and
        $env:GITHUB_WORKFLOW_SHA -ceq $env:GITHUB_SHA -and $env:EXPECTED_MAIN -ceq $env:GITHUB_SHA) 'exact owner manual public stock main'
    Need ([string]::Equals($env:SystemRoot,'C:\Windows',[StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals($env:windir,'C:\Windows',[StringComparison]::OrdinalIgnoreCase)) 'exact current Windows roots'
    foreach($n in @('DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','CORECLR_ENABLE_PROFILING','CORECLR_PROFILER',
        'CORECLR_PROFILER_PATH','CORECLR_PROFILER_PATH_32','CORECLR_PROFILER_PATH_64','COR_ENABLE_PROFILING','COR_PROFILER',
        'COR_PROFILER_PATH','COR_PROFILER_PATH_32','COR_PROFILER_PATH_64','DEVPATH','__COMPAT_LAYER')){
        Need ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($n,'Process'))) 'no named startup injection selectors'
    }
    $result.phase='source'
    $source=[IO.Path]::Combine([IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\'),'research\adaptive_page')
    $specs=@(
        @('gpu_compact_d3d12.hpp',17110,'05187a50728ffd597b7c83e46a19f7a4370b9520a6ada7ea85a43fc6f8ab100f'),
        @('gpu_compact_predecessor.hlsl',5090,'400112e7e335578e8d859de556053bd81d35783951523a523e7728741ad892ed'),
        @('gpu_compact_predecessor.hpp',9504,'9994f36bfa8c01718e69e4c0a7e77fbfaef10462861cae6253f770699433d06f'),
        @('owned_adaptive_page.hpp',122857,'cec43822ccbc2d85b0e841a3344c54ca2540993cadd2ab4257bb52167b291d03')
    )
    foreach($spec in $specs){$sourceRows.Add((Hold ([IO.Path]::Combine($source,$spec[0])) $spec[1] $spec[2] $spec[0]))}
    $result.phase='stock-engine'
    [void](Stock-Access ([IO.DirectoryInfo]::new($psRoot)) 'stock-powershell-root')
    [void](Stock-Access ([IO.DirectoryInfo]::new([IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security'))) 'stock-security-module-root')
    Need ($ExecutionContext.SessionState.LanguageMode.ToString() -ceq 'FullLanguage' -and
        [string]::Equals($PSHOME,$psRoot,[StringComparison]::OrdinalIgnoreCase)) 'exact ordinary stock PowerShell home'
    $proc=[Diagnostics.Process]::GetCurrentProcess()
    try{
        Need ($proc.Id -eq $PID -and [string]::Equals($proc.MainModule.FileName,[IO.Path]::Combine($psRoot,'pwsh.exe'),
            [StringComparison]::OrdinalIgnoreCase)) 'exact loaded stock engine'
    }finally{$proc.Dispose()}
    Need ([string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,
        [IO.Path]::Combine($psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'exact loaded stock SMA'
    $engineSpecs=@(
        @('pwsh.exe',301344,'d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734','7.6.11.500','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'),
        @('System.Management.Automation.dll',19674936,'f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf','7.6.11.500','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'),
        @('Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1',15415,'fcf6ceab40a322289e03dbbf5ec67b66f0d1e28b3fa36c17d24aba58cf0fb1e0','','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'),
        @('Microsoft.PowerShell.Security.dll',345888,'d74f408d35e40acbecdd44901ec9cf203ad7ecfc8bf11d4fbf8918a7f08f1651','7.6.11.500','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'),
        @('Modules\Microsoft.PowerShell.Security\Security.types.ps1xml',20149,'0f6fbb5936c00f2dd5a572158c8bc6984037ad0b88d11a342dbf9156e7c0f871','','S-1-5-18','240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e')
    )
    foreach($spec in $engineSpecs){
        Need ($spec[1] -gt 0 -and $reserved -le (192MB-$spec[1])) 'bounded exact engine reservation'
        $reserved+=$spec[1]
        $h=Stock-Role ([IO.Path]::Combine($psRoot,$spec[0])) $spec[0] $spec[1] $spec[2] $spec[3]
        Need ($h.row.owner -ceq $spec[4] -and $h.row.aclSha256 -ceq $spec[5]) 'exact prior engine owner and ACL'
        if($spec[3] -ceq ''){Need ($null -eq $h.row.fileVersion -or $h.row.fileVersion -ceq '') 'exact prior engine metadata version absent'}
    }
    Need ($reserved -eq $stockBytes) 'exact prior engine reserved extent'
    # Prior actual cumulative extent contains 35 observed selected stock roles
    # plus these five exact engine bodies; no repeat of the 35 selected roles here.
    $result.phase='fixed-ucrt-root'
    $root='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\ucrt\x64'
    $path=[IO.Path]::Combine($root,'libucrt.lib')
    Need ([IO.Path]::IsPathFullyQualified($path) -and [IO.Path]::GetFullPath($path) -ceq $path) 'exact fixed UCRT archive path'
    Parents $path
    $access=Stock-Access ([IO.DirectoryInfo]::new($root)) 'sdk-ucrt-lib'
    Need ($access.owner -ceq 'S-1-5-18' -and
        $access.sha256 -ceq '52b8277d44877e0515f42a033473ef75491917bc9ea53704ba16698e06a33767') 'exact prior observed UCRT root owner and ACL'
    $result.directory=[ordered]@{role='sdk-ucrt-lib';owner=$access.owner;aclSha256=$access.sha256;repeat=$false}
    $result.phase='fixed-ucrt-held-extent'
    $result.archive=[ordered]@{role='sdk-ucrt-lib/libucrt.lib';presence='UNASSESSED';observedExtent=$null;stamp=$null;
        owner=$null;aclSha256=$null;bound=$null;reservedBytes=0L;heldRole=$null;archiveMagic=$null}
    $row=$result.archive
    $file=[IO.FileInfo]::new($path);$stamp=Stamp $file
    $row.presence='PRESENT'
    $access=Stock-Access $file 'sdk-ucrt-lib/libucrt.lib'
    Need ($access.owner -ceq 'S-1-5-18' -and
        $access.sha256 -ceq '240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e') 'same protected SDK archive file ACL and owner'
    $fh=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $n=$fh.Length
        Need ((Stamp $file) -ceq $stamp -and $file.Length -eq $n) 'exact current held UCRT archive extent'
        $row.observedExtent=$n;$row.stamp=$stamp;$row.owner=$access.owner;$row.aclSha256=$access.sha256
        # The previous cumulative observation already includes the exact five
        # engine roles. Do not double-charge them in the historical union.
        # Current invocation accounting separately retains its engine extent.
        $cap=192MB-$result.priorSelectedPlusEngineBytes
        $row.bound=$cap
        Need ($cap -eq 92176474L -and $n -ge 8 -and $n -le $cap -and $reserved -le (192MB-$n)) 'fixed UCRT extent within prior cumulative budget'
        # No body read before exact held extent, protected ACL and reservation.
        $reserved+=$n;$row.reservedBytes=$n
        $result.phase='fixed-ucrt-held-body'
        $hash=Hash $fh $n
        $actualVersion=[Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion
        Need ($null -eq $actualVersion -or $actualVersion -ceq '') 'normal archive version absent'
        $entry=[ordered]@{role=$row.role;bytes=$n;sha256=$hash;stamp=$stamp;owner=$access.owner;
            aclSha256=$access.sha256;fileVersion=$actualVersion;repeat=$false}
        $h=[ordered]@{file=$file;stream=$fh;row=$entry}
        $stock.Add($h);$stockRows.Add($entry);$stockBytes+=$n;$row.heldRole=$entry
        $fh=$null
        $header=[byte[]]::new(8);$h.stream.Position=0;$h.stream.ReadExactly($header,0,8)
        Need ([Convert]::ToHexString($header) -ceq '213C617263683E0A') 'selected normal COFF archive magic'
        $row.archiveMagic='NORMAL_ARCHIVE'
        $result.combinedObservedBytes=$result.priorSelectedPlusEngineBytes+$n
        Need ($result.combinedObservedBytes -le $result.combinedAggregateBound) 'exact cumulative observed role union extent'
        $result.status='OBSERVED_FIXED_UCRT_ARCHIVE_METADATA'
        $result.phase='complete';$result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
    }finally{if($null -ne $fh){$fh.Dispose()}}
}catch{
    $result.failureType=Failure-Type $_
    $result.hresult=[int]$_.Exception.HResult
}finally{
    $firstPredicate=$result.predicate;$firstPhase=$result.phase;$firstAccess=$result.accessRole;$firstDenied=$result.deniedAccess
    foreach($h in $stock){
        try{Repeat-Stock $h}catch{
            $result.status='HOLD';$postFailures.Add([ordered]@{role=$h.row.role;hresult=[int]$_.Exception.HResult;predicate=$result.predicate})
        }finally{$h.stream.Dispose()}
    }
    foreach($h in $held){
        try{Repeat $h}catch{
            $result.status='HOLD';$postFailures.Add([ordered]@{role=$h.row.role;hresult=[int]$_.Exception.HResult;predicate=$result.predicate})
        }finally{$h.stream.Dispose()}
    }
    if($null -ne $result.directory){
        try{
            Parents $path
            $a=Stock-Access ([IO.DirectoryInfo]::new($root)) 'sdk-ucrt-lib'
            Need ($a.owner -ceq $result.directory.owner -and $a.sha256 -ceq $result.directory.aclSha256) 'same selected directory owner and ACL'
            $result.directory.repeat=$true
        }catch{
            $result.status='HOLD';$postFailures.Add([ordered]@{role='sdk-ucrt-lib';hresult=[int]$_.Exception.HResult;predicate=$result.predicate})
        }
    }
    $result.phase=$firstPhase;$result.predicate=$firstPredicate;$result.accessRole=$firstAccess;$result.deniedAccess=$firstDenied
    $result.sourceRoles=$sourceRows.ToArray();$result.stockRoles=$stockRows.ToArray()
    $result.nonEffectiveCreatorOwner=$nonEffectiveCreatorOwner.ToArray()
    $result.postFailures=$postFailures.ToArray();$result.reservedBytes=$reserved;$result.observedBytes=$stockBytes
}
$line=[System.Text.Json.JsonSerializer]::Serialize([object]$result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new())
if([Text.Encoding]::UTF8.GetByteCount($line) -gt 64KB){throw [InvalidOperationException]::new('fixed stock typed receipt extent HOLD')}
[Console]::WriteLine($line)
if($result.status -cne 'OBSERVED_FIXED_UCRT_ARCHIVE_METADATA'){throw [InvalidOperationException]::new('fixed UCRT archive metadata HOLD')}
