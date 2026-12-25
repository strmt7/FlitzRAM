# Original nonshipping standard public-hosted WARP tool/SDK metadata batch.
# No compiler, linker, shader, device, driver, runtime, installation or download.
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
function Require([bool]$ok,[string]$reason){Need $ok $reason}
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
function CommandIdentity([string]$qualified,[string]$name,[string]$module,[string]$dll){
    $found=@(Microsoft.PowerShell.Core\Get-Command -Name $qualified -ErrorAction Stop)
    Need ($found.Count -eq 1 -and $found[0] -is [System.Management.Automation.CmdletInfo] -and $found[0].Name -ceq $name -and $found[0].ModuleName -ceq $module) 'exact stock cmdlet identity'
    $c=$found[0]
    Need ([string]::Equals($c.ImplementingType.Assembly.Location,[IO.Path]::Combine($script:psRoot,$dll),[StringComparison]::OrdinalIgnoreCase)) 'exact stock cmdlet implementation'
    return $c
}
function Read-Pe($h){
    $b=[byte[]]::new([int]$h.row.bytes);$h.stream.Position=0;$h.stream.ReadExactly($b,0,$b.Length)
    $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()
    Need ($sha -ceq $h.row.sha256) 'exact PE held bytes'
    return ,(PeGeometry $b)
}
function Normal-SignerChain([Security.Cryptography.X509Certificates.X509Certificate2]$cert){
    $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
    try{
        $policy=$chain.ChainPolicy
        $policy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        $policy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $policy.VerificationFlags=[Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        $policy.TrustMode=[Security.Cryptography.X509Certificates.X509ChainTrustMode]::System
        $policy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(15)
        [void]$policy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $valid=$chain.Build($cert)
        $ms=$watch.ElapsedMilliseconds
        Require ($chain.ChainElements.Count -gt 0 -and $chain.ChainElements.Count -le 12 -and $chain.ChainStatus.Count -le 24) 'bounded signer chain'
        $chainRows=[Collections.Generic.List[object]]::new()
        $flags=[Collections.Generic.List[string]]::new()
        foreach($statusRow in $chain.ChainStatus){$flags.Add($statusRow.Status.ToString())}
        foreach($element in $chain.ChainElements){
            $m=CertMetadata $element.Certificate
            Require ($element.ChainElementStatus.Count -le 24) 'bounded chain element statuses'
            $elementFlags=[Collections.Generic.List[string]]::new()
            foreach($statusRow in $element.ChainElementStatus){$elementFlags.Add($statusRow.Status.ToString())}
            $chainRows.Add([ordered]@{simpleName=$m.simpleName;derSHA256=$m.derSHA256;flags=$elementFlags.ToArray()})
        }
        return ,([ordered]@{valid=$valid;elapsedMilliseconds=$ms;flags=$flags.ToArray();elements=$chainRows.ToArray();policy='ONLINE_EXCLUDE_ROOT_NO_FLAG_SYSTEM_CODE_SIGNING'})
    }finally{$chain.Dispose()}
}
function CertMetadata([Security.Cryptography.X509Certificates.X509Certificate2]$cert){
    Require ($null -ne $cert) 'selected stock certificate present'
    $der=$cert.RawData
    Require ($der -is [byte[]] -and $der.Length -gt 0 -and $der.Length -le 1MB) 'bounded selected certificate extent'
    $name=$cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
    $issuerName=$cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$true)
    $subject=$cert.Subject;$issuer=$cert.Issuer;$thumb=$cert.Thumbprint
    foreach($value in @($name,$issuerName,$subject,$issuer)){
        Require ($value -is [string] -and $value -cmatch '^[\x20-\x7E]{1,512}$') 'bounded printable selected certificate field'
    }
    Require ($thumb -is [string] -and $thumb -cmatch '^[0-9A-Fa-f]{40}$') 'bounded selected certificate thumbprint'
    $from=$cert.NotBefore.ToUniversalTime().Ticks;$until=$cert.NotAfter.ToUniversalTime().Ticks
    Require ($from -gt 0 -and $until -gt $from) 'selected certificate date geometry'
    return ,([ordered]@{simpleName=$name;issuerSimpleName=$issuerName;subject=$subject;issuer=$issuer;thumbprintSHA1=$thumb.ToUpperInvariant();derBytes=$der.Length;derSHA256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($der)).ToLowerInvariant();notBeforeUtcTicks=$from;notAfterUtcTicks=$until})
}
function PeU16([byte[]]$b,[long]$at){
    Require ($at -ge 0 -and $at -le $b.LongLength-2) 'bounded PE u16'
    return [long][BitConverter]::ToUInt16($b,[int]$at)
}
function PeU32([byte[]]$b,[long]$at){
    Require ($at -ge 0 -and $at -le $b.LongLength-4) 'bounded PE u32'
    return [long][BitConverter]::ToUInt32($b,[int]$at)
}
function PeMap([byte[]]$b,$sections,[long]$headers,[long]$rva,[long]$n){
    Require ($rva -ge 0 -and $n -gt 0 -and $rva+$n -le 4294967296L) 'bounded PE RVA interval'
    if($rva -lt $headers){
        Require ($rva+$n -le $headers -and $rva+$n -le $b.LongLength) 'header-backed RVA interval'
        return $rva
    }
    $count=0;$off=-1L
    foreach($z in $sections){
        if($rva -ge $z.va -and $rva-$z.va -lt $z.span){
            $delta=$rva-$z.va
            Require ($delta+$n -le $z.rawSize -and $z.raw+$delta+$n -le $b.LongLength) 'RVA wholly raw-backed'
            $off=$z.raw+$delta;$count++
        }
    }
    Require ($count -eq 1) 'exact unique RVA mapping'
    return $off
}
function PeName([byte[]]$b,$sections,[long]$headers,[long]$rva){
    $nameBytes=[Collections.Generic.List[byte]]::new()
    for($i=0;$i -le 128;$i++){
        $v=$b[(PeMap $b $sections $headers ($rva+$i) 1)]
        if($v -eq 0){
            $name=[Text.Encoding]::ASCII.GetString($nameBytes.ToArray())
            Require ($name -match '\A[A-Za-z0-9._-]{1,124}\.dll\z') 'bounded nominal DLL import name'
            return $name.ToLowerInvariant()
        }
        Require ($v -ge 32 -and $v -le 126 -and $i -lt 128) 'bounded ASCII PE name'
        $nameBytes.Add($v)
    }
    Require $false 'PE name termination'
}
function PeImports([byte[]]$b,$sections,[long]$headers,[long]$rva,[long]$size,[bool]$delay){
    Require (($rva -eq 0) -eq ($size -eq 0)) 'consistent import directory extent'
    $list=[Collections.Generic.List[string]]::new()
    if($rva -eq 0){return ,$list.ToArray()}
    $width=if($delay){32}else{20}
    Require ($size -ge $width -and $size -le 1MB) 'bounded import directory'
    $null=PeMap $b $sections $headers $rva $size
    $terminated=$false
    for($i=0;$i -lt 512 -and ($i+1)*$width -le $size;$i++){
        $off=PeMap $b $sections $headers ($rva+$i*$width) $width
        $any=$false
        for($k=0;$k -lt $width;$k+=4){if((PeU32 $b ($off+$k)) -ne 0){$any=$true}}
        if(!$any){$terminated=$true;break}
        if($delay){
            Require ((PeU32 $b $off) -eq 1) 'delay descriptor RVA form only'
            $nameRva=PeU32 $b ($off+4)
        }else{$nameRva=PeU32 $b ($off+12)}
        Require ($nameRva -gt 0) 'nonzero import name RVA'
        $list.Add((PeName $b $sections $headers $nameRva))
    }
    Require $terminated 'bounded import descriptor terminator'
    return ,$list.ToArray()
}
function PeGeometry([byte[]]$b){
    Require ([BitConverter]::IsLittleEndian -and $b.LongLength -ge 64 -and $b.LongLength -le 128MB -and (PeU16 $b 0) -eq 23117) 'exact supported DOS extent'
    $pe=PeU32 $b 60
    Require ($pe -ge 64 -and $pe+24 -le $b.LongLength -and (PeU32 $b $pe) -eq 17744) 'bounded PE signature'
    $machine=PeU16 $b ($pe+4);$count=PeU16 $b ($pe+6);$optSize=PeU16 $b ($pe+20)
    $opt=$pe+24;$table=$opt+$optSize
    Require ($machine -eq 34404 -and $count -ge 1 -and $count -le 96 -and $optSize -ge 112 -and $table+40*$count -le $b.LongLength -and (PeU16 $b $opt) -eq 523) 'bounded x64 PE32+ section table'
    $headers=PeU32 $b ($opt+60);$sizeImage=PeU32 $b ($opt+56);$dirs=PeU32 $b ($opt+108)
    Require ($headers -ge $table+40*$count -and $headers -le $b.LongLength -and $sizeImage -ge $headers -and $dirs -ge 14 -and $dirs -le 16 -and 112+8*$dirs -le $optSize) 'exact PE header and directory extent'
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){
        $at=$table+40*$i
        $vs=PeU32 $b ($at+8);$va=PeU32 $b ($at+12);$rs=PeU32 $b ($at+16);$raw=PeU32 $b ($at+20)
        $span=[Math]::Max($vs,$rs)
        Require ($span -gt 0 -and $va -ge $headers -and $va+$span -le $sizeImage) 'bounded nonheader virtual section'
        Require ($rs -eq 0 -or ($raw -ge $headers -and $raw+$rs -le $b.LongLength)) 'bounded raw section'
        foreach($old in $sections){
            Require ($va+$span -le $old.va -or $old.va+$old.span -le $va) 'disjoint virtual sections'
            Require ($rs -eq 0 -or $old.rawSize -eq 0 -or $raw+$rs -le $old.raw -or $old.raw+$old.rawSize -le $raw) 'disjoint raw sections'
        }
        $sections.Add(@{va=$va;span=$span;raw=$raw;rawSize=$rs})
    }
    $impR=PeU32 $b ($opt+120);$impN=PeU32 $b ($opt+124)
    $delayR=PeU32 $b ($opt+216);$delayN=PeU32 $b ($opt+220)
    $imp=PeImports $b $sections $headers $impR $impN $false
    $delay=PeImports $b $sections $headers $delayR $delayN $true
    $certAt=PeU32 $b ($opt+144);$certN=PeU32 $b ($opt+148)
    Require (($certAt -eq 0) -eq ($certN -eq 0)) 'consistent certificate file extent'
    $certRows=[Collections.Generic.List[object]]::new()
    if($certN -gt 0){
        Require ($certAt -ge $headers -and ($certAt % 8) -eq 0 -and $certN -le 8MB -and $certAt+$certN -le $b.LongLength) 'bounded attribute certificate file interval'
        foreach($z in $sections){Require ($z.rawSize -eq 0 -or $z.raw+$z.rawSize -le $certAt -or $certAt+$certN -le $z.raw) 'certificate file interval disjoint image raw'}
        $pos=$certAt;$end=$certAt+$certN
        while($pos -lt $end){
            Require ($certRows.Count -lt 16 -and $pos+8 -le $end) 'bounded WIN_CERTIFICATE roster'
            $len=PeU32 $b $pos;$rev=PeU16 $b ($pos+4);$kind=PeU16 $b ($pos+6)
            $aligned=$len+((8-($len % 8)) % 8)
            Require ($len -ge 8 -and $pos+$aligned -le $end) 'bounded aligned WIN_CERTIFICATE'
            $certRows.Add([ordered]@{bytes=$len;revision=$rev;certificateType=$kind})
            $pos+=$aligned
        }
        Require ($pos -eq $end) 'complete certificate geometry'
    }
    return ,([ordered]@{machine=$machine;sections=$count;imports=$imp;delayImports=$delay;certificateBytes=$certN;certificates=$certRows.ToArray();signer='UNASSESSED';trust='UNASSESSED';dependencyClosure='UNASSESSED'})
}
function Failure-Type($e){
    $name=$e.Exception.GetType().FullName
    return $(if($name -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$name}else{'OTHER'})
}
function Observe-Signature($h,$command,$observation){
    $sig=$null
    try{
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $received=@(& $command -LiteralPath $h.file.FullName -ErrorAction Stop)
        Need ($received.Count -eq 1 -and $received[0] -is [System.Management.Automation.Signature] -and
            $watch.ElapsedMilliseconds -le 30000) 'one bounded stock role signature observation'
        $sig=$received[0]
        Need ([string]::Equals($sig.Path,$h.file.FullName,[StringComparison]::OrdinalIgnoreCase) -and
            $sig.Status -is [System.Management.Automation.SignatureStatus] -and
            $sig.SignatureType -is [System.Management.Automation.SignatureType]) 'exact selected stock signature identity'
        $observation.signature=[ordered]@{status=$sig.Status.ToString();kind=$sig.SignatureType.ToString();signer=$null;chain=$null}
        if($sig.SignerCertificate -is [Security.Cryptography.X509Certificates.X509Certificate2]){
            $observation.signature.signer=CertMetadata $sig.SignerCertificate
        }
        Need ($observation.signature.status -ceq 'Valid' -and
            $observation.signature.kind -cin @('Authenticode','Catalog') -and
            $null -ne $observation.signature.signer) 'ordinary selected signature valid'
        $observation.signature.chain=Normal-SignerChain $sig.SignerCertificate
        $c=$observation.signature.chain
        Need ($c.valid -and $c.elapsedMilliseconds -le 30000 -and $c.flags.Count -eq 0) 'ordinary current online chain valid'
        foreach($element in $c.elements){Need ($element.flags.Count -eq 0) 'ordinary chain element statuses empty'}
        # Observation only: this does not accept a leaf, publisher, chain,
        # role or loader for a later compiler or runtime.
    }finally{
        if($null -ne $sig){
            if($null -ne $sig.SignerCertificate){$sig.SignerCertificate.Dispose()}
            if($null -ne $sig.TimeStamperCertificate -and ![object]::ReferenceEquals($sig.TimeStamperCertificate,$sig.SignerCertificate)){$sig.TimeStamperCertificate.Dispose()}
        }
    }
}
$held=[Collections.Generic.List[object]]::new()
$sourceRows=[Collections.Generic.List[object]]::new()
$stock=[Collections.Generic.List[object]]::new()
$stockRows=[Collections.Generic.List[object]]::new()
$nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$directoryRows=[Collections.Generic.List[object]]::new()
$observations=[Collections.Generic.List[object]]::new()
$stockBytes=0L;$reserved=0L
$psRoot='C:\Program Files\PowerShell\7'
$oldModulePath=$env:PSModulePath
$PSModuleAutoLoadingPreference='None'
$modulePathChanged=$false
$result=[ordered]@{schema='FLITZ_RAM_WARP_STOCK_METADATA_R1';status='HOLD';phase='host';source=$env:GITHUB_SHA;
    image=$env:ImageVersion;predicate=$null;accessRole=$null;deniedAccess=$null;sourceRoles=@();stockRoles=@();
    directories=@();observations=@();nonEffectiveCreatorOwner=@();postFailures=@();reservedBytes=0L;observedBytes=0L;
    trustScope='ORDINARY_STOCK_PROVIDER_AND_CURRENT_ONLINE_CHAIN';futureRoleAdmission='UNASSESSED';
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
    $result.phase='stock-signature-cmdlet'
    $env:PSModulePath=[IO.Path]::Combine($psRoot,'Modules');$modulePathChanged=$true
    $import=CommandIdentity 'Microsoft.PowerShell.Core\Import-Module' 'Import-Module' 'Microsoft.PowerShell.Core' 'System.Management.Automation.dll'
    $manifest=[IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
    & $import -Name $manifest -Scope Local -ErrorAction Stop
    $getSig=CommandIdentity 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature' 'Get-AuthenticodeSignature' 'Microsoft.PowerShell.Security' 'Microsoft.PowerShell.Security.dll'
    Need ($PSModuleAutoLoadingPreference -ceq 'None' -and $env:PSModulePath -ceq [IO.Path]::Combine($psRoot,'Modules')) 'exact selected stock signature command resolution'

    $msvc='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025'
    $kits='C:\Program Files (x86)\Windows Kits\10'
    $roots=[ordered]@{
        'compiler-bin'=[IO.Path]::Combine($msvc,'bin\Hostx64\x64')
        'sdk-bin'=[IO.Path]::Combine($kits,'bin\10.0.26100.0\x64')
        'sdk-shared'=[IO.Path]::Combine($kits,'Include\10.0.26100.0\shared')
        'sdk-um'=[IO.Path]::Combine($kits,'Include\10.0.26100.0\um')
        'msvc-lib'=[IO.Path]::Combine($msvc,'lib\x64')
        'sdk-ucrt-lib'=[IO.Path]::Combine($kits,'Lib\10.0.26100.0\ucrt\x64')
        'sdk-um-lib'=[IO.Path]::Combine($kits,'Lib\10.0.26100.0\um\x64')
        'system32'='C:\Windows\System32'
    }
    $dirs=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $result.phase='stock-root-metadata'
    foreach($entry in $roots.GetEnumerator()){
        $obs=[ordered]@{root=$entry.Key;status='HOLD';owner=$null;aclSha256=$null;repeat=$false;predicate=$null;failureType=$null;hresult=$null;deniedAccess=$null}
        $directoryRows.Add($obs);$result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
        try{
            Parents ([IO.Path]::Combine($entry.Value,'exact-boundary'))
            $access=Stock-Access ([IO.DirectoryInfo]::new($entry.Value)) $entry.Key
            $obs.owner=$access.owner;$obs.aclSha256=$access.sha256;$obs.status='OBSERVED'
            $dirs.Add($entry.Key,$obs)
        }catch{
            $obs.predicate=$result.predicate;$obs.failureType=Failure-Type $_;$obs.hresult=[int]$_.Exception.HResult;$obs.deniedAccess=$result.deniedAccess
        }
    }
    $fixed=@(
        @('compiler-bin','link.exe','PE',$true),
        @('compiler-bin','cvtres.exe','PE',$false),
        @('compiler-bin','vctip.exe','PE',$false),
        @('sdk-bin','fxc.exe','PE',$true),
        @('sdk-bin','d3dcompiler_47.dll','PE',$true),
        @('sdk-bin','dxc.exe','PE',$true),
        @('sdk-bin','dxcompiler.dll','PE',$true),
        @('sdk-bin','dxil.dll','PE',$true),
        @('sdk-bin','mt.exe','PE',$false),
        @('sdk-bin','rc.exe','PE',$false),
        @('sdk-bin','rcdll.dll','PE',$false),
        @('sdk-shared','dxgi1_4.h','HEADER',$true),
        @('sdk-shared','dxgi1_3.h','HEADER',$true),
        @('sdk-shared','dxgi1_2.h','HEADER',$true),
        @('sdk-shared','dxgi.h','HEADER',$true),
        @('sdk-shared','dxgiformat.h','HEADER',$true),
        @('sdk-shared','dxgitype.h','HEADER',$true),
        @('sdk-um','d3d12.h','HEADER',$true),
        @('sdk-um','d3dcommon.h','HEADER',$true),
        @('msvc-lib','libcmt.lib','COFF_ARCHIVE',$true),
        @('msvc-lib','libcpmt.lib','COFF_ARCHIVE',$true),
        @('msvc-lib','libvcruntime.lib','COFF_ARCHIVE',$true),
        @('msvc-lib','oldnames.lib','COFF_ARCHIVE',$true),
        @('sdk-ucrt-lib','libucrt.lib','COFF_ARCHIVE',$true),
        @('sdk-um-lib','d3d12.lib','COFF_ARCHIVE',$true),
        @('sdk-um-lib','dxgi.lib','COFF_ARCHIVE',$true),
        @('sdk-um-lib','kernel32.lib','COFF_ARCHIVE',$true),
        @('sdk-um-lib','advapi32.lib','COFF_ARCHIVE',$false),
        @('sdk-um-lib','ole32.lib','COFF_ARCHIVE',$false),
        @('sdk-um-lib','uuid.lib','COFF_ARCHIVE',$false),
        @('system32','d3d12.dll','PE',$true),
        @('system32','d3d12core.dll','PE',$true),
        @('system32','dxgi.dll','PE',$true),
        @('system32','d3d10warp.dll','PE',$true),
        @('system32','dxcore.dll','PE',$false),
        @('system32','d3dcompiler_47.dll','PE',$false)
    )
    Need ($fixed.Count -eq 36 -and $roots.Count -eq 8) 'closed exact WARP stock role roster'
    $unique=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $result.phase='fixed-stock-role-metadata'
    foreach($spec in $fixed){
        $role=$spec[0]+'/'+$spec[1]
        Need ($roots.Contains($spec[0]) -and $unique.Add($role) -and
            $spec[1] -cmatch '^[A-Za-z0-9_.-]{1,80}$' -and $spec[2] -cin @('PE','HEADER','COFF_ARCHIVE')) 'unique fixed stock role'
        $row=[ordered]@{role=$role;kind=$spec[2];required=$spec[3];status='HOLD';presence='UNASSESSED';reservedBytes=0L;
            heldRole=$null;signature=$null;nominalPE=$null;signatureFailure=$null;peFailure=$null;
            archiveMagic=$null;predicate=$null;failureType=$null;hresult=$null;deniedAccess=$null}
        $observations.Add($row);$result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
        try{
            Need ($dirs.ContainsKey($spec[0])) 'selected stock directory metadata admitted'
            $path=[IO.Path]::Combine($roots[$spec[0]],$spec[1])
            Parents $path
            try{[void][IO.File]::GetAttributes($path)}catch [IO.FileNotFoundException]{
                $row.presence='FILE_NOT_FOUND';$row.status='ABSENT';continue
            }
            $row.presence='PRESENT'
            $f=[IO.FileInfo]::new($path);[void](Stamp $f);$n=$f.Length
            Need ($n -gt 0 -and $n -le 32MB -and $reserved -le (192MB-$n)) 'bounded per-role and cumulative reserved selected extent'
            # Reserve before opening/hashing. Failed roles never return their
            # reservation; no retry or unbounded attempted reads.
            $reserved+=$n;$row.reservedBytes=$n
            $h=Stock-Role $path $role $n '' ''
            $row.heldRole=$h.row
            if($spec[2] -ceq 'PE'){
                try{Observe-Signature $h $getSig $row}catch{
                    $row.signatureFailure=[ordered]@{predicate=$result.predicate;failureType=Failure-Type $_;hresult=[int]$_.Exception.HResult}
                }
                $result.predicate=$null
                try{$row.nominalPE=Read-Pe $h}catch{
                    $row.peFailure=[ordered]@{predicate=$result.predicate;failureType=Failure-Type $_;hresult=[int]$_.Exception.HResult}
                }
                # The independently bounded inert PE observation is useful even
                # after a signature HOLD; no compiler or loader may follow.
                Need ($null -eq $row.signatureFailure -and $null -eq $row.peFailure) 'complete ordinary signature and nominal PE metadata'
            }elseif($spec[2] -ceq 'COFF_ARCHIVE'){
                Need ($n -ge 8) 'bounded selected COFF archive magic'
                $header=[byte[]]::new(8);$h.stream.Position=0;$h.stream.ReadExactly($header,0,8)
                Need ([Convert]::ToHexString($header) -ceq '213C617263683E0A') 'selected normal COFF archive magic'
                $row.archiveMagic='NORMAL_ARCHIVE'
            }
            Repeat-Stock $h
            $row.status='OBSERVED'
        }catch{
            $row.predicate=$result.predicate;$row.failureType=Failure-Type $_;$row.hresult=[int]$_.Exception.HResult;$row.deniedAccess=$result.deniedAccess
        }
    }
    Need ($observations.Count -eq $fixed.Count -and $unique.Count -eq $fixed.Count) 'complete fixed role observations'
    $result.phase='complete'
    $result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
    $all=$true
    foreach($row in $observations){if($row.status -cne 'OBSERVED' -and ($row.required -or $row.status -cne 'ABSENT')){$all=$false}}
    if($all -and $dirs.Count -eq $roots.Count){$result.status='OBSERVED_FIXED_STOCK_METADATA'}
    else{$result.predicate='one or more selected stock roles held or required absent'}
}catch{
    $result.failureType=Failure-Type $_
    $result.hresult=[int]$_.Exception.HResult
}finally{
    if($modulePathChanged){$env:PSModulePath=$oldModulePath}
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
    if($directoryRows.Count -gt 0){
        foreach($obs in $directoryRows){
            if($obs.status -ceq 'OBSERVED'){
                try{
                    $path=$roots[$obs.root]
                    Parents ([IO.Path]::Combine($path,'exact-boundary'))
                    $access=Stock-Access ([IO.DirectoryInfo]::new($path)) $obs.root
                    Need ($access.owner -ceq $obs.owner -and $access.sha256 -ceq $obs.aclSha256) 'same selected directory owner and ACL'
                    $obs.repeat=$true
                }catch{
                    $result.status='HOLD';$postFailures.Add([ordered]@{role=$obs.root;hresult=[int]$_.Exception.HResult;predicate=$result.predicate})
                }
            }
        }
    }
    $result.phase=$firstPhase;$result.predicate=$firstPredicate;$result.accessRole=$firstAccess;$result.deniedAccess=$firstDenied
    $result.sourceRoles=$sourceRows.ToArray();$result.stockRoles=$stockRows.ToArray();$result.directories=$directoryRows.ToArray()
    $result.observations=$observations.ToArray();$result.nonEffectiveCreatorOwner=$nonEffectiveCreatorOwner.ToArray()
    $result.postFailures=$postFailures.ToArray();$result.reservedBytes=$reserved;$result.observedBytes=$stockBytes
}
$line=[System.Text.Json.JsonSerializer]::Serialize([object]$result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new())
if([Text.Encoding]::UTF8.GetByteCount($line) -gt 1MB){throw [InvalidOperationException]::new('fixed stock typed receipt extent HOLD')}
[Console]::WriteLine($line)
if($result.status -cne 'OBSERVED_FIXED_STOCK_METADATA'){throw [InvalidOperationException]::new('fixed WARP stock metadata HOLD')}
