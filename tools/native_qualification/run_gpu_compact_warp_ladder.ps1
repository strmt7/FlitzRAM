# Original nonshipping standard public-hosted software WARP operation ladder.
# Fixed fresh-process queue/list/copy/minimal canary/DXC1/FXC1; default-off runtime, no hardware/signing/policy.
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
# Only absolute ordinary DOS source/stock paths can be observed. Windows
# includes may carry forward separators and explicit lexical dot segments.
# Independently reduce the bounded components, then require .NET to agree.
# A dot traversal must stay within the admitted source/MSVC include root or
# the exact SDK version's already selected roots (including their common
# parent for a cross-sibling transition). Never accept UNC/device/ADS paths,
# DOS aliases, ambiguous trailing segments, or a new source/header root.
function Include-RootOrdinal([string]$path,[string[]]$roots,[bool]$allowRoot){
    for($i=0;$i -lt $roots.Count;$i++){
        if(($allowRoot -and [string]::Equals($path,$roots[$i],[StringComparison]::OrdinalIgnoreCase)) -or
            $path.StartsWith($roots[$i]+'\',[StringComparison]::OrdinalIgnoreCase)){return $i}
    }
    return -1
}
function Include-Path([string]$value,[string[]]$roots,[string]$sdkRoot){
    $r=[ordered]@{ok=$false;kind='DOS_GEOMETRY';path=$null;root=-1;relative=$null;slash=$false;dots=0;popped=@()}
    if($null -eq $value -or $value.Length -lt 4 -or $value.Length -gt 768 -or
        $value.Substring(0,3) -cnotmatch '^[CcDd]:[\\/]\z' -or
        ![IO.Path]::IsPathFullyQualified($value)){return ,$r}
    $r.slash=$value.Contains('/')
    $parts=$value.Substring(3) -split '[\\/]'
    if($parts.Count -lt 1 -or $parts.Count -gt 32){$r.kind='COMPONENT_COUNT';return ,$r}
    $stack=[Collections.Generic.List[string]]::new()
    $popped=[Collections.Generic.List[string]]::new()
    $volume=$value.Substring(0,2).ToUpperInvariant()+'\'
    for($i=0;$i -lt $parts.Count;$i++){
        $seg=$parts[$i]
        if($seg -ceq '.' -or $seg -ceq '..'){
            $r.dots++
            if($i -eq $parts.Count-1 -or $stack.Count -eq 0){$r.kind='DOT_GEOMETRY';return ,$r}
            $prefix=$volume+[string]::Join('\',[string[]]$stack.ToArray())
            $which=Include-RootOrdinal $prefix $roots $true
            $atSdk=[string]::Equals($prefix,$sdkRoot,[StringComparison]::OrdinalIgnoreCase)
            if($which -lt 0 -and !$atSdk){$r.kind='DOT_OUTSIDE_ROOT';return ,$r}
            $popped.Add($prefix)
            if($seg -ceq '..'){
                $stack.RemoveAt($stack.Count-1)
                $parent=$volume+[string]::Join('\',[string[]]$stack.ToArray())
                $parentRoot=Include-RootOrdinal $parent $roots $true
                if($parentRoot -lt 0 -and ![string]::Equals($parent,$sdkRoot,[StringComparison]::OrdinalIgnoreCase)){
                    $r.kind='DOT_ESCAPE';return ,$r
                }
                # A cross-root transition is limited to the exact SDK common
                # parent, never from a source or MSVC root to a different root.
                if($parentRoot -ne $which -and ($which -lt 2 -or
                    ![string]::Equals($parent,$sdkRoot,[StringComparison]::OrdinalIgnoreCase))){
                    $r.kind='DOT_ESCAPE';return ,$r
                }
            }
        }else{
            if($seg.Length -lt 1 -or $seg.Length -gt 256 -or $seg -cnotmatch '^[A-Za-z0-9_(). -]+\z' -or
                $seg.EndsWith('.') -or $seg.EndsWith(' ') -or
                $seg -imatch '^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\z)'){
                $r.kind='UNSAFE_COMPONENT';return ,$r
            }
            $stack.Add($seg)
        }
    }
    $path=$volume+[string]::Join('\',[string[]]$stack.ToArray())
    $which=Include-RootOrdinal $path $roots $false
    if($which -lt 0){$r.kind='FINAL_ROOT';return ,$r}
    $relative=$path.Substring($roots[$which].Length+1)
    if($relative.Length -lt 1 -or $relative.Length -gt 256 -or $relative -cnotmatch '^[A-Za-z0-9_.\\-]+\z'){
        $r.kind='RELATIVE_ROLE';return ,$r
    }
    try{
        if(![string]::Equals([IO.Path]::GetFullPath($value),$path,[StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetFullPath($path) -cne $path){$r.kind='DOTNET_DISAGREEMENT';return ,$r}
    }catch{$r.kind='DOTNET_HOLD';return ,$r}
    $r.ok=$true;$r.kind=if($r.dots -gt 0){'DOT_SEGMENTS'}elseif($r.slash){'FORWARD_SEPARATOR'}else{'ORDINARY'}
    $r.path=$path;$r.root=$which;$r.relative=$relative;$r.popped=$popped.ToArray()
    return ,$r
}
function Include-PathControls{
    $roots=@('D:\flitz-pure\source','C:\flitz-pure\msvc\include','C:\flitz-pure\sdk\ucrt',
        'C:\flitz-pure\sdk\shared','C:\flitz-pure\sdk\um','C:\flitz-pure\sdk\winrt')
    $sdk='C:\flitz-pure\sdk'
    $positive=@(
        @('D:\flitz-pure\source\owner.hpp',0,'owner.hpp','ORDINARY'),
        @('D:/flitz-pure/source/owner.hpp',0,'owner.hpp','FORWARD_SEPARATOR'),
        @('d:\flitz-pure\source\.\owner.hpp',0,'owner.hpp','DOT_SEGMENTS'),
        @('C:\flitz-pure\sdk\um\..\shared\win.h',3,'win.h','DOT_SEGMENTS'),
        @('C:/flitz-pure/sdk/shared/sub/../win.h',3,'win.h','DOT_SEGMENTS'),
        @('c:\flitz-pure\msvc\include\vector',1,'vector','ORDINARY'))
    foreach($row in $positive){
        $q=Include-Path $row[0] $roots $sdk
        Need ($q.ok -and $q.root -eq $row[1] -and $q.relative -ceq $row[2] -and $q.kind -ceq $row[3]) 'authored positive include normalization control'
    }
    $negative=@(
        @('owner.hpp','DOS_GEOMETRY'),@('D:owner.hpp','DOS_GEOMETRY'),
        @('\\server\share\owner.hpp','DOS_GEOMETRY'),@('\\?\D:\flitz-pure\source\owner.hpp','DOS_GEOMETRY'),
        @('D:\flitz-pure\source\owner.hpp:stream','UNSAFE_COMPONENT'),
        @('D:\flitz-pure\source\owner.hpp ','UNSAFE_COMPONENT'),
        @('D:\flitz-pure\source\..\owner.hpp','DOT_ESCAPE'),
        @('C:\flitz-pure\sdk\other\..\shared\win.h','DOT_OUTSIDE_ROOT'),
        @('D:\flitz-pure\source\\owner.hpp','UNSAFE_COMPONENT'),
        @('D:\flitz-pure\source\.','DOT_GEOMETRY'),
        @('D:\flitz-pure\source\CON.h','UNSAFE_COMPONENT'),
        @('C:\flitz-pure\sdk\other\win.h','FINAL_ROOT'),
        @('C:\flitz-pure\msvc\include\..\include\vector','DOT_ESCAPE'),
        @('C:\flitz-pure\sdk\..\sdk\shared\win.h','DOT_ESCAPE'))
    foreach($row in $negative){
        $q=Include-Path $row[0] $roots $sdk
        Need (!$q.ok -and $q.kind -ceq $row[1] -and $null -eq $q.path) 'authored negative include normalization control'
    }
    return ,([ordered]@{positive=$positive.Count;negative=$negative.Count;fileIo='NO'})
}
function New-Capture([IO.Stream]$stream,[int]$cap){
    return @{stream=$stream;cap=$cap;buffer=[byte[]]::new($cap+1);scratch=[byte[]]::new(8192);count=0;overflow=$false;done=$false;pending=$null;discard=$false}
}
function Capture-Step($c){
    if($c.done){return}
    if($null -eq $c.pending){
        if($c.overflow){$c.discard=$true;$c.pending=$c.stream.ReadAsync($c.scratch,0,$c.scratch.Length)}
        else{$c.discard=$false;$c.pending=$c.stream.ReadAsync($c.buffer,$c.count,$c.buffer.Length-$c.count)}
        return
    }
    if(!$c.pending.IsCompleted){return}
    $n=$c.pending.GetAwaiter().GetResult();$c.pending=$null
    if($n -eq 0){$c.done=$true;return}
    if(!$c.discard){$c.count+=$n;Need ($c.count -le $c.buffer.Length) 'bounded capture arithmetic';if($c.count -gt $c.cap){$c.overflow=$true}}
}
function Captured($c){
    Need ($c.done -and !$c.overflow -and $c.count -le $c.cap) 'complete bounded capture'
    $raw=[byte[]]::new($c.count);[Array]::Copy($c.buffer,$raw,$c.count);return ,$raw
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
                    # Repeated checks of the exact directory and rule do not
                    # enlarge a receipt roster. Acceptance itself is unchanged.
                    $key=$f.FullName+'|'+$ordinal+'|'+$rules.Count+'|'+$mask+'|'+$rule.IsInherited+'|'+$inherit+'|'+$propagate
                    if($script:nonEffectiveCreatorOwnerKeys.Add($key)){
                        Need ($script:nonEffectiveCreatorOwner.Count -lt 64) 'bounded distinct non-effective directory placeholder receipts'
                        $script:nonEffectiveCreatorOwner.Add($observation)
                    }else{$script:nonEffectiveCreatorOwnerRepeated++}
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
    $cap=32MB
    if($name -ceq 'sdk-ucrt-lib/libucrt.lib'){
        Need ($expectedBytes -eq 43370172 -and $expectedHash -ceq 'c3a20426b5142bfd0848468a3b95c47440759f0391ef2764e5020672811803cb') 'only exact observed large UCRT archive'
        $cap=43370172
    }elseif($expectedBytes -eq 0){
        Need ($script:novelNames.Contains($name)) 'only fixed novel protected System32 or exact SDK linker boundary'
        $cap=16MB
    }
    Need ($n -gt 0 -and $n -le $cap -and $script:reservedBytes -le (256MB-$n) -and $script:stock.Count -lt 96) 'bounded selected current stock extent'
    # Reserve attempted bytes before opening/hashing; failure never returns
    # the reservation. Fixed known-role cap is not a generic archive waiver.
    $script:reservedBytes+=$n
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
function Stage-OwnPrivate([IO.DirectoryInfo]$d,[string]$owner){
    $acl=[IO.FileSystemAclExtensions]::GetAccessControl($d)
    Need ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $owner -and $acl.AreAccessRulesProtected) 'private stage ACL metadata'
    $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    Need ($rules.Count -eq 2) 'private stage ACL exact rule count'
    $got=@()
    foreach($r in $rules){
        Need (!$r.IsInherited -and $r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $r.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl -and $r.InheritanceFlags -eq ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit) -and $r.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::None) 'private stage ACL exact rule'
        $got+=@($r.IdentityReference.Value)
    }
    Need ($owner -cne 'S-1-5-18' -and $got -contains $owner -and $got -contains 'S-1-5-18') 'private stage ACL principals'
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

function JText($e,[string]$name){
    $v=$e.GetProperty($name)
    Need ($v.ValueKind -eq [System.Text.Json.JsonValueKind]::String) 'fixed manifest string type'
    return $v.GetString()
}
function JLong($e,[string]$name){
    $v=$e.GetProperty($name)
    Need ($v.ValueKind -eq [System.Text.Json.JsonValueKind]::Number) 'fixed manifest integer type'
    return $v.GetInt64()
}
function JStrings($e,[string]$name,[int]$cap){
    $v=$e.GetProperty($name)
    Need ($v.ValueKind -eq [System.Text.Json.JsonValueKind]::Array -and $v.GetArrayLength() -le $cap) 'bounded fixed manifest array'
    $out=[Collections.Generic.List[string]]::new()
    foreach($q in $v.EnumerateArray()){
        Need ($q.ValueKind -eq [System.Text.Json.JsonValueKind]::String) 'fixed manifest array string'
        $out.Add($q.GetString())
    }
    return ,$out.ToArray()
}
function Same-Strings([string[]]$actual,[string[]]$expected){
    Need ($actual.Count -eq $expected.Count) 'exact nominal role count'
    for($i=0;$i -lt $expected.Count;$i++){Need ($actual[$i] -ceq $expected[$i]) 'exact ordered nominal role'}
}
function Exact-RolePath([string]$root,[string]$relative){
    Need ($script:roots.Contains($root) -and $relative -cmatch '^[A-Za-z0-9._/-]{1,160}$') 'fixed stock role path shape'
    $segments=$relative.Split('/')
    Need ($segments.Count -ge 1 -and $segments.Count -le 6) 'bounded stock relative components'
    foreach($part in $segments){Need ($part -cmatch '^[A-Za-z0-9_.-]{1,80}$' -and $part -cnotin @('.','..') -and !$part.EndsWith('.')) 'exact stock path component'}
    Need ($root -ceq 'engine' -or $segments.Count -eq 1) 'only fixed engine nested components'
    $path=[IO.Path]::Combine($script:roots[$root],$relative.Replace('/','\'))
    Need ([IO.Path]::IsPathFullyQualified($path) -and [IO.Path]::GetFullPath($path) -ceq $path) 'exact fixed stock role path'
    return $path
}
function Present-File([string]$path){
    Parents $path
    try{
        $a=[IO.File]::GetAttributes($path)
        Need (($a -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) -eq 0) 'regular nominal selected role'
        return $true
    }catch [IO.FileNotFoundException]{return $false}
}
function Observe-KnownSignature($h,$command,$pin){
    $row=[ordered]@{role=$h.row.role;signature=$null}
    $script:signatureRows.Add($row)
    Observe-Signature $h $command $row
    $s=$row.signature;$leaf=$s.signer;$chain=$s.chain
    Need ($s.kind -ceq (JText $pin 'kind') -and $leaf.simpleName -ceq (JText $pin 'leafName') -and
        $leaf.issuerSimpleName -ceq (JText $pin 'issuerName') -and $leaf.subject -ceq (JText $pin 'subject') -and
        $leaf.issuer -ceq (JText $pin 'issuer') -and $leaf.derBytes -eq (JLong $pin 'derBytes') -and
        $leaf.derSHA256 -ceq (JText $pin 'derSHA256') -and $leaf.thumbprintSHA1 -ceq (JText $pin 'thumbprintSHA1')) 'exact prior current role leaf and named issuer'
    $want=$pin.GetProperty('chain')
    Need ($want.GetArrayLength() -eq 3 -and $chain.elements.Count -eq 3) 'exact primary three chain nodes'
    $i=0
    foreach($node in $want.EnumerateArray()){
        Need ($chain.elements[$i].simpleName -ceq (JText $node 'name') -and
            $chain.elements[$i].derSHA256 -ceq (JText $node 'derSHA256')) 'exact prior current primary chain node'
        $i++
    }
}
function Observe-NovelSystemSignature($h,$command,$row){
    Need ($script:novelNames.Contains($h.row.role) -and $h.row.owner -ceq $script:ti -and
        $h.row.aclSha256 -ceq $script:systemFileACL -and
        $h.file.FullName -ceq (Exact-RolePath 'system32' $h.file.Name)) 'fixed novel current ordinary system role'
    Observe-Signature $h $command $row
    $s=$row.signature;$leaf=$s.signer;$chain=$s.chain
    # Fresh exact role, body and leaf receipt on the fixed immutable hosted
    # image. The normal current system chain must independently pass. Only
    # these bounded additional System32 roles, ordinary Windows publisher,
    # primary production issuer identities and Root2010 are in this scope.
    # This application control does not set or replace any OS trust policy.
    $issuerPin=if($leaf.issuerSimpleName -ceq 'Microsoft Windows Production PCA 2026 RSA2048-SHA256'){
        '3727f477eff0fde6c1707eaec91575888ccd9f429f9810e44db39552c8c7e78d'
    }elseif($leaf.issuerSimpleName -ceq 'Windows Production PCA 2023'){
        '4f771e28419476af6791f116f65e963812ee85f841a8184e85f592ba3d51a4bf'
    }else{''}
    Need ($issuerPin -cne '' -and $leaf.simpleName -ceq 'Microsoft Windows' -and
        $leaf.subject -ceq 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -and
        $leaf.issuer -ceq ('CN='+$leaf.issuerSimpleName+', O=Microsoft Corporation, C=US') -and
        $chain.elements.Count -eq 3 -and $chain.elements[0].simpleName -ceq $leaf.simpleName -and
        $chain.elements[0].derSHA256 -ceq $leaf.derSHA256 -and
        $chain.elements[1].simpleName -ceq $leaf.issuerSimpleName -and
        $chain.elements[1].derSHA256 -ceq $issuerPin -and
        $chain.elements[2].simpleName -ceq 'Microsoft Root Certificate Authority 2010' -and
        $chain.elements[2].derSHA256 -ceq 'df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e') 'fixed novel Windows role ordinary primary chain'
}
function Observe-KnownNominal($h,$spec){
    $pin=$spec.GetProperty('nominal')
    Need ($pin.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) 'exact prior nominal role pin'
    $g=Read-Pe $h
    Same-Strings $g.imports (JStrings $pin 'imports' 512)
    Same-Strings $g.delayImports (JStrings $pin 'delayImports' 512)
    Need ($g.certificateBytes -eq (JLong $pin 'certificateBytes')) 'exact prior nominal certificate extent'
    $sections=$pin.GetProperty('sections')
    if($sections.ValueKind -ne [System.Text.Json.JsonValueKind]::Null){Need ($g.sections -eq $sections.GetInt64()) 'exact prior nominal section count'}
    $script:nominalRows.Add([ordered]@{role=$h.row.role;machine=$g.machine;sections=$g.sections;imports=$g.imports;
        delayImports=$g.delayImports;certificateBytes=$g.certificateBytes;dependencyClosure='FINITE_NOMINAL_ONLY'})
    $script:nominalByRole.Add($h.row.role,$g)
}
function Check-SelectedNominal{
    $api=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $edgeCount=0;$framework=0
    foreach($row in $script:nominalRows){
        $role=$row.role
        $root=$role.Split('/')[0]
        foreach($kind in @('imports','delayImports')){
            foreach($name in $row[$kind]){
                $edgeCount++;Need ($edgeCount -le 4096 -and $name -cmatch '^[a-z0-9_.-]{1,128}\.dll$' -and $name -cnotmatch '\.\.') 'bounded nominal direct import name'
                $script:result.nominalEdge=[ordered]@{role=$role;kind=$kind;name=$name;boundary='UNASSESSED'}
                if($name -cmatch '^(api-ms-|ext-ms-)[a-z0-9_.-]+\.dll$'){
                    [void]$api.Add($name);Need ($api.Count -le 1024) 'bounded exact API contract names'
                    $script:result.nominalEdge.boundary='OS_API_CONTRACT'
                    continue
                }
                if($role -ceq 'compiler-bin/c1xx.dll' -and $name -ceq 'tlbref.dll'){
                    Need ($kind -ceq 'delayImports' -and $framework -eq 0 -and
                        !(Present-File (Exact-RolePath 'compiler-bin' $name)) -and
                        !(Present-File (Exact-RolePath 'system32' $name)) -and
                        $script:currentStock.ContainsKey('netfx64/tlbref.dll')) 'exact prior selected Framework delay-only absence and held role'
                    $framework++
                    $script:result.nominalEdge.boundary='FIXED_FRAMEWORK_DELAY_ONLY'
                    continue
                }
                if($root -cin @('compiler-bin','sdk-bin')){
                    $same=Exact-RolePath $root $name
                    if(Present-File $same){
                        Need ($script:currentStock.ContainsKey($root+'/'+$name)) 'closed known same-bin nominal role'
                        $script:result.nominalEdge.boundary='EXACT_HELD_SAME_BIN'
                        continue
                    }
                }
                Need ($script:currentStock.ContainsKey('system32/'+$name)) 'closed held protected System32 nominal role'
                $script:result.nominalEdge.boundary='FINITE_SYSTEM32_BOUNDARY'
            }
        }
    }
    Need ($framework -eq 1) 'mandatory exact prior Framework delay edge'
    $script:result.nominalEdge=$null
    $script:result.nominalEdgeCount=$edgeCount;$script:result.apiContracts=@($api)
}
function Output-OwnerChoice([string]$fileOwner,[string]$user,[string]$tokenOwner,[bool]$adminEnabled,[bool]$inherited,[bool]$protected){
    if($fileOwner -ceq $user){return 'CURRENT_PRIVATE_USER'}
    if($fileOwner -ceq 'S-1-5-32-544' -and $tokenOwner -ceq 'S-1-5-32-544' -and
        $adminEnabled -and $inherited -and !$protected){return 'LIVE_TOKEN_DEFAULT_ADMINISTRATORS'}
    return 'REFUSED'
}
function Owner-Category([string]$value,[string]$user){
    if($value -ceq $user){return 'CURRENT_PRIVATE_USER'}
    if($value -ceq 'S-1-5-32-544'){return 'BUILTIN_ADMINISTRATORS'}
    if($value -ceq 'S-1-5-18'){return 'SYSTEM'}
    return 'OTHER'
}
function Owner-Controls{
    $u='CONTROL_CURRENT_USER';$a='S-1-5-32-544'
    Need ((Output-OwnerChoice $u $u $u $false $false $true) -ceq 'CURRENT_PRIVATE_USER' -and
        (Output-OwnerChoice $a $u $a $true $true $false) -ceq 'LIVE_TOKEN_DEFAULT_ADMINISTRATORS') 'two exact owner admission controls'
    Need ((Output-OwnerChoice $a $u $u $true $true $false) -ceq 'REFUSED' -and
        (Output-OwnerChoice $a $u $a $false $true $false) -ceq 'REFUSED' -and
        (Output-OwnerChoice $a $u $a $true $false $false) -ceq 'REFUSED' -and
        (Output-OwnerChoice $a $u $a $true $true $true) -ceq 'REFUSED' -and
        (Output-OwnerChoice 'S-1-5-18' $u $a $true $true $false) -ceq 'REFUSED' -and
        (Output-OwnerChoice 'OTHER' $u 'OTHER' $true $true $false) -ceq 'REFUSED') 'six exact output owner refusal controls'
    return ,([ordered]@{positive=2;negative=6;fileIo='NO'})
}
function Current-TokenOwner{
    # Microsoft TOKEN_OWNER and WindowsIdentity.Owner are the default owner
    # of newly-created objects, not necessarily WindowsIdentity.User.
    # This is read-only ordinary token observation, never SetTokenInformation,
    # elevation or ACL modification. Refuse thread impersonation.
    $thread=[Security.Principal.WindowsIdentity]::GetCurrent($true)
    if($null -ne $thread){$thread.Dispose();Need $false 'no thread impersonation'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try{
        Need ($null -ne $identity.User -and $null -ne $identity.Owner -and
            $identity.ImpersonationLevel -eq [Security.Principal.TokenImpersonationLevel]::None) 'ordinary primary token owner observation'
        $u=$identity.User.Value;$o=$identity.Owner.Value
        $principal=[Security.Principal.WindowsPrincipal]::new($identity)
        $enabled=$principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Need ($u -cne 'S-1-5-18') 'ordinary current non-SYSTEM user'
        $category=Owner-Category $o $u
        $public=[ordered]@{user='CURRENT_PRIVATE_USER';defaultOwner=$category;effectiveAdministrator=[bool]$enabled;impersonation='NO'}
        $script:result.tokenOwner=$public
        Need ($category -ceq 'CURRENT_PRIVATE_USER' -or ($category -ceq 'BUILTIN_ADMINISTRATORS' -and $enabled)) 'only ordinary current user or exact enabled token-default builtin administrators'
        return ,([ordered]@{user=$u;defaultOwner=$o;adminEnabled=[bool]$enabled;public=$public})
    }finally{$identity.Dispose()}
}
function Same-TokenOwner{
    $now=Current-TokenOwner
    Need ($now.user -ceq $script:tokenOwner.user -and $now.defaultOwner -ceq $script:tokenOwner.defaultOwner -and
        $now.adminEnabled -eq $script:tokenOwner.adminEnabled) 'same ordinary live token default owner'
}
function Stage-Identity([string]$work,[string]$owner){
    Need ($work -ceq $script:work -and $owner -ceq $script:owner) 'exact private stage identity path'
    Parents ([IO.Path]::Combine($work,'boundary'))
    $dir=[IO.DirectoryInfo]::new($work);$dir.Refresh()
    Need ($dir.Exists -and (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) 'exact private stage directory'
    Stage-OwnPrivate $dir $owner
    $acl=[IO.FileSystemAclExtensions]::GetAccessControl($dir)
    $sec=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
    $sddl=$acl.GetSecurityDescriptorSddlForm($sec)
    Need ($sddl.Length -gt 0 -and $sddl.Length -le 16384) 'bounded exact private stage security descriptor'
    $row=[ordered]@{creation=$dir.CreationTimeUtc.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture);
        aclSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sddl))).ToLowerInvariant();owner='CURRENT_PRIVATE_USER'}
    if($null -eq $script:stageIdentity){$script:stageIdentity=$row}
    else{Need ($row.creation -ceq $script:stageIdentity.creation -and $row.aclSha256 -ceq $script:stageIdentity.aclSha256) 'same private stage creation and ACL'}
    $script:result.stageIdentity=$row
}
function Stage-FileAccess([IO.FileInfo]$f,[string]$owner){
    Same-TokenOwner
    Stage-Identity $script:work $owner
    $f.Refresh()
    Need ($f.Exists -and (($f.Attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) -eq 0) -and
        $f.DirectoryName -ceq $script:work -and $f.Name -cin @('gpu_compact_fxc.cso','gpu_compact_fxc.asm','gpu_compact_dxc.cso','gpu_compact_dxc.asm','warp_ladder_canary_fxc.cso','warp_ladder_canary_fxc.asm','warp.obj','warp.exe')) 'exact private output file'
    $acl=[IO.FileSystemAclExtensions]::GetAccessControl($f)
    $fileOwner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    $inherited=($rules.Count -eq 2)
    if($inherited){foreach($r in $rules){if(!$r.IsInherited){$inherited=$false}}}
    $kind=Output-OwnerChoice $fileOwner $owner $script:tokenOwner.defaultOwner $script:tokenOwner.adminEnabled $inherited $acl.AreAccessRulesProtected
    $creation=$f.CreationTimeUtc.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)
    $ob=[ordered]@{role=$f.Name;ownerCategory=(Owner-Category $fileOwner $owner);defaultOwnerMatches=($fileOwner -ceq $script:tokenOwner.defaultOwner);
        ownerAdmission=$kind;ruleCount=$rules.Count;allInherited=$inherited;protected=[bool]$acl.AreAccessRulesProtected;creation=$creation;aclSha256=$null;repeat=$false}
    $script:result.outputOwnerObservation=$ob
    Need ($kind -cne 'REFUSED' -and $f.CreationTimeUtc.Ticks -ge [long]::Parse($script:stageIdentity.creation,[Globalization.CultureInfo]::InvariantCulture) -and $f.CreationTimeUtc.Ticks -le [DateTime]::UtcNow.Ticks) 'exact generated file owner and fresh creation geometry'
    Need ($rules.Count -eq 2) 'private output file ACL count'
    $got=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($r in $rules){
        Need ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $r.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl -and
            $r.InheritanceFlags -eq [Security.AccessControl.InheritanceFlags]::None -and
            $r.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::None -and
            $r.IdentityReference.Value -cin @($owner,'S-1-5-18') -and $got.Add($r.IdentityReference.Value)) 'private output exact allow ACL'
    }
    Need ($got.Count -eq 2) 'private output current owner and SYSTEM only'
    $sec=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
    $sddl=$acl.GetSecurityDescriptorSddlForm($sec)
    Need ($sddl.Length -gt 0 -and $sddl.Length -le 16384) 'bounded generated output security descriptor'
    $ob.aclSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sddl))).ToLowerInvariant()
    if($script:outputOwners.ContainsKey($f.Name)){
        $previous=$script:outputOwners[$f.Name]
        Need ($previous.creation -ceq $ob.creation -and $previous.ownerCategory -ceq $ob.ownerCategory -and
            $previous.ownerAdmission -ceq $ob.ownerAdmission -and $previous.aclSha256 -ceq $ob.aclSha256) 'same exact generated file creation owner and ACL'
        $previous.repeat=$true
    }else{
        Need ($script:outputOwners.Count -lt 8) 'closed eight generated file owner observations'
        $script:outputOwners.Add($f.Name,$ob)
    }
    $script:result.outputOwnerObservation=$null
}
function Stage-Census([string]$work,[string]$owner,[string[]]$names){
    Need ($names.Count -le 8) 'bounded exact output roster'
    $d=[IO.DirectoryInfo]::new($work);$d.Refresh()
    Need ($d.Exists -and (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) 'exact private output directory'
    Parents ([IO.Path]::Combine($work,'boundary'))
    Stage-Identity $work $owner
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($entry in $d.EnumerateFileSystemInfos()){
        Need ($seen.Count -lt $names.Count -and $entry -is [IO.FileInfo] -and
            (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and $seen.Add($entry.Name) -and
            $entry.Name -cin $names) 'closed exact private output roster'
        Stage-FileAccess $entry $owner
    }
    Need ($seen.SetEquals($names)) 'exact private output names'
}
function Hold-Output([string]$work,[string]$name,[string]$owner,[long]$cap){
    Need ($name -cin @('gpu_compact_fxc.cso','gpu_compact_fxc.asm','gpu_compact_dxc.cso','gpu_compact_dxc.asm','warp_ladder_canary_fxc.cso','warp_ladder_canary_fxc.asm','warp.obj','warp.exe') -and
        $cap -gt 0 -and $cap -le 16MB) 'fixed output role and bound'
    $path=[IO.Path]::Combine($work,$name)
    Parents $path;$f=[IO.FileInfo]::new($path);$stamp=Stamp $f
    Stage-FileAccess $f $owner
    $n=$f.Length;Need ($n -gt 0 -and $n -le $cap -and !$script:outputByRole.ContainsKey($name)) 'bounded distinct current output role'
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        Need ($stream.Length -eq $n) 'exact held output extent'
        $b=[byte[]]::new([int]$n);$stream.ReadExactly($b,0,$b.Length)
        Need ($stream.ReadByte() -eq -1 -and (Stamp $f) -ceq $stamp) 'exact held output EOF and stamp'
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()
        $row=[ordered]@{role=$name;bytes=$n;sha256=$sha;stamp=$stamp;repeat=$false}
        $h=[ordered]@{file=$f;stream=$stream;row=$row}
        $script:outputByRole.Add($name,$h);$script:outputs.Add($h)
        return ,([ordered]@{body=$b;identity=$row})
    }catch{$stream.Dispose();throw}
}
function Byte-Receipt([byte[]]$b){
    return ,([ordered]@{bytes=$b.Length;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()})
}
function Typed-Diagnostics([byte[]]$ob,[byte[]]$eb,$row){
    $diag=[Collections.Generic.List[object]]::new()
    $row.diagnostics=@();$row.diagnosticDecode='UNASSESSED';$row.diagnosticRowsTruncated=$false
    $decoder=[Text.UTF8Encoding]::new($false,$true)
    try{
        foreach($pair in @(@('stdout',$ob),@('stderr',$eb))){
            $stream=$pair[0];$raw=$pair[1]
            foreach($line in $decoder.GetString($raw) -split '\r?\n'){
                if($line.Length -gt 2048){$row.diagnosticRowsTruncated=$true;continue}
                $m=[Text.RegularExpressions.Regex]::Match($line,'^(?:(?<path>[^\r\n]+)\((?<line>[0-9]{1,6})(?:,(?<column>[0-9]{1,6}))?\):\s+|CL\s*:\s+|LINK\s*:\s+)?(?<kind>fatal error|error|warning)\s+(?<code>(?:[CDX][0-9]{4}|LNK[0-9]{4})):',[Text.RegularExpressions.RegexOptions]::CultureInvariant)
                if(!$m.Success){
                    $m=[Text.RegularExpressions.Regex]::Match($line,'^(?<path>[^\r\n]+):(?<line>[0-9]{1,6}):(?<column>[0-9]{1,6}):\s+(?<kind>fatal error|error|warning):',[Text.RegularExpressions.RegexOptions]::CultureInvariant)
                }
                if(!$m.Success){continue}
                if($diag.Count -ge 64){$row.diagnosticRowsTruncated=$true;break}
                $relative=$null;$lineNumber=$null;$columnNumber=$null
                if($m.Groups['path'].Success){
                    foreach($name in $script:publicSourceNames){
                        if([string]::Equals($m.Groups['path'].Value,[IO.Path]::Combine($script:source,$name),[StringComparison]::OrdinalIgnoreCase) -or $m.Groups['path'].Value -ceq $name){
                            $relative=$name;$lineNumber=[int]$m.Groups['line'].Value
                            if($m.Groups['column'].Success){$columnNumber=[int]$m.Groups['column'].Value}
                        }
                    }
                }
                $diag.Add([ordered]@{stream=$stream;kind=$m.Groups['kind'].Value;code=if($m.Groups['code'].Success){$m.Groups['code'].Value}else{$null};source=$relative;line=$lineNumber;column=$columnNumber})
            }
        }
        $row.diagnosticDecode='BOUNDED_TYPED_ONLY'
    }catch [Text.DecoderFallbackException]{$row.diagnosticDecode='UTF8_HOLD'}
    $row.diagnostics=$diag.ToArray()
}
function Repeat-Admission{
    Same-TokenOwner
    Stage-Identity $script:work $script:owner
    foreach($h in $script:held){Repeat $h}
    foreach($h in $script:stock){Repeat-Stock $h}
    foreach($d in $script:rootRows){
        Parents ([IO.Path]::Combine($d.path,'boundary'))
        $a=Stock-Access ([IO.DirectoryInfo]::new($d.path)) $d.role
        Need ($a.owner -ceq $d.owner -and $a.sha256 -ceq $d.aclSha256) 'same selected stock directory ACL'
        $d.row.repeat=$true
    }
    foreach($h in $script:outputs){Repeat $h;Stage-FileAccess $h.file $script:owner}
}
function Run-Direct([string]$role,[string]$path,[string[]]$arguments,[int]$milliseconds,[int]$cap){
    $order=@('FXC','DXC','FXC_CANARY','CL','LINK','queue-only','empty-list','copy-fence','canary','dxc-1','fxc-1')
    $ordinal=$script:directRows.Count
    Need ($ordinal -lt $order.Length -and $role -ceq $order[$ordinal] -and
        $cap -gt 0 -and $cap -le 262144 -and $milliseconds -gt 0 -and $milliseconds -le 300000) 'closed exact ordinal direct role and resource limit'
    $softwareRole=$ordinal -ge 5
    if($softwareRole){
        Need ($script:runtimeRequested -and $script:outputByRole.ContainsKey('warp.exe') -and
            $path -ceq $script:outputByRole['warp.exe'].file.FullName -and $arguments.Count -eq 1 -and $arguments[0] -ceq $role -and
            $script:result.softwareRows.Count -eq ($ordinal-5)) 'only admitted exact fresh software stage after all earlier success'
        $childPath=$script:roots['system32']
    }else{
        $fixedRole=switch -CaseSensitive ($role){
            'FXC'{'sdk-bin/fxc.exe'}
            'FXC_CANARY'{'sdk-bin/fxc.exe'}
            'DXC'{'sdk-bin/dxc.exe'}
            'CL'{'compiler-bin/cl.exe'}
            'LINK'{'compiler-bin/link.exe'}
        }
        Need ($script:currentStock.ContainsKey($fixedRole) -and $path -ceq $script:currentStock[$fixedRole].file.FullName) 'only exact held stock direct tool'
        $childPath=if($role -cin @('FXC','DXC','FXC_CANARY')){$script:roots['sdk-bin']+';'+$script:roots['system32']}elseif($role -ceq 'LINK'){
            $script:result.phase='linker-auxiliary-repeat'
            $selected=$script:result.linkAuxiliary.selectedRole
            $repeat=Link-AuxiliaryPlacement
            Need ($repeat -ceq $selected -and $script:currentStock.ContainsKey($repeat) -and $script:currentStock.ContainsKey('sdk-bin/servicingcommon.dll')) 'same exact held linker auxiliary placement before link'
            $script:roots['compiler-bin']+';'+$script:roots['sdk-bin']+';'+$script:roots['system32']
        }else{$script:roots['compiler-bin']+';'+$script:roots['system32']}
    }
    # No path/argument comes from external event text except the previously
    # fixed equality-tested source head and Boolean mode. Private directory
    # and direct binary are fixed; no shell, profile, actor PATH lookup, or retry.
    # LINK alone receives the fixed SDK-bin path for its own stock auxiliary calls; implicit child identity is not claimed.
    $row=[ordered]@{role=$role;pid=$null;birthUtcTicks=$null;rc=$null;directExit='UNASSESSED';dualEOF='UNASSESSED';stdout=$null;stderr=$null;diagnostics=@();diagnosticDecode='UNASSESSED';diagnosticRowsTruncated=$false}
    $script:directRows.Add($row)
    $script:result.phase='direct-'+$role
    Repeat-Admission
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName=$path;$si.WorkingDirectory=$script:work
    foreach($arg in $arguments){$si.ArgumentList.Add($arg)}
    $si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true;$si.CreateNoWindow=$true
    $si.Environment['PATH']=$childPath
    $si.Environment['TMP']=$script:work;$si.Environment['TEMP']=$script:work;$si.Environment['VSLANG']='1033'
    $si.Environment['INCLUDE']='';$si.Environment['LIB']='';$si.Environment['LIBPATH']=''
    $watch=[Diagnostics.Stopwatch]::StartNew();$child=$null
    try{
        $child=[Diagnostics.Process]::Start($si)
        Need ($null -ne $child) 'direct original process started'
        $row.pid=$child.Id
        $row.birthUtcTicks=$child.StartTime.ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)
        $child.StandardInput.Close()
        $o=New-Capture $child.StandardOutput.BaseStream $cap
        $e=New-Capture $child.StandardError.BaseStream 32768
        while($true){
            Capture-Step $o;Capture-Step $e
            if($child.HasExited -and $o.done -and $e.done){break}
            Need ($watch.ElapsedMilliseconds -lt $milliseconds) 'unknown original direct or stream retirement'
            [Threading.Thread]::Sleep(3)
        }
        $row.rc=$child.ExitCode;$row.directExit='OBSERVED';$row.dualEOF='OBSERVED'
        Need ($watch.ElapsedMilliseconds -le $milliseconds) 'exact direct deadline'
        $ob=Captured $o;$eb=Captured $e
        $row.stdout=Byte-Receipt $ob;$row.stderr=Byte-Receipt $eb
        if($row.rc -ne 0 -or $eb.Length -ne 0){
            if($softwareRole){
                $script:result.softwareProgress=Software-ProgressReceipt $ob (Ladder-ExpectedRows $role)
                $lines=@()
                if($script:result.softwareProgress.encoding -ceq 'UTF8'){
                    $lines=[Text.UTF8Encoding]::new($false,$true).GetString($ob) -split '\r?\n'
                }
                $holds=[Collections.Generic.List[object]]::new()
                foreach($line in $lines){
                    $m=[Text.RegularExpressions.Regex]::Match($line,'^FLITZ_RAM_WARP_HOLD role=(host|queue-only|empty-list|copy-fence|canary|fxc|dxc|fxc-1|dxc-1) phase=([a-z0-9-]{1,40}) hr=([0-9A-F]{8}) completion=(UNASSESSED|NOT_CLAIMED)$')
                    if($m.Success -and $m.Groups[2].Value -cin @('allocator','case-admission','close','control-admission','control-descriptor','control-format','control-pipeline','control-readback','control-root','control-root-serialize','control-upload','control-upload-map','control-upload-null','control-work','cpu-oracle','device','device-state','device-unknown','event','exception','factory','fence','fence-event','fence-sentinel','fence-unknown','fixed-arguments','list','owner-byte-parity','owner-oracle','pre-submit','prepare','queue','readback-map','readback-map-null','readback-retirement','record','shader-held','shader-model','shader-open','shader-read','shader-repeat','signal','software-adapter','wait-unknown','warp-adapter','whole-parity' ) -and $holds.Count -lt 4){$holds.Add([ordered]@{role=$m.Groups[1].Value;phase=$m.Groups[2].Value;hr=$m.Groups[3].Value;completion=$m.Groups[4].Value})}
                }
                $script:result.softwareHold=$holds.ToArray()
            }else{Typed-Diagnostics $ob $eb $row}
            Need $false 'direct tool or software witness HOLD'
        }
        return ,([ordered]@{stdout=$ob;stderr=$eb;identity=$row})
    }finally{
        # Only known direct natural termination and both original EOF may
        # dispose the Process wrapper. Unknown is sticky; no late signal or
        # successor. No claim about all implicit stock child descendants.
        if($null -ne $child -and $row.directExit -ceq 'OBSERVED' -and $row.dualEOF -ceq 'OBSERVED'){$child.Dispose()}
    }
}
function Observe-Includes([byte[]]$body){
    $known=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $total=0L;$traceRows=0;$ordinary=0;$slash=0;$dots=0
    $allRoots=@($script:source)+$script:includeRoots
    $stdout=[Text.UTF8Encoding]::new($false,$true).GetString($body)
    foreach($line in $stdout -split '\r?\n'){
        if($line -cmatch '^Note: including file:\s+(.+)$'){
            $rawInclude=$Matches[1];$traceRows++
            $script:result.includePathObservation=[ordered]@{ordinal=$traceRows;chars=$rawInclude.Length;kind='UNASSESSED';root=-1;forwardSeparator=$false;dotSegments=0;poppedDirectories=0}
            Need ($traceRows -le 4096) 'bounded include trace'
            $resolved=Include-Path $rawInclude $allRoots $script:sdk
            $q=$script:result.includePathObservation
            $q.kind=$resolved.kind;$q.root=$resolved.root;$q.forwardSeparator=$resolved.slash;$q.dotSegments=$resolved.dots;$q.poppedDirectories=$resolved.popped.Count
            Need ($resolved.ok) 'ordinary canonical include trace admission'
            $p=$resolved.path;$which=$resolved.root;$relative=$resolved.relative
            if($resolved.kind -ceq 'DOT_SEGMENTS'){$dots++}elseif($resolved.kind -ceq 'FORWARD_SEPARATOR'){$slash++}else{$ordinary++}
            foreach($prefix in $resolved.popped){
                Parents ([IO.Path]::Combine($prefix,'exact-boundary'))
                $prefixRoot=Include-RootOrdinal $prefix $allRoots $true
                if($prefixRoot -gt 0 -or [string]::Equals($prefix,$script:sdk,[StringComparison]::OrdinalIgnoreCase)){
                    [void](Stock-Access ([IO.DirectoryInfo]::new($prefix)) 'post-include-normalized-directory')
                }
            }
            if($which -eq 0){Need ($relative -cin $script:ownHeaders) 'only exact original include role'}
            if($known.Add($p)){
                Need ($known.Count -le 1024) 'bounded unique include roles'
                Parents $p;$f=[IO.FileInfo]::new($p);$stamp=Stamp $f
                if($which -gt 0){[void](Stock-Access $f ('post-include-root-'+$which))}
                Need ($f.Length -gt 0 -and $f.Length -le 8MB -and $total -le (128MB-$f.Length)) 'bounded post-observed include bytes'
                $fh=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                try{
                    $n=$f.Length;$hash=Hash $fh $n
                    Need ((Hash $fh $n) -ceq $hash -and (Stamp $f) -ceq $stamp) 'same post-observed include role'
                    $selected='POST_OBSERVED_PROTECTED_HEADER'
                    if($which -eq 0){
                        $selected='PRE_HELD_ORIGINAL'
                        Need ($script:sourceByPath.ContainsKey($p) -and $script:sourceByPath[$p].sha256 -ceq $hash) 'exact preheld original header'
                    }elseif($script:stockByPath.ContainsKey($p)){
                        $selected='PRE_HELD_STOCK'
                        Need ($script:stockByPath[$p].row.sha256 -ceq $hash) 'exact preheld selected stock header'
                    }
                    $total+=$n;$script:includeRows.Add([ordered]@{root=$which;relative=$relative;bytes=$n;sha256=$hash;roleAdmission=$selected})
                }finally{$fh.Dispose()}
            }
        }elseif($line -cne '' -and $line -cne 'gpu_compact_warp_ladder.cpp'){Need $false 'unexpected compiler stdout beyond include trace'}
    }
    Need ($traceRows -eq ($ordinary+$slash+$dots) -and $known.Count -gt 0) 'complete actual include normalization census'
    foreach($name in $script:ownHeaders){Need ($known.Contains([IO.Path]::Combine($script:source,$name))) 'every exact original header included'}
    # All eight selected D3D12/DXGI headers must appear in this actual graph.
    foreach($key in $script:currentStock.Keys){
        if($key -cmatch '^sdk-(shared|um)/.+\.h$'){
            Need ($known.Contains($script:currentStock[$key].file.FullName)) 'every exact selected graphics header included'
        }
    }
    $script:result.includeNormalization=[ordered]@{traceRows=$traceRows;ordinary=$ordinary;forwardSeparator=$slash;dotSegments=$dots;unique=$known.Count;observedBytes=$total;otherProtectedHeaders='POST_OBSERVED'}
    $script:result.includePathObservation=$null
}
function Shader-Geometry([byte[]]$b,[string]$role){
    Need ([BitConverter]::IsLittleEndian -and $b.Length -ge 36 -and $b.Length -le 2MB -and
        [Text.Encoding]::ASCII.GetString($b,0,4) -ceq 'DXBC' -and (PeU32 $b 20) -eq 1 -and (PeU32 $b 24) -eq $b.Length) 'exact ordinary generated DXBC container extent'
    $count=PeU32 $b 28
    Need ($count -ge 1 -and $count -le 16 -and (32+4*$count) -le $b.Length) 'bounded DXBC part table'
    $parts=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $intervals=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){
        $offset=PeU32 $b (32+4*$i)
        Need ($offset -ge (32+4*$count) -and $offset -le ($b.Length-8) -and ($offset % 4) -eq 0) 'bounded aligned DXBC part offset'
        $name=[Text.Encoding]::ASCII.GetString($b,[int]$offset,4)
        $n=PeU32 $b ($offset+4)
        Need ($name -cmatch '^[A-Z0-9]{4}$' -and !$parts.ContainsKey($name) -and $n -le ($b.Length-$offset-8)) 'unique bounded DXBC part'
        $end=$offset+8+$n
        foreach($old in $intervals){Need ($end -le $old.offset -or $old.end -le $offset) 'disjoint DXBC part bodies'}
        $entry=[ordered]@{name=$name;offset=$offset;bytes=$n;end=$end}
        $parts.Add($name,$entry);$intervals.Add($entry)
    }
    # The exact standard produced container is completely occupied by its
    # table and contiguous parts; no hidden trailing material or expansion.
    $next=32+4*$count
    for($i=0;$i -lt $count;$i++){
        $hit=$null
        foreach($entry in $intervals){if($entry.offset -eq $next){$hit=$entry}}
        Need ($null -ne $hit) 'complete contiguous DXBC part geometry'
        $next=$hit.end
    }
    Need ($next -eq $b.Length) 'exact DXBC terminal extent'
    if($role -cin @('fxc','canary')){
        $canary=$role -ceq 'canary';$threadsX=if($canary){1}else{256}
        Need ($parts.ContainsKey('SHEX') -and !$parts.ContainsKey('DXIL')) 'stock FXC executable shader part'
        $p=$parts['SHEX'];$at=$p.offset+8
        Need ($p.bytes -ge 8 -and ($p.bytes % 4) -eq 0 -and (PeU32 $b $at) -eq 0x50051 -and (PeU32 $b ($at+4))*4 -eq $p.bytes) 'exact cs_5_1 compute token extent'
        $pos=$at+8;$end=$p.end;$instructions=0;$thread=0
        $typedSRV=0;$typedUAV=[Collections.Generic.HashSet[long]]::new();$shared=0;$typedStores=0
        while($pos -lt $end){
            $instructions++;Need ($instructions -le 65536 -and (!$canary -or $instructions -le 256)) 'bounded shader instruction count'
            $word=PeU32 $b $pos;$op=$word -band 0x7ff
            $len=($word -shr 24) -band 0x7f
            if($op -eq 53){Need ($pos+8 -le $end) 'bounded custom data instruction header';$len=PeU32 $b ($pos+4);Need ($len -ge 2) 'bounded custom data record length'}
            Need ($len -ge 1 -and $len -le (($end-$pos)/4)) 'bounded shader instruction geometry'
            if($op -eq 155){
                Need ($len -eq 4 -and (PeU32 $b ($pos+4)) -eq $threadsX -and (PeU32 $b ($pos+8)) -eq 1 -and (PeU32 $b ($pos+12)) -eq 1) 'exact FXC declared group threads'
                $thread++
            }elseif($op -eq 88){
                Need (!$canary) 'canary has no typed SRV'
                Need ($len -eq 7 -and (PeU32 $b ($pos+4)) -eq 3178054 -and (PeU32 $b ($pos+8)) -eq 0 -and (PeU32 $b ($pos+12)) -eq 0 -and (PeU32 $b ($pos+16)) -eq 0 -and (PeU32 $b ($pos+20)) -eq 17476 -and (PeU32 $b ($pos+24)) -eq 0) 'exact typed buffer SRV t0 space0 declaration'
                $typedSRV++
            }elseif($op -eq 156){
                Need ($len -eq 7 -and (PeU32 $b ($pos+4)) -eq 3272262 -and (PeU32 $b ($pos+20)) -eq 17476 -and (PeU32 $b ($pos+24)) -eq 0) 'exact typed buffer UAV declaration'
                $reg=PeU32 $b ($pos+8)
                Need ($reg -cin @(0,1) -and (!$canary -or $reg -eq 0) -and (PeU32 $b ($pos+12)) -eq $reg -and (PeU32 $b ($pos+16)) -eq $reg -and $typedUAV.Add($reg)) 'exact UAV u0/u1 space0'
            }elseif($op -eq 160){
                Need (!$canary) 'canary has no structured group shared memory'
                Need ($len -eq 5 -and (PeU32 $b ($pos+4)) -eq 1175552 -and (PeU32 $b ($pos+8)) -eq 0 -and (PeU32 $b ($pos+12)) -eq 4 -and (PeU32 $b ($pos+16)) -eq 4096) 'exact structured group shared stride/count'
                $shared++
            }elseif($canary -and $op -in @(89,90,157,158,159,161,162)){
                Need $false 'canary has no other declared resource or shared memory'
            }elseif($canary -and $op -eq 164){$typedStores++}
            $pos+=4*$len
        }
        if($canary){
            Need ($pos -eq $end -and $thread -eq 1 -and $typedSRV -eq 0 -and $typedUAV.Count -eq 1 -and $typedUAV.Contains([long]0) -and $shared -eq 0 -and $typedStores -eq 1) 'complete exact minimal canary typed declarations and store'
            return ,([ordered]@{container='DXBC';parts=$intervals.ToArray();profile='cs_5_1';instructions=$instructions;group=@(1,1,1);typedBindings=@('u0');sharedWords=0;typedStores=1;fullValidator='UNASSESSED'})
        }
        Need ($pos -eq $end -and $thread -eq 1 -and $typedSRV -eq 1 -and $typedUAV.Count -eq 2 -and $shared -eq 1) 'complete exact FXC typed transport declarations'
        return ,([ordered]@{container='DXBC';parts=$intervals.ToArray();profile='cs_5_1';instructions=$instructions;group=@(256,1,1);typedBindings=@('t0','u0','u1');sharedWords=4096;fullValidator='UNASSESSED'})
    }
    Need ($role -ceq 'dxc' -and $parts.ContainsKey('DXIL') -and $parts.ContainsKey('PSV0') -and !$parts.ContainsKey('SHEX')) 'stock DXC executable and PSV parts'
    $p=$parts['DXIL'];$at=$p.offset+8
    Need ($p.bytes -ge 28 -and (PeU32 $b $at) -eq 0x50060 -and (PeU32 $b ($at+4))*4 -eq $p.bytes -and
        [Text.Encoding]::ASCII.GetString($b,[int]($at+8),4) -ceq 'DXIL' -and (PeU32 $b ($at+16)) -eq 16) 'exact cs_6_0 compute DXIL program framing'
    $bitBytes=PeU32 $b ($at+20)
    Need ($bitBytes -ge 4 -and $bitBytes -eq ($p.bytes-24) -and (PeU32 $b ($at+24)) -eq 0xdec04342L) 'bounded complete DXIL bitcode framing'
    $p=$parts['PSV0'];$at=$p.offset+8
    Need ($p.bytes -ge 136 -and (PeU32 $b $at) -eq 52 -and (PeU32 $b ($at+28)) -eq 5 -and
        (PeU32 $b ($at+40)) -eq 256 -and (PeU32 $b ($at+44)) -eq 1 -and (PeU32 $b ($at+48)) -eq 1 -and
        (PeU32 $b ($at+56)) -eq 3 -and (PeU32 $b ($at+60)) -eq 24) 'exact DXIL PSV compute group and three fixed binding records'
    $want=@(@(3,0,0,0,10,0),@(6,0,0,0,10,0),@(6,0,1,1,10,0))
    for($i=0;$i -lt 3;$i++){for($j=0;$j -lt 6;$j++){
        Need ((PeU32 $b ($at+64+24*$i+4*$j)) -eq $want[$i][$j]) 'exact DXIL typed t0/u0/u1 resource record'
    }}
    return ,([ordered]@{container='DXBC';parts=$intervals.ToArray();profile='cs_6_0';bitcodeBytes=$bitBytes;psvRuntimeBytes=52;group=@(256,1,1);typedBindings=@('t0','u0','u1');sharedWords='UNASSESSED_IN_BITCODE';fullValidator='UNASSESSED'})
}
function Coff-Object([byte[]]$b){
    Need ($b.Length -ge 20 -and $b.Length -le 16MB -and (PeU16 $b 0) -eq 34404 -and (PeU16 $b 16) -eq 0) 'ordinary AMD64 standard COFF not linked file'
    $n=PeU16 $b 2;$sym=PeU32 $b 8;$symbols=PeU32 $b 12
    Need ($n -ge 1 -and $n -le 4096 -and 20+40*$n -le $b.Length -and $sym -ge 20+40*$n -and $symbols -gt 0 -and $symbols -le 900000 -and $sym+18*$symbols+4 -le $b.Length) 'bounded COFF section and symbol table'
    $strAt=$sym+18*$symbols;$strN=PeU32 $b $strAt
    Need ($strN -ge 4 -and $strAt+$strN -eq $b.Length) 'complete COFF string table extent'
    return ,([ordered]@{machine='AMD64';sections=$n;symbols=$symbols;linked='NO'})
}
function Resource-Entry([byte[]]$b,[long]$base,[long]$size,[long]$offset,[int]$wanted,[bool]$subdir){
    Need ($offset -ge 0 -and $offset -le ($size-16)) 'bounded manifest resource directory'
    $at=$base+$offset
    $named=PeU16 $b ($at+12);$ids=PeU16 $b ($at+14)
    Need ($named -eq 0 -and $ids -eq 1 -and $offset+24 -le $size) 'only one expected numeric manifest resource at each level'
    $id=PeU32 $b ($at+16);$target=PeU32 $b ($at+20)
    Need ($id -le 65535 -and ($wanted -lt 0 -or $id -eq $wanted) -and ((($target -band 0x80000000L) -ne 0) -eq $subdir)) 'exact numeric resource identity and level'
    $off=$target -band 0x7fffffffL
    Need ($off -gt $offset -and $off -le ($size-16)) 'strict advancing bounded manifest resource entry'
    return ,([ordered]@{id=$id;offset=$off})
}
function Linked-PE([byte[]]$b){
    $g=PeGeometry $b
    $pe=PeU32 $b 60;$opt=$pe+24;$count=PeU16 $b ($pe+6);$table=$opt+(PeU16 $b ($pe+20))
    $characteristics=PeU16 $b ($pe+22);$dll=PeU16 $b ($opt+70);$subsystem=PeU16 $b ($opt+68)
    Need (($characteristics -band 2) -ne 0 -and ($characteristics -band 0x2000) -eq 0 -and $subsystem -eq 3 -and
        ($dll -band 0x4160) -eq 0x4160 -and $g.certificateBytes -eq 0 -and (PeU32 $b ($opt+16)) -gt 0) 'ordinary unsigned x64 console exe with requested image security geometry'
    Need ((PeU32 $b ($opt+108)) -eq 16 -and (PeU32 $b ($opt+224)) -eq 0 -and (PeU32 $b ($opt+228)) -eq 0) 'no managed image directory'
    $headers=PeU32 $b ($opt+60);$sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){
        $at=$table+40*$i;$vs=PeU32 $b ($at+8);$va=PeU32 $b ($at+12);$rs=PeU32 $b ($at+16);$raw=PeU32 $b ($at+20)
        $sections.Add(@{va=$va;span=[Math]::Max($vs,$rs);raw=$raw;rawSize=$rs})
    }
    $rva=PeU32 $b ($opt+128);$size=PeU32 $b ($opt+132)
    Need ($rva -gt 0 -and $size -ge 80 -and $size -le 64KB) 'bounded embedded manifest resource directory'
    $base=PeMap $b $sections $headers $rva $size
    $type=Resource-Entry $b $base $size 0 24 $true
    $id=Resource-Entry $b $base $size $type.offset 1 $true
    $lang=Resource-Entry $b $base $size $id.offset -1 $false
    $entry=$base+$lang.offset;$dataRva=PeU32 $b $entry;$dataN=PeU32 $b ($entry+4)
    Need ($dataRva -ge ($rva+$lang.offset+16) -and $dataRva+$dataN -le $rva+$size -and $dataN -ge 32 -and $dataN -le 64KB -and (PeU32 $b ($entry+12)) -eq 0) 'bounded wholly embedded manifest XML body'
    $dataAt=PeMap $b $sections $headers $dataRva $dataN
    $ms=[IO.MemoryStream]::new($b,[int]$dataAt,[int]$dataN,$false,$false)
    try{
        $set=[Xml.XmlReaderSettings]::new()
        $set.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$set.XmlResolver=$null;$set.MaxCharactersInDocument=65536
        $reader=[Xml.XmlReader]::Create($ms,$set)
        try{
            $doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.Load($reader)
            $nodes=$doc.SelectNodes("//*[local-name()='requestedExecutionLevel']")
            Need ($doc.DocumentElement.LocalName -ceq 'assembly' -and $doc.DocumentElement.NamespaceURI -ceq 'urn:schemas-microsoft-com:asm.v1' -and $nodes.Count -eq 1) 'exact one ordinary embedded execution level'
            $n=$nodes[0]
            Need ($n.NamespaceURI -ceq 'urn:schemas-microsoft-com:asm.v3' -and $n.ParentNode.LocalName -ceq 'requestedPrivileges' -and
                $n.ParentNode.ParentNode.LocalName -ceq 'security' -and $n.ParentNode.ParentNode.ParentNode.LocalName -ceq 'trustInfo' -and
                $n.GetAttribute('level') -ceq 'asInvoker' -and $n.GetAttribute('uiAccess') -ceq 'false' -and
                $doc.SelectNodes("//*[local-name()='dependency' or local-name()='file']").Count -eq 0) 'asInvoker no uiAccess or private assembly redirect'
        }finally{$reader.Dispose()}
    }finally{$ms.Dispose()}
    $nominal=[Collections.Generic.List[object]]::new()
    foreach($kind in @('imports','delayImports')){
        foreach($name in $g[$kind]){
            Need ($name -cmatch '^[a-z0-9_.-]{1,128}\.dll$' -and $name -cnotmatch '\.\.') 'bounded generated image nominal basename'
            if($name -cmatch '^(api-ms-|ext-ms-)[a-z0-9_.-]+\.dll$'){$boundary='OS_API_CONTRACT'}
            else{
                $key='system32/'+$name
                Need ($script:knownSystem.Contains($key)) 'closed generated non-API System32 role'
                if($script:runtimeRequested){Need ($script:currentStock.ContainsKey($key)) 'generated non-API role held before software runtime'}
                $boundary=if($script:currentStock.ContainsKey($key)){'HELD_PROTECTED_SYSTEM32'}else{'PRIOR_NOMINAL_RUNTIME_ROLE_ONLY'}
            }
            $nominal.Add([ordered]@{kind=$kind;name=$name;boundary=$boundary})
        }
    }
    Need ($g.imports.Count -gt 0 -and $nominal.Count -le 128) 'bounded complete generated nominal imports'
    return ,([ordered]@{machine='AMD64';sections=$g.sections;subsystem='CONSOLE';dllCharacteristics=$dll;manifest=[ordered]@{resourceType=24;id=1;language=$lang.id;bytes=$dataN;level='asInvoker';uiAccess=$false};unsigned=$true;nominal=$nominal.ToArray();loader='UNASSESSED'})
}
# Fixed typed lines only. No raw child text is emitted; abnormal exits may
# contribute a known exact prefix, never a parity or completion claim.
function Ladder-ExpectedRows([string]$role){
    Need ($role -cin @('queue-only','empty-list','copy-fence','canary','dxc-1','fxc-1')) 'exact fixed ladder progress role'
    $all=[Collections.Generic.List[string]]::new()
    $parity=[Collections.Generic.List[string]]::new()
    $all.Add('FLITZ_RAM_WARP_PROGRESS role=host phase=main-entry')
    $full=$role -cin @('dxc-1','fxc-1');$hasList=$role -cne 'queue-only'
    $hasCopy=$full -or $role -cin @('copy-fence','canary');$hasCompute=$full -or $role -ceq 'canary'
    $phases=[Collections.Generic.List[string]]::new()
    foreach($p in @('shader-selection-start','shader-selection-complete','factory-start','factory-complete','warp-adapter-start','warp-adapter-complete','adapter-desc-start','software-adapter-proven','device-start','device-created','device-state-proven')){$phases.Add($p)}
    if($full){
        foreach($p in @('case-call','case-entry','shader-model-start','cpu-oracle-start','cpu-oracle-complete','queue-start','queue-complete','allocator-start','allocator-complete','list-start','list-complete','fence-start','fence-complete','event-complete','prepare-start','prepare-complete','record-complete','close-complete','pre-submit-complete','submit-start','submit-returned','signal-accepted','fence-event-accepted','wait-returned','fence-value-returned','device-reason-returned','completion-proven','readback-map-start','readback-mapped','readback-unmapped','readback-retirement-proven','whole-parity-proven','owner-parity-proven')){$phases.Add($p)}
    }else{
        foreach($p in @('control-entry','queue-start','queue-complete','fence-start','fence-complete','event-complete')){$phases.Add($p)}
        if($hasList){foreach($p in @('allocator-start','allocator-complete','list-start','list-complete')){$phases.Add($p)}}
        if($hasCopy){
            foreach($p in @('buffer-start','buffer-complete','upload-seeded')){$phases.Add($p)}
            if($hasCompute){$phases.Add('compute-prepare-start');$phases.Add('compute-prepare-complete')}
            $phases.Add('control-recorded')
        }
        if($hasList){$phases.Add('close-complete')}
        $phases.Add('pre-submit-complete')
        if($hasList){$phases.Add('submit-start');$phases.Add('submit-returned')}
        foreach($p in @('signal-start','signal-accepted','fence-event-accepted','wait-returned','fence-value-returned','device-reason-returned','completion-proven')){$phases.Add($p)}
        if($hasCopy){foreach($p in @('readback-map-start','readback-unmapped','whole-parity-proven')){$phases.Add($p)}}
    }
    foreach($p in $phases){$all.Add(('FLITZ_RAM_WARP_PROGRESS role={0} phase={1}' -f $role,$p))}
    if($full){
        $case=('FLITZ_RAM_WARP_CASE role={0} pages=1 output_words=1544 status_words=520 compact_bytes=6144 fence=1 software=YES parity=YES owner=YES timing=NO' -f $role.Substring(0,3))
        $all.Add($case);$parity.Add($case)
        $all.Add(('FLITZ_RAM_WARP_PROGRESS role={0} phase=case-returned' -f $role))
    }else{$all.Add(('FLITZ_RAM_WARP_PROGRESS role={0} phase=control-returned' -f $role))}
    $all.Add(('FLITZ_RAM_WARP_PROGRESS role={0} phase=device-scope-returned' -f $role))
    $l=if($hasList){'YES'}else{'NO'};$d=if($hasCompute){'YES'}else{'NO'};$c=if($hasCopy){'YES'}else{'NO'}
    $words=if($full){2064}elseif($hasCopy){4}else{0}
    $terminal=('FLITZ_RAM_WARP_LADDER role={0} stage=PASS list={1} dispatch={2} copy={3} readback_words={4} fence=1 software=YES hardware=NO timing=NO' -f $role,$l,$d,$c,$words)
    $all.Add($terminal);$parity.Add($terminal)
    return ,([ordered]@{all=$all.ToArray();parity=$parity.ToArray()})
}
function Software-ProgressReceipt([byte[]]$b,$expected){
    $r=[ordered]@{encoding='UNASSESSED';completeRows=0;prefixRows=0;progressRows=0;caseRows=0;terminalRow=$false;lastProgressRole=$null;lastProgressPhase=$null;lastKnownRow=$null;trailingBytes=$false;unmatchedRows=0;allExpected=$false}
    if($b.Length -gt 32768){$r.encoding='BOUND';return ,$r}
    try{$decoded=[Text.UTF8Encoding]::new($false,$true).GetString($b)}
    catch{$r.encoding='INVALID_UTF8';return ,$r}
    $r.encoding='UTF8'
    $crlf=[string][char]13+[char]10
    $rows=$decoded.Split([string[]]@($crlf),[StringSplitOptions]::None)
    $r.completeRows=$rows.Length-1;$r.trailingBytes=$rows[$rows.Length-1].Length -ne 0
    $cap=[Math]::Min($r.completeRows,$expected.all.Length)
    for($i=0;$i -lt $cap;$i++){
        if($rows[$i] -cne $expected.all[$i]){break}
        $r.prefixRows++
        $known=$expected.all[$i];$r.lastKnownRow=$i+1
        if($known -cmatch '^FLITZ_RAM_WARP_PROGRESS role=(host|queue-only|empty-list|copy-fence|canary|dxc-1|fxc-1) phase=([a-z0-9-]{1,40})$'){
            $r.progressRows++;$r.lastProgressRole=$Matches[1];$r.lastProgressPhase=$Matches[2]
        }elseif($known.StartsWith('FLITZ_RAM_WARP_CASE role=',[StringComparison]::Ordinal)){$r.caseRows++}
        else{$r.terminalRow=$true}
    }
    $r.unmatchedRows=$r.completeRows-$r.prefixRows
    $r.allExpected=(!$r.trailingBytes -and $r.unmatchedRows -eq 0 -and $r.prefixRows -eq $expected.all.Length)
    return ,$r
}
function Software-ProgressControls{
    $pins=@(
        @('queue-only',29,28,0,1939,'e6b2a618496277ee8472084930c306790bbd7c9a65a20183da6437b5964b5f05'),
        @('empty-list',36,35,0,2373,'c43f97ac288122a0f140f25547edd8e8f1cb2f6ad88ea862b94a69eed52015dc'),
        @('copy-fence',43,42,0,2820,'0cc9175eac2a966b86a452c8497edfb96b358a21e405f2b2ea2e83f0084c35c8'),
        @('canary',45,44,0,2786,'d6efb6d563e1cd8327b4975f15ec270895aeaef85c162d0f6a428e586c8d10ec'),
        @('dxc-1',49,47,1,3065,'a9b91dc149c83ebd22df44b219051e470d0d2ff85fe8a06d0d3efd6cabf57baf'),
        @('fxc-1',49,47,1,3065,'50fec7a673a2dd5404ace443b1e60f5421ec16d4adcc99a74748905e5acd06e0')
    )
    $crlf=[string][char]13+[char]10
    $encode=[Text.Encoding]::ASCII
    foreach($pin in $pins){
        $role=$pin[0];$expected=Ladder-ExpectedRows $role
        $full=$encode.GetBytes([string]::Join($crlf,$expected.all)+$crlf)
        Need ($expected.all.Length -eq $pin[1] -and $expected.parity.Length -eq (1+$pin[3]) -and $full.Length -eq $pin[4] -and
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($full)).ToLowerInvariant() -ceq $pin[5]) 'fixed exact ladder progress grammar'
        $a=Software-ProgressReceipt $full $expected
        Need ($a.allExpected -and $a.prefixRows -eq $pin[1] -and $a.progressRows -eq $pin[2] -and $a.caseRows -eq $pin[3] -and $a.terminalRow -and $a.lastProgressRole -ceq $role -and $a.lastProgressPhase -ceq 'device-scope-returned') 'complete stage parser control'
        $a=Software-ProgressReceipt ($encode.GetBytes($expected.all[0]+$crlf)) $expected
        Need (!$a.allExpected -and $a.prefixRows -eq 1 -and $a.progressRows -eq 1 -and $a.lastProgressRole -ceq 'host' -and $a.lastProgressPhase -ceq 'main-entry' -and $a.unmatchedRows -eq 0 -and !$a.trailingBytes) 'known exact prefix parser control'
        $a=Software-ProgressReceipt ([byte[]]@()) $expected
        Need (!$a.allExpected -and $a.prefixRows -eq 0 -and $null -eq $a.lastProgressPhase -and !$a.trailingBytes) 'empty progress parser control'
        $a=Software-ProgressReceipt ($encode.GetBytes($expected.all[0]+$crlf+$expected.all[2]+$crlf+$expected.all[1]+$crlf)) $expected
        Need (!$a.allExpected -and $a.prefixRows -eq 1 -and $a.unmatchedRows -eq 2 -and $a.lastProgressPhase -ceq 'main-entry') 'out-of-order progress parser control'
        $a=Software-ProgressReceipt ($encode.GetBytes($expected.all[0]+$crlf+$expected.all[1])) $expected
        Need (!$a.allExpected -and $a.prefixRows -eq 1 -and $a.trailingBytes -and $a.unmatchedRows -eq 0) 'incomplete progress line parser control'
        $a=Software-ProgressReceipt ([byte[]]@(255)) $expected
        Need (!$a.allExpected -and $a.prefixRows -eq 0 -and $a.encoding -ceq 'INVALID_UTF8') 'invalid UTF8 progress parser control'
        $a=Software-ProgressReceipt ($encode.GetBytes([string]::Join($crlf,$expected.all)+$crlf+'UNKNOWN'+$crlf)) $expected
        Need (!$a.allExpected -and $a.prefixRows -eq $pin[1] -and $a.unmatchedRows -eq 1) 'extra progress row parser control'
    }
    return ,([ordered]@{full=6;prefix=6;negative=30;fileIo='NO';child='NO'})
}
function Check-SoftwareOutput([string]$role,[byte[]]$b){
    $expected=Ladder-ExpectedRows $role
    $a=Software-ProgressReceipt $b $expected
    $script:result.softwareProgress=$a
    $crlf=[string][char]13+[char]10
    $body=[Text.Encoding]::ASCII.GetBytes([string]::Join($crlf,$expected.all)+$crlf)
    Need ($a.allExpected -and $b.Length -eq $body.Length -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)) -ceq
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($body))) 'complete exact single original software stage'
    return ,([ordered]@{role=$role;progress=$a;rows=$expected.parity;stdout=(Byte-Receipt $b)})
}
function Exact-Directory([string]$role,[string]$path,[string]$owner,[string]$sha){
    Need ([IO.Path]::IsPathFullyQualified($path) -and [IO.Path]::GetFullPath($path) -ceq $path) 'exact stock directory path'
    if(!$script:dirSeen.Add($path)){return}
    Parents ([IO.Path]::Combine($path,'boundary'))
    $a=Stock-Access ([IO.DirectoryInfo]::new($path)) $role
    Need (($owner -ceq '' -or $a.owner -ceq $owner) -and ($sha -ceq '' -or $a.sha256 -ceq $sha)) 'exact prior selected directory access or current fixed boundary'
    $row=[ordered]@{role=$role;owner=$a.owner;aclSha256=$a.sha256;repeat=$false}
    $script:directoryReceipts.Add($row)
    $script:rootRows.Add([ordered]@{role=$role;path=$path;owner=$a.owner;aclSha256=$a.sha256;row=$row})
}
function Known-Stock($p){
    $role=JText $p 'role';$root=JText $p 'root';$relative=JText $p 'relative';$kind=JText $p 'kind'
    Need ($role -ceq ($root+'/'+$relative) -and !$script:currentStock.ContainsKey($role) -and
        $kind -cin @('ENGINE','PE','OS_BOUNDARY','HEADER','COFF_ARCHIVE')) 'unique exact selected known stock role'
    $path=Exact-RolePath $root $relative
    $h=Stock-Role $path $role (JLong $p 'bytes') (JText $p 'sha256') (JText $p 'fileVersion')
    Need ($h.row.owner -ceq (JText $p 'owner') -and $h.row.aclSha256 -ceq (JText $p 'aclSha256') -and [string]$h.row.fileVersion -ceq (JText $p 'fileVersion')) 'exact known prior role current owner ACL version'
    $script:currentStock.Add($role,$h);$script:stockByPath.Add($path,$h)
    if($kind -ceq 'COFF_ARCHIVE'){
        $b=[byte[]]::new(8);$h.stream.Position=0;$h.stream.ReadExactly($b,0,8)
        Need ([Text.Encoding]::ASCII.GetString($b) -ceq ('!<arch>'+[char]10)) 'normal selected static COFF archive magic'
        $script:archives.Add([ordered]@{role=$role;bytes=$h.row.bytes;magic='COFF_ARCHIVE';members='UNASSESSED'})
    }elseif($kind -ceq 'PE'){$script:peSpecs.Add([ordered]@{h=$h;pin=$p})}
    elseif($kind -ceq 'HEADER'){$script:headerCount++}
}
function Open-NovelRole([string]$root,[string]$relative,[string]$role){
    $path=Exact-RolePath $root $relative
    if($script:linkPriorPins.ContainsKey($role)){
        $pin=$script:linkPriorPins[$role]
        Need ((JLong $pin 'bytes') -gt 0 -and (JLong $pin 'bytes') -le 16MB) 'exact prior current bounded linker role extent'
        $h=Stock-Role $path $role (JLong $pin 'bytes') (JText $pin 'sha256') (JText $pin 'fileVersion')
        Need ($h.row.owner -ceq (JText $pin 'owner') -and $h.row.aclSha256 -ceq (JText $pin 'aclSha256')) 'exact prior current linker role owner and ACL'
        return ,$h
    }
    return ,(Stock-Role $path $role 0 '' '')
}
function Match-NovelPrior($h,$row,$g,[string]$priorRole=''){
    if($priorRole -ceq ''){$priorRole=$h.row.role}else{
        Need ($h.row.role -ceq 'sdk-bin/servicingcommon.dll' -and $priorRole -ceq 'system32/servicingcommon.dll') 'only exact same-body selected servicingcommon signer comparison'
        Need ($script:linkPriorPins.ContainsKey($priorRole)) 'exact prior System32 servicingcommon role observation'
    }
    if(!$script:linkPriorPins.ContainsKey($priorRole)){return}
    $pin=$script:linkPriorPins[$priorRole]
    $s=$row.signature;$leaf=$s.signer;$chain=$s.chain
    $signature=$pin.GetProperty('signature')
    Need ($s.kind -ceq (JText $signature 'kind') -and $leaf.simpleName -ceq (JText $signature 'leafName') -and
        $leaf.issuerSimpleName -ceq (JText $signature 'issuerName') -and $leaf.subject -ceq (JText $signature 'subject') -and
        $leaf.issuer -ceq (JText $signature 'issuer') -and $leaf.derBytes -eq (JLong $signature 'derBytes') -and
        $leaf.derSHA256 -ceq (JText $signature 'derSHA256') -and $leaf.thumbprintSHA1 -ceq (JText $signature 'thumbprintSHA1')) 'exact prior current observed linker role leaf'
    $want=$signature.GetProperty('chain')
    Need ($want.GetArrayLength() -eq 3 -and $chain.elements.Count -eq 3) 'exact prior current observed linker chain count'
    $i=0
    foreach($node in $want.EnumerateArray()){
        Need ($chain.elements[$i].simpleName -ceq (JText $node 'name') -and
            $chain.elements[$i].derSHA256 -ceq (JText $node 'derSHA256')) 'exact prior current observed linker chain node'
        $i++
    }
    $nominal=$pin.GetProperty('nominal')
    Same-Strings $g.imports (JStrings $nominal 'imports' 512)
    Same-Strings $g.delayImports (JStrings $nominal 'delayImports' 512)
    Need ($g.certificateBytes -eq (JLong $nominal 'certificateBytes') -and $g.sections -eq (JLong $nominal 'sections')) 'exact prior current observed linker nominal body'
}
function Novel-Stock([string]$role,[string]$relative,$command){
    Need ($role -ceq ('system32/'+$relative) -and $script:novelNames.Contains($role) -and !$script:currentStock.ContainsKey($role)) 'exact distinct novel System32 role'
    $row=[ordered]@{role=$role;status='HOLD';held=$null;signature=$null;nominal=$null;predicate=$null;failureType=$null;hresult=$null;errorLine=$null}
    $script:novelReceipts.Add($row)
    $script:result.predicate=$null;$script:result.accessRole=$null;$script:result.deniedAccess=$null
    try{
        $h=Open-NovelRole 'system32' $relative $role
        $row.held=$h.row
        Need ($h.row.owner -ceq $script:ti -and $h.row.aclSha256 -ceq $script:systemFileACL -and
            $h.row.fileVersion -is [string] -and $h.row.fileVersion.Length -gt 0) 'exact current protected novel role metadata'
        Observe-NovelSystemSignature $h $command $row
        $g=Read-Pe $h
        Match-NovelPrior $h $row $g
        $row.nominal=[ordered]@{machine=$g.machine;sections=$g.sections;imports=$g.imports;delayImports=$g.delayImports;certificateBytes=$g.certificateBytes;closure='CURRENT_OS_BOUNDARY_ONLY'}
        $script:currentStock.Add($role,$h);$script:stockByPath.Add($h.file.FullName,$h)
        $row.status='OBSERVED'
    }catch{
        $row.predicate=$script:result.predicate
        $type=$_.Exception.GetType().FullName;$row.failureType=if($type -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$type}else{'OTHER'}
        $row.hresult=[int]$_.Exception.HResult;$row.errorLine=$_.InvocationInfo.ScriptLineNumber
        $row.deniedAccess=$script:result.deniedAccess
    }
}
function Same-ServicingCommonBody($sdkHeld,$systemHeld){
    Need ($sdkHeld.row.role -ceq 'sdk-bin/servicingcommon.dll' -and $systemHeld.row.role -ceq 'system32/servicingcommon.dll' -and
        $sdkHeld.file.FullName -ceq (Exact-RolePath 'sdk-bin' 'servicingcommon.dll') -and
        $systemHeld.file.FullName -ceq (Exact-RolePath 'system32' 'servicingcommon.dll') -and
        $sdkHeld.row.bytes -eq 1045304 -and $systemHeld.row.bytes -eq 1045304 -and
        $sdkHeld.row.sha256 -ceq '3c75589afbab85b103a8d3c91022a55ba4ce448a36b3d8c48713c8163d4881f3' -and
        $systemHeld.row.sha256 -ceq $sdkHeld.row.sha256 -and
        $sdkHeld.row.fileVersion -ceq '10.0.26100.34029 (WinBuild.160101.0800)' -and
        $systemHeld.row.fileVersion -ceq $sdkHeld.row.fileVersion) 'only exact independently held same servicingcommon body identities'
    $left=[byte[]]::new(65536);$right=[byte[]]::new(65536)
    $sdkHeld.stream.Position=0;$systemHeld.stream.Position=0
    $remaining=1045304
    while($remaining -gt 0){
        $n=[Math]::Min(65536,$remaining)
        $sdkHeld.stream.ReadExactly($left,0,$n);$systemHeld.stream.ReadExactly($right,0,$n)
        for($i=0;$i -lt $n;$i++){if($left[$i] -ne $right[$i]){return $false}}
        $remaining-=$n
    }
    return ($sdkHeld.stream.ReadByte() -eq -1 -and $systemHeld.stream.ReadByte() -eq -1)
}
function Novel-SdkLink([string]$role,$command){
    $relative=switch -CaseSensitive ($role){
        'sdk-bin/midlrtmd.dll'{'midlrtmd.dll'}
        'sdk-bin/servicingcommon.dll'{'servicingcommon.dll'}
        default{Need $false 'only two fixed SDK linker roles'}
    }
    Need ($script:novelNames.Contains($role) -and !$script:currentStock.ContainsKey($role)) 'exact distinct novel SDK linker role'
    $row=[ordered]@{role=$role;status='HOLD';held=$null;signature=$null;nominal=$null;predicate=$null;failureType=$null;hresult=$null;errorLine=$null}
    $script:novelReceipts.Add($row)
    $script:result.predicate=$null;$script:result.accessRole=$null;$script:result.deniedAccess=$null
    try{
        $h=Open-NovelRole 'sdk-bin' $relative $role
        $row.held=$h.row
        Need ($h.row.owner -ceq 'S-1-5-18' -and
            $h.row.aclSha256 -ceq '240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e' -and
            $h.row.fileVersion -is [string] -and $h.row.fileVersion.Length -gt 0) 'exact current protected SDK linker role metadata'
        $sameSystemBody=$false
        if($role -ceq 'sdk-bin/servicingcommon.dll' -and $h.row.bytes -eq 1045304 -and
            $h.row.sha256 -ceq '3c75589afbab85b103a8d3c91022a55ba4ce448a36b3d8c48713c8163d4881f3' -and
            $h.row.fileVersion -ceq '10.0.26100.34029 (WinBuild.160101.0800)'){
            Need ($script:currentStock.ContainsKey('system32/servicingcommon.dll')) 'exact independently held prior System32 servicingcommon body'
            $systemHeld=$script:currentStock['system32/servicingcommon.dll']
            Need (Same-ServicingCommonBody $h $systemHeld) 'complete independently held same servicingcommon bytes'
            $sameSystemBody=$true
        }
        $row['sameExactSystemBody']=$sameSystemBody
        Observe-Signature $h $command $row
        $signature=$row.signature;$leaf=$signature.signer;$chain=$signature.chain
        # The exact prior current midlrtmd role is an mt.exe direct import.
        # The sole unobserved SDK body is the actual rcdll.dll same-bin
        # servicingcommon import. Both require the ordinary exact primary
        # SDK publisher chain; no generic substitution or OS fallback.
        if(!$sameSystemBody){
            Need ($signature.kind -ceq 'Authenticode' -and $leaf.simpleName -ceq 'Microsoft Corporation' -and
            $leaf.subject -ceq 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -and
            $leaf.issuerSimpleName -ceq 'Microsoft Windows Code Signing PCA 2024' -and
            $leaf.issuer -ceq 'CN=Microsoft Windows Code Signing PCA 2024, O=Microsoft Corporation, C=US' -and
            $chain.elements.Count -eq 3 -and $chain.elements[0].simpleName -ceq $leaf.simpleName -and
            $chain.elements[0].derSHA256 -ceq $leaf.derSHA256 -and
            $chain.elements[1].simpleName -ceq 'Microsoft Windows Code Signing PCA 2024' -and
            $chain.elements[1].derSHA256 -ceq 'fe229efc927f6d77b738896752a21803a59736baa17bf5be9a50c72e219cbcd2' -and
            $chain.elements[2].simpleName -ceq 'Microsoft Root Certificate Authority 2010' -and
            $chain.elements[2].derSHA256 -ceq 'df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e') 'fixed SDK linker role ordinary primary chain'
        }
        $g=Read-Pe $h
        if($sameSystemBody){Match-NovelPrior $h $row $g 'system32/servicingcommon.dll'}else{Match-NovelPrior $h $row $g}
        $row.nominal=[ordered]@{machine=$g.machine;sections=$g.sections;imports=$g.imports;delayImports=$g.delayImports;certificateBytes=$g.certificateBytes;closure='FINITE_NOMINAL_ONLY'}
        # Unlike a fixed System32 boundary, each selected SDK image
        # contributes all its ordinary and delay imports to the closed check.
        $script:nominalRows.Add([ordered]@{role=$role;machine=$g.machine;sections=$g.sections;imports=$g.imports;delayImports=$g.delayImports;certificateBytes=$g.certificateBytes;dependencyClosure='FINITE_NOMINAL_ONLY'})
        $script:nominalByRole.Add($role,$g)
        $script:currentStock.Add($role,$h);$script:stockByPath.Add($h.file.FullName,$h)
        $row.status='OBSERVED'
    }catch{
        $row.predicate=$script:result.predicate
        $type=$_.Exception.GetType().FullName;$row.failureType=if($type -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$type}else{'OTHER'}
        $row.hresult=[int]$_.Exception.HResult;$row.errorLine=$_.InvocationInfo.ScriptLineNumber
        $row.deniedAccess=$script:result.deniedAccess
    }
}
function Link-AuxiliaryPlacement{
    $sdkMidl=Present-File (Exact-RolePath 'sdk-bin' 'midlrtmd.dll')
    $systemMidl=Present-File (Exact-RolePath 'system32' 'midlrtmd.dll')
    $row=[ordered]@{sdkMidlPresent=$sdkMidl;systemMidlPresent=$systemMidl;selectedRole=$null;shadowChecks=0;directChildPath='COMPILER_BIN;SDK_BIN;SYSTEM32';implicitlyStartedHelpers='UNASSESSED'}
    $script:result.linkAuxiliary=$row
    Need ($sdkMidl -and !$systemMidl) 'exact prior unique SDK-bin midlrtmd placement'
    Need (!(Present-File (Exact-RolePath 'compiler-bin' 'midlrtmd.dll'))) 'no fixed compiler-bin midlrtmd shadow'
    $row.shadowChecks++
    $row.selectedRole='sdk-bin/midlrtmd.dll'
    $row['sdkServicingCommonPresent']=Present-File (Exact-RolePath 'sdk-bin' 'servicingcommon.dll')
    Need ($row.sdkServicingCommonPresent) 'exact observed SDK same-bin servicingcommon role remains present'
    foreach($name in @('rc.exe','rcdll.dll','mt.exe')){
        Need ($script:currentStock.ContainsKey('sdk-bin/'+$name)) 'exact previously observed SDK linker auxiliary held'
        foreach($root in @('compiler-bin','system32')){
            Need (!(Present-File (Exact-RolePath $root $name))) 'no fixed duplicate auxiliary at another admitted stock root'
            $row.shadowChecks++
        }
    }
    return $row.selectedRole
}
$held=[Collections.Generic.List[object]]::new()
$rows=[Collections.Generic.List[object]]::new()
$stock=[Collections.Generic.List[object]]::new()
$stockRows=[Collections.Generic.List[object]]::new()
$stockBytes=0L;$reservedBytes=0L
$signatureRows=[Collections.Generic.List[object]]::new()
$nominalRows=[Collections.Generic.List[object]]::new()
$nominalByRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$novelReceipts=[Collections.Generic.List[object]]::new()
$rootRows=[Collections.Generic.List[object]]::new()
$directoryReceipts=[Collections.Generic.List[object]]::new()
$dirSeen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$nonEffectiveCreatorOwnerKeys=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$nonEffectiveCreatorOwnerRepeated=0
$sourceByPath=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
$stockByPath=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
$currentStock=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$knownSystem=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$novelNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$linkPriorPins=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$peSpecs=[Collections.Generic.List[object]]::new()
$headerCount=0;$archives=[Collections.Generic.List[object]]::new()
$includeRows=[Collections.Generic.List[object]]::new()
$directRows=[Collections.Generic.List[object]]::new()
$outputs=[Collections.Generic.List[object]]::new()
$outputByRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$psRoot='C:\Program Files\PowerShell\7'
$ti='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$systemFileACL='7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f'
$oldModulePath=$env:PSModulePath;$PSModuleAutoLoadingPreference='None';$modulePathChanged=$false
$doc=$null;$runtimeRequested=$false;$work=$null;$owner=$null;$stageIdentity=$null;$tokenOwner=$null
$outputOwners=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$result=[ordered]@{schema='FLITZ_RAM_STOCK_D3D12_WARP_OPERATION_LADDER_R1';status='HOLD';phase='host';source=$env:GITHUB_SHA;image=$env:ImageVersion;runtimeRequested=$false;predicate=$null;accessRole=$null;deniedAccess=$null;postFailure=$null;sourceRoles=@();stockRoles=@();directories=@();nonEffectiveCreatorOwner=@();nonEffectiveCreatorOwnerRepeated=0;signatures=@();novelSystem32=@();novelSdkLinker=@();linkAuxiliary=$null;nominalImports=@();nominalEdge=$null;nominalEdgeCount=0;apiContracts=@();archives=@();includeNormalizationControls=$null;includePathObservation=$null;includeNormalization=$null;includes=@();direct=@();shaders=@();coff=$null;linkedPE=$null;outputRoles=@();outputOwners=@();outputOwnerObservation=$null;stageIdentity=$null;tokenOwner=$null;ownerControls=$null;softwareRows=@();softwareHold=@();softwareProgress=$null;softwareProgressControls=$null;runtime='NO';device='NO';hardware='NO';timing='NO';physical='NO';trustScope='ORDINARY_STOCK_PROVIDER_AND_CURRENT_ONLINE_CHAIN';SDKAndCompilerDistributionRights='UNASSESSED';completeLoaderGraph='UNASSESSED';processTreeRetirement='UNASSESSED';artifactUpload='NO';SACOn='UNASSESSED'}
try{
    Need ($IsWindows -and [Environment]::Is64BitProcess -and $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and [Environment]::OSVersion.Version.Build -eq 26100 -and $env:ImageOS -ceq 'win25-vs2026' -and $env:ImageVersion -ceq '20261213.340.1') 'exact prior genuine standard hosted image'
    Need ($env:GITHUB_REPOSITORY -ceq 'strmt7/FlitzRAM' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:GITHUB_ACTOR -ceq 'strmt7' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:REPOSITORY_PRIVATE -ceq 'false' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64' -and $env:GITHUB_SHA -cmatch '^[0-9a-f]{64}$' -and $env:GITHUB_WORKFLOW_SHA -ceq $env:GITHUB_SHA -and $env:EXPECTED_MAIN -ceq $env:GITHUB_SHA) 'exact owner manual public stock main'
    Need ($env:FLITZ_SOFTWARE_WARP -cin @('true','false')) 'explicit fixed Boolean software WARP authorization'
    $runtimeRequested=$env:FLITZ_SOFTWARE_WARP -ceq 'true';$result.runtimeRequested=$runtimeRequested
    foreach($n in @('CL','_CL_','LINK','_LINK_','DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','CORECLR_ENABLE_PROFILING','CORECLR_PROFILER','CORECLR_PROFILER_PATH','CORECLR_PROFILER_PATH_32','CORECLR_PROFILER_PATH_64','COR_ENABLE_PROFILING','COR_PROFILER','COR_PROFILER_PATH','COR_PROFILER_PATH_32','COR_PROFILER_PATH_64','DEVPATH','__COMPAT_LAYER')){Need ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($n,'Process'))) 'no named ambient options or startup injection selectors'}
    Need ([string]::Equals($env:SystemRoot,'C:\Windows',[StringComparison]::OrdinalIgnoreCase) -and [string]::Equals($env:windir,'C:\Windows',[StringComparison]::OrdinalIgnoreCase)) 'exact current Windows roots'
    Need ([IO.DriveInfo]::new('C:\').AvailableFreeSpace -ge 8GB) 'fresh ordinary hosted disk floor'
    $result.phase='source'
    $repo=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\')
    $source=[IO.Path]::Combine($repo,'research\adaptive_page')
    $ownHeaders=@('gpu_compact_predecessor.hpp','gpu_compact_d3d12.hpp','owned_adaptive_page.hpp','adaptive_page.hpp')
    $publicSourceNames=@($ownHeaders)+@('gpu_compact_warp_ladder.cpp','gpu_compact_predecessor.hlsl','gpu_compact_warp_ladder_canary.hlsl')
    $specs=@(
        @('research\adaptive_page\gpu_compact_predecessor.hpp',9504,'9994f36bfa8c01718e69e4c0a7e77fbfaef10462861cae6253f770699433d06f'),
        @('research\adaptive_page\gpu_compact_d3d12.hpp',17110,'05187a50728ffd597b7c83e46a19f7a4370b9520a6ada7ea85a43fc6f8ab100f'),
        @('research\adaptive_page\gpu_compact_predecessor.hlsl',5090,'400112e7e335578e8d859de556053bd81d35783951523a523e7728741ad892ed'),
        @('research\adaptive_page\owned_adaptive_page.hpp',122892,'5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd'),
        @('research\adaptive_page\adaptive_page.hpp',12501,'66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8'),
        @('research\adaptive_page\gpu_compact_warp_ladder.cpp',34064,'e132196cccec011126cd1877a6e68e8b85df39cb4ca3c1e7cb85c432f72aedd7'),
        @('research\adaptive_page\gpu_compact_warp_ladder_canary.hlsl',460,'ca96445fea1b613d226feaedb36b8b9eff1e0dc54d65d598c36d6a7e81fe4480'),
        @('tools\native_qualification\warp_stock_role_pins.json',129701,'0b04c0733048e87afe3f824c9bef458e4e9779dac4b1ba1dc4ab8f12e00ccf2e')
    )
    foreach($spec in $specs){
        $path=[IO.Path]::Combine($repo,$spec[0])
        $row=Hold $path $spec[1] $spec[2] ($spec[0].Replace('\','/'))
        $rows.Add($row);$sourceByPath.Add($path,$row)
    }
    Need ($rows.Count -eq 8) 'closed exact current original source and manifest roster'
    $manifestHeld=$held[$held.Count-1];$raw=[byte[]]::new([int]$manifestHeld.row.bytes)
    $manifestHeld.stream.Position=0;$manifestHeld.stream.ReadExactly($raw,0,$raw.Length)
    Need ($manifestHeld.stream.ReadByte() -eq -1 -and (Byte-Receipt $raw).sha256 -ceq $manifestHeld.row.sha256) 'exact held role manifest body'
    $doc=[System.Text.Json.JsonDocument]::Parse([Text.UTF8Encoding]::new($false,$true).GetString($raw))
    $manifest=$doc.RootElement
    Need ((JText $manifest 'schema') -ceq 'FLITZ_RAM_WARP_FIXED_ROLE_PINS_R1' -and (JText $manifest 'image') -ceq $env:ImageVersion) 'exact prior role manifest schema and image'
    $msvc='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025'
    $kits='C:\Program Files (x86)\Windows Kits\10'
    $sdk=[IO.Path]::Combine($kits,'Include\10.0.26100.0')
    $roots=[ordered]@{
        'compiler-bin'=[IO.Path]::Combine($msvc,'bin\Hostx64\x64')
        'sdk-bin'=[IO.Path]::Combine($kits,'bin\10.0.26100.0\x64')
        'sdk-shared'=[IO.Path]::Combine($sdk,'shared')
        'sdk-um'=[IO.Path]::Combine($sdk,'um')
        'msvc-lib'=[IO.Path]::Combine($msvc,'lib\x64')
        'sdk-ucrt-lib'=[IO.Path]::Combine($kits,'Lib\10.0.26100.0\ucrt\x64')
        'sdk-um-lib'=[IO.Path]::Combine($kits,'Lib\10.0.26100.0\um\x64')
        'system32'='C:\Windows\System32'
        'engine'=$psRoot
        'netfx64'='C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
    }
    $includeRoots=@([IO.Path]::Combine($msvc,'include'),[IO.Path]::Combine($sdk,'ucrt'),$roots['sdk-shared'],$roots['sdk-um'],[IO.Path]::Combine($sdk,'winrt'))
    $result.phase='software-progress-controls';$result.softwareProgressControls=Software-ProgressControls
    $result.phase='include-normalizer-controls';$result.includeNormalizationControls=Include-PathControls
    $result.phase='stock-root-metadata'
    $rootPins=$manifest.GetProperty('roots');Need ($rootPins.GetArrayLength() -eq 8) 'eight exact prior stock root pins'
    foreach($p in $rootPins.EnumerateArray()){
        $role=JText $p 'role'
        Need ($role -cin @('compiler-bin','sdk-bin','sdk-shared','sdk-um','msvc-lib','sdk-ucrt-lib','sdk-um-lib','system32')) 'closed exact prior stock root role'
        Exact-Directory $role $roots[$role] (JText $p 'owner') (JText $p 'aclSha256')
    }
    Need ($rootRows.Count -eq 8) 'complete unique prior root roster'
    Exact-Directory 'stock-powershell-root' $psRoot '' ''
    Exact-Directory 'stock-security-module-root' ([IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security')) '' ''
    Exact-Directory 'netfx64-fixed-delay-root' $roots['netfx64'] '' ''
    for($i=0;$i -lt $includeRoots.Count;$i++){Exact-Directory ('include-root-'+$i) $includeRoots[$i] '' ''}
    Need ($rootRows.Count -eq 14) 'complete exact root and include directory roster'
    $result.phase='fixed-prior-linker-observations'
    $previousLink=$manifest.GetProperty('linkPreviouslyObserved')
    $previousRoles=@('system32/imagehlp.dll','system32/msvcrt.dll','system32/user32.dll','system32/servicingcommon.dll','system32/shell32.dll','sdk-bin/midlrtmd.dll')
    Need ($previousLink.GetArrayLength() -eq $previousRoles.Count) 'exact six prior current linker role observations'
    $index=0
    foreach($p in $previousLink.EnumerateArray()){
        $role=JText $p 'role'
        Need ($role -ceq $previousRoles[$index]) 'exact ordered prior current linker role observation'
        $linkPriorPins.Add($role,$p);$index++
    }
    $result.phase='stock-role-metadata'
    $all=$manifest.GetProperty('roles');$novel=$manifest.GetProperty('novelSystem32')
    Need ($all.GetArrayLength() -eq 71 -and $novel.GetArrayLength() -eq 11) 'closed known and eleven fixed System32 role manifests'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $build=0;$software=0;$knownSelectedBytes=0L
    foreach($p in $all.EnumerateArray()){
        $role=JText $p 'role';$phase=JText $p 'phase'
        Need ($seen.Add($role) -and $phase -cin @('build','software-runtime')) 'unique closed role phase'
        if((JText $p 'root') -ceq 'system32'){[void]$knownSystem.Add($role)}
        if($phase -ceq 'build'){$build++}else{$software++;if(!$runtimeRequested){continue}}
        Known-Stock $p
        $knownSelectedBytes+=(JLong $p 'bytes')
    }
    $knownCount=if($runtimeRequested){71}else{65}
    $knownBytes=if($runtimeRequested){196066594L}else{180097666L}
    $peCount=if($runtimeRequested){33}else{27}
    Need ($build -eq 65 -and $software -eq 6 -and $currentStock.Count -eq $knownCount -and
        $stockBytes -eq $knownBytes -and $reservedBytes -eq $knownBytes -and $knownSelectedBytes -eq $knownBytes -and
        $peSpecs.Count -eq $peCount -and $archives.Count -eq 11 -and $headerCount -eq 8) 'complete exact current known-role extents and kind census'
    $result.phase='stock-engine'
    Need ($ExecutionContext.SessionState.LanguageMode.ToString() -ceq 'FullLanguage' -and [string]::Equals($PSHOME,$psRoot,[StringComparison]::OrdinalIgnoreCase)) 'exact ordinary stock PowerShell home'
    $proc=[Diagnostics.Process]::GetCurrentProcess()
    try{Need ($proc.Id -eq $PID -and [string]::Equals($proc.MainModule.FileName,[IO.Path]::Combine($psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'exact loaded stock engine'}finally{$proc.Dispose()}
    Need ([string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,[IO.Path]::Combine($psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'exact loaded stock SMA'
    foreach($role in @('engine/pwsh.exe','engine/System.Management.Automation.dll','engine/Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1','engine/Microsoft.PowerShell.Security.dll','engine/Modules/Microsoft.PowerShell.Security/Security.types.ps1xml')){
        Need ($currentStock.ContainsKey($role)) 'exact five protected engine and Security roles held'
    }
    $result.phase='stock-signature-cmdlet'
    $env:PSModulePath=[IO.Path]::Combine($psRoot,'Modules');$modulePathChanged=$true
    $import=CommandIdentity 'Microsoft.PowerShell.Core\Import-Module' 'Import-Module' 'Microsoft.PowerShell.Core' 'System.Management.Automation.dll'
    $securityManifest=[IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
    & $import -Name $securityManifest -Scope Local -ErrorAction Stop
    $getSig=CommandIdentity 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature' 'Get-AuthenticodeSignature' 'Microsoft.PowerShell.Security' 'Microsoft.PowerShell.Security.dll'
    Need ($PSModuleAutoLoadingPreference -ceq 'None' -and $env:PSModulePath -ceq [IO.Path]::Combine($psRoot,'Modules')) 'exact stock Security command resolution'
    $result.phase='known-current-role-signatures-and-nominal-PE'
    foreach($spec in $peSpecs){
        Observe-KnownSignature $spec.h $getSig ($spec.pin.GetProperty('signature'))
        Observe-KnownNominal $spec.h $spec.pin
    }
    Need ($signatureRows.Count -eq $peCount -and $nominalRows.Count -eq $peCount) 'complete exact known selected PE current signatures and nominal geometry'
    $result.phase='fixed-novel-OS-role-batch'
    $fixedNovel=@('system32/imagehlp.dll','system32/msvcp_win.dll','system32/win32u.dll','system32/kernelbase.dll','system32/dcomp.dll','system32/mfplat.dll','system32/userenv.dll','system32/msvcrt.dll','system32/user32.dll','system32/servicingcommon.dll','system32/shell32.dll')
    foreach($role in $fixedNovel){[void]$novelNames.Add($role);[void]$knownSystem.Add($role)}
    $nindex=0
    foreach($p in $novel.EnumerateArray()){
        $role=JText $p 'role';$phase=JText $p 'phase'
        $wantedPhase=if($nindex -eq 0 -or $nindex -ge 7){'build'}else{'software-runtime'}
        Need ($role -ceq $fixedNovel[$nindex] -and $phase -ceq $wantedPhase) 'closed exact novel role and mode'
        $nindex++
        if($phase -ceq 'build' -or $runtimeRequested){Novel-Stock $role (JText $p 'name') $getSig}
    }
    $result.phase='fixed-linker-auxiliary-placement'
    $selectedMidl=Link-AuxiliaryPlacement
    Need ($selectedMidl -ceq 'sdk-bin/midlrtmd.dll') 'exact prior SDK midlrtmd selection'
    foreach($role in @($selectedMidl,'sdk-bin/servicingcommon.dll')){
        [void]$novelNames.Add($role)
        Novel-SdkLink $role $getSig
    }
    $novelCount=if($runtimeRequested){13}else{7}
    Need ($nindex -eq 11 -and $novelReceipts.Count -eq $novelCount) 'complete selected novel batch count'
    foreach($row in $novelReceipts){Need ($row.status -ceq 'OBSERVED' -and $null -ne $row.signature -and $row.signature.chain.valid) 'every fixed novel current signature and protected role admitted before tools'}
    Need ($currentStock.Count -eq ($knownCount+$novelCount) -and $stock.Count -eq $currentStock.Count -and $stockBytes -eq $reservedBytes -and $stockBytes -le 256MB) 'complete closed held current stock aggregate'
    $result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
    $result.phase='finite-nominal-closure'
    Check-SelectedNominal
    $env:PSModulePath=$oldModulePath;$modulePathChanged=$false
    $result.phase='private-output'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
    Parents ([IO.Path]::Combine($temp,'boundary'))
    Need ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($temp)).AvailableFreeSpace -ge 8GB) 'actual selected private output volume free-space floor'
    $work=[IO.Path]::Combine($temp,'flitzram-warp-ladder-'+[guid]::NewGuid().ToString('N'))
    Need (![IO.File]::Exists($work) -and ![IO.Directory]::Exists($work)) 'fresh private selected output stage'
    $result.ownerControls=Owner-Controls
    $tokenOwner=Current-TokenOwner;$owner=$tokenOwner.user
    $sid=[Security.Principal.SecurityIdentifier]::new($owner)
    $security=[Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($sid);$security.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($principal in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($principal,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    [void][IO.FileSystemAclExtensions]::CreateDirectory($security,$work)
    Parents ([IO.Path]::Combine($work,'boundary'))
    Stage-Census $work $owner @()
    $shader=[IO.Path]::Combine($source,'gpu_compact_predecessor.hlsl')
    $fxc=[IO.Path]::Combine($work,'gpu_compact_fxc.cso');$fxa=[IO.Path]::Combine($work,'gpu_compact_fxc.asm')
    $dxc=[IO.Path]::Combine($work,'gpu_compact_dxc.cso');$dxa=[IO.Path]::Combine($work,'gpu_compact_dxc.asm')
    $canarySource=[IO.Path]::Combine($source,'gpu_compact_warp_ladder_canary.hlsl')
    $canaryCode=[IO.Path]::Combine($work,'warp_ladder_canary_fxc.cso');$canaryList=[IO.Path]::Combine($work,'warp_ladder_canary_fxc.asm')
    $obj=[IO.Path]::Combine($work,'warp.obj');$exe=[IO.Path]::Combine($work,'warp.exe')
    $shaderRows=[Collections.Generic.List[object]]::new()
    $fxargs=@('/nologo','/T','cs_5_1','/E','main','/Ges','/WX','/O3','/Fo',$fxc,'/Fc',$fxa,$shader)
    [void](Run-Direct 'FXC' ($currentStock['sdk-bin/fxc.exe'].file.FullName) $fxargs 120000 32768)
    $result.phase='fxc-output-admission'
    Stage-Census $work $owner @('gpu_compact_fxc.cso','gpu_compact_fxc.asm')
    $f=Hold-Output $work 'gpu_compact_fxc.cso' $owner 2MB
    $fa=Hold-Output $work 'gpu_compact_fxc.asm' $owner 2MB
    $shaderRows.Add([ordered]@{role='fxc';body=$f.identity;listing=$fa.identity;geometry=(Shader-Geometry $f.body 'fxc');priorStrongBodySame=($f.identity.sha256 -ceq 'ef5609b093ed917dff2e3b23d4b23653c7b3e4be882e12bf3c0ad25bb1e8a44b')})
    # Prior Strong artifact bytes are not inputs or an equality requirement;
    # exact fresh shader static framing and eventual whole parity are required.
    $result.shaders=$shaderRows.ToArray()
    $dxargs=@('-T','cs_6_0','-E','main','-HV','2021','-Ges','-WX','-O3','-Fo',$dxc,'-Fc',$dxa,$shader)
    [void](Run-Direct 'DXC' ($currentStock['sdk-bin/dxc.exe'].file.FullName) $dxargs 120000 32768)
    $result.phase='dxc-output-admission'
    Stage-Census $work $owner @('gpu_compact_fxc.cso','gpu_compact_fxc.asm','gpu_compact_dxc.cso','gpu_compact_dxc.asm')
    $d=Hold-Output $work 'gpu_compact_dxc.cso' $owner 2MB
    $da=Hold-Output $work 'gpu_compact_dxc.asm' $owner 2MB
    $shaderRows.Add([ordered]@{role='dxc';body=$d.identity;listing=$da.identity;geometry=(Shader-Geometry $d.body 'dxc');priorStrongBodySame=($d.identity.sha256 -ceq 'e93b1a08338be61166a11ee1d45876545a47a11467304a846c535f669981c215')})
    $result.shaders=$shaderRows.ToArray()
    $canaryArgs=@('/nologo','/T','cs_5_1','/E','main','/Ges','/WX','/O3','/Fo',$canaryCode,'/Fc',$canaryList,$canarySource)
    [void](Run-Direct 'FXC_CANARY' ($currentStock['sdk-bin/fxc.exe'].file.FullName) $canaryArgs 120000 32768)
    $result.phase='canary-output-admission'
    Stage-Census $work $owner @('gpu_compact_fxc.cso','gpu_compact_fxc.asm','gpu_compact_dxc.cso','gpu_compact_dxc.asm','warp_ladder_canary_fxc.cso','warp_ladder_canary_fxc.asm')
    $cc=Hold-Output $work 'warp_ladder_canary_fxc.cso' $owner 2MB
    $ca=Hold-Output $work 'warp_ladder_canary_fxc.asm' $owner 2MB
    $shaderRows.Add([ordered]@{role='canary';body=$cc.identity;listing=$ca.identity;geometry=(Shader-Geometry $cc.body 'canary');priorStrongBodySame='NOT_APPLICABLE'})
    $result.shaders=$shaderRows.ToArray()
    $clargs=[Collections.Generic.List[string]]::new()
    foreach($arg in @('/nologo','/std:c++20','/W4','/WX','/permissive-','/EHsc','/MT','/GS','/guard:cf','/c','/showIncludes','/X',('/Fo'+$obj))){$clargs.Add($arg)}
    foreach($dir in $includeRoots){$clargs.Add('/I'+$dir)}
    $clargs.Add([IO.Path]::Combine($source,'gpu_compact_warp_ladder.cpp'))
    $cl=Run-Direct 'CL' ($currentStock['compiler-bin/cl.exe'].file.FullName) ($clargs.ToArray()) 180000 262144
    $result.phase='actual-cpp-include-graph'
    Observe-Includes $cl.stdout
    Stage-Census $work $owner @('gpu_compact_fxc.cso','gpu_compact_fxc.asm','gpu_compact_dxc.cso','gpu_compact_dxc.asm','warp_ladder_canary_fxc.cso','warp_ladder_canary_fxc.asm','warp.obj')
    $o=Hold-Output $work 'warp.obj' $owner 16MB
    $result.coff=Coff-Object $o.body
    $linkargs=[Collections.Generic.List[string]]::new()
    foreach($arg in @('/NOLOGO','/WX','/MACHINE:X64','/SUBSYSTEM:CONSOLE','/INCREMENTAL:NO','/DYNAMICBASE','/HIGHENTROPYVA','/NXCOMPAT','/GUARD:CF','/NODEFAULTLIB','/MANIFEST:EMBED,ID=1',"/MANIFESTUAC:level='asInvoker' uiAccess='false'",('/OUT:'+$exe),$obj)){$linkargs.Add($arg)}
    $libRoles=@('msvc-lib/libcpmt.lib','msvc-lib/libcmt.lib','msvc-lib/libvcruntime.lib','sdk-ucrt-lib/libucrt.lib','msvc-lib/oldnames.lib','sdk-um-lib/d3d12.lib','sdk-um-lib/dxgi.lib','sdk-um-lib/kernel32.lib','sdk-um-lib/advapi32.lib','sdk-um-lib/ole32.lib','sdk-um-lib/uuid.lib')
    Need ($libRoles.Count -eq $archives.Count) 'exact complete eleven explicit static libraries'
    foreach($role in $libRoles){$linkargs.Add($currentStock[$role].file.FullName)}
    [void](Run-Direct 'LINK' ($currentStock['compiler-bin/link.exe'].file.FullName) ($linkargs.ToArray()) 180000 32768)
    $result.phase='linked-PE-and-manifest'
    $finalNames=@('gpu_compact_fxc.cso','gpu_compact_fxc.asm','gpu_compact_dxc.cso','gpu_compact_dxc.asm','warp_ladder_canary_fxc.cso','warp_ladder_canary_fxc.asm','warp.obj','warp.exe')
    Stage-Census $work $owner $finalNames
    $x=Hold-Output $work 'warp.exe' $owner 16MB
    $result.linkedPE=Linked-PE $x.body
    if($runtimeRequested){
        $result.runtime='REQUESTED_NOT_YET_OBSERVED';$result.device='UNASSESSED'
        foreach($mode in @('queue-only','empty-list','copy-fence','canary','dxc-1','fxc-1')){
            $result.phase='separately-explicit-software-ladder-'+$mode
            Stage-Census $work $owner $finalNames
            $r=Run-Direct $mode $exe @($mode) 120000 32768
            $result.phase='complete-software-stage-'+$mode
            $proof=Check-SoftwareOutput $mode $r.stdout
            Repeat-Admission
            Stage-Census $work $owner $finalNames
            $result.softwareRows=@($result.softwareRows)+@($proof)
        }
        Need ($result.softwareRows.Count -eq 6 -and $directRows.Count -eq 11) 'all six fresh software processes exact ordered known completion'
        $result.runtime='SOFTWARE_WARP_OPERATION_LADDER';$result.device='EXACT_ENUM_WARP_SOFTWARE'
        $result.status='OBSERVED_SOFTWARE_WARP_OPERATION_LADDER'
    }else{
        Need ($result.softwareRows.Count -eq 0 -and $directRows.Count -eq 5) 'build-only no software process'
        $result.status='OBSERVED_STOCK_SHADER_COMPILE_LINK_ONLY'
    }
    $result.phase='complete'
    Repeat-Admission
    Stage-Census $work $owner $finalNames
}catch{
    $result.status='HOLD'
    $failure=$_.Exception.GetType().FullName
    $result.failureType=if($failure -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$failure}else{'OTHER'}
    $result.hresult=[int]$_.Exception.HResult
    $id=$_.FullyQualifiedErrorId;$result.errorId=if($id -cmatch '^[A-Za-z0-9_.+,-]{1,160}$'){$id}else{'OTHER'}
    $result.errorLine=$_.InvocationInfo.ScriptLineNumber
}finally{
    if($modulePathChanged){$env:PSModulePath=$oldModulePath}
    $firstPredicate=$result.predicate;$firstPhase=$result.phase;$firstAccess=$result.accessRole;$firstDenied=$result.deniedAccess;$firstOutputOwner=$result.outputOwnerObservation
    foreach($h in $outputs){
        try{Repeat $h;Stage-FileAccess $h.file $owner}catch{$result.status='HOLD';if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role=$h.row.role;hresult=[int]$_.Exception.HResult}}}finally{$h.stream.Dispose()}
    }
    foreach($h in $stock){
        try{Repeat-Stock $h}catch{$result.status='HOLD';if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role=$h.row.role;hresult=[int]$_.Exception.HResult}}}finally{$h.stream.Dispose()}
    }
    foreach($h in $held){
        try{Repeat $h}catch{$result.status='HOLD';if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role=$h.row.role;hresult=[int]$_.Exception.HResult}}}finally{$h.stream.Dispose()}
    }
    foreach($dir in $rootRows){
        try{
            Parents ([IO.Path]::Combine($dir.path,'boundary'))
            $a=Stock-Access ([IO.DirectoryInfo]::new($dir.path)) $dir.role
            Need ($a.owner -ceq $dir.owner -and $a.sha256 -ceq $dir.aclSha256) 'same protected selected root post-access'
            $dir.row.repeat=$true
        }catch{$result.status='HOLD';$dir.row.repeat=$false;if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role=$dir.role;hresult=[int]$_.Exception.HResult}}}
    }
    if($null -ne $doc){$doc.Dispose()}
    $result.predicate=$firstPredicate;$result.phase=$firstPhase;$result.accessRole=$firstAccess;$result.deniedAccess=$firstDenied;$result.outputOwnerObservation=$firstOutputOwner
    $result.sourceRoles=$rows.ToArray();$result.stockRoles=$stockRows.ToArray();$result.directories=$directoryReceipts.ToArray()
    $result.nonEffectiveCreatorOwner=$nonEffectiveCreatorOwner.ToArray();$result.nonEffectiveCreatorOwnerRepeated=$nonEffectiveCreatorOwnerRepeated
    $result.signatures=$signatureRows.ToArray()
    $systemObservations=[Collections.Generic.List[object]]::new();$sdkObservations=[Collections.Generic.List[object]]::new()
    foreach($row in $novelReceipts){if($row.role.StartsWith('system32/',[StringComparison]::Ordinal)){$systemObservations.Add($row)}else{$sdkObservations.Add($row)}}
    $result.novelSystem32=$systemObservations.ToArray();$result.novelSdkLinker=$sdkObservations.ToArray();$result.nominalImports=$nominalRows.ToArray();$result.archives=$archives.ToArray()
    $result.includes=$includeRows.ToArray();$result.direct=$directRows.ToArray();$result.outputRoles=@(foreach($h in $outputs){$h.row})
    $result.outputOwners=@(foreach($row in $outputOwners.Values){$row})
    $result.reservedBytes=$reservedBytes;$result.observedBytes=$stockBytes
}
[Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
if($result.status -cnotin @('OBSERVED_STOCK_SHADER_COMPILE_LINK_ONLY','OBSERVED_SOFTWARE_WARP_OPERATION_LADDER')){throw [InvalidOperationException]::new('fixed staged stock WARP qualification HOLD')}
