# Original nonshipping standard public-hosted A6 x64 own-process residency witness.
# Runtime branch is explicit/default-off; no GPU/device, policy change, foreign process or OS-wide claim.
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
        Need ($name -ceq 'sdk-um-lib/bcrypt.lib' -and $expectedHash -ceq '' -and $version -ceq '') 'only fixed new protected SDK Bcrypt archive'
        $cap=4MB
    }
    Need ($n -gt 0 -and $n -le $cap -and $script:reservedBytes -le (165172274L-$n) -and $script:stock.Count -lt 55) 'bounded selected current stock extent'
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
        $f.DirectoryName -ceq $script:work -and $f.Name -cin @('residency.obj','residency.exe')) 'exact private output file'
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
        Need ($script:outputOwners.Count -lt 2) 'closed two A6 generated file owner observations'
        $script:outputOwners.Add($f.Name,$ob)
    }
    $script:result.outputOwnerObservation=$null
}

function Stage-Census([string]$work,[string]$owner,[string[]]$names){
    Need ($names.Count -le 2) 'bounded exact output roster'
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
    Need ($name -cin @('residency.obj','residency.exe') -and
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
                        if([string]::Equals($m.Groups['path'].Value,[IO.Path]::Combine($script:source,$name),[StringComparison]::OrdinalIgnoreCase) -or $m.Groups['path'].Value -ceq $name -or $m.Groups['path'].Value -ceq [IO.Path]::GetFileName($name)){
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
    Need ($script:directRows.Count -lt 18 -and $role -cin @('CL','LINK','SELF_RESIDENCY') -and
        $cap -gt 0 -and $cap -le 262144 -and $milliseconds -gt 0 -and $milliseconds -le 300000) 'closed A6 direct role and resource limit'
    if($role -ceq 'SELF_RESIDENCY'){
        $ordinal=$script:directRows.Count-2
        Need ($script:runtimeRequested -and $ordinal -ge 0 -and $ordinal -lt 16 -and
            $script:outputByRole.ContainsKey('residency.exe') -and
            $path -ceq $script:outputByRole['residency.exe'].file.FullName -and $arguments.Count -eq 2) 'only explicitly admitted self witness executable and ordinal'
        $schedule=Residency-Schedule
        Need ($arguments[0] -ceq $schedule[$ordinal][0] -and $arguments[1] -ceq $schedule[$ordinal][1] -and $cap -eq 4096 -and $milliseconds -eq 300000) 'exact fixed A6 runtime schedule row and limits'
        $childPath=$script:roots['system32']
    }else{
        $fixedRole=if($role -ceq 'CL'){'compiler-bin/cl.exe'}else{'compiler-bin/link.exe'}
        $wantOrdinal=if($role -ceq 'CL'){0}else{1}
        Need ($script:directRows.Count -eq $wantOrdinal -and $script:currentStock.ContainsKey($fixedRole) -and
            $path -ceq $script:currentStock[$fixedRole].file.FullName) 'only exact held A6 stock direct build role'
        $childPath=if($role -ceq 'LINK'){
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
        $stderrCap=if($role -ceq 'SELF_RESIDENCY'){4096}else{32768}
        $e=New-Capture $child.StandardError.BaseStream $stderrCap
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
            if($role -ceq 'SELF_RESIDENCY'){
                $lines=[Text.UTF8Encoding]::new($false,$true).GetString($ob) -split '\r?\n'
                $holds=[Collections.Generic.List[object]]::new()
                foreach($line in $lines){
                    $m=[Text.RegularExpressions.Regex]::Match($line,'\AFLITZ_RAM_A5_SELF_RESIDENCY_HOLD (?:code=(?<code>[0-9]{1,3})|region_code=(?<region>[0-9]{1,3})|(?<other>other=YES))\z')
                    if($m.Success -and $holds.Count -lt 2){$holds.Add([ordered]@{ordinal=$ordinal;code=if($m.Groups['code'].Success){[int]$m.Groups['code'].Value}else{$null};regionCode=if($m.Groups['region'].Success){[int]$m.Groups['region'].Value}else{$null};other=$m.Groups['other'].Success})}
                }
                $script:result.selfHold=$holds.ToArray()
            }else{Typed-Diagnostics $ob $eb $row}
            Need $false 'direct tool or self witness HOLD'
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
        }elseif($line -cne '' -and $line -cne 'adaptive_arena_self_residency.cpp'){Need $false 'unexpected compiler stdout beyond include trace'}
    }
    Need ($traceRows -eq ($ordinary+$slash+$dots) -and $known.Count -gt 0) 'complete actual include normalization census'
    foreach($name in $script:ownHeaders){Need ($known.Contains([IO.Path]::Combine($script:source,$name))) 'every exact original header included'}
    # Two prior real stock post-observed header pins, and the required
    # fresh post-observed PSAPI header. Never export raw header bytes.
    $required=@(
        @('um','windows.h',7511,'b337d661d03a4abefb7b86a2742ce1ad5d19b57cd8b858bd13e7bbcc1dbeeaaa'),
        @('shared','bcrypt.h',79906,'0cf4c7a0e55aaaeab9bad8f2ab7b2bfdc20da3b51c1ca2c5ad8919529dbc7526'),
        @('um','psapi.h',0,''))
    foreach($entry in $required){
        $p=[IO.Path]::Combine($script:sdk,$entry[0],$entry[1])
        Need ($known.Contains($p)) 'every exact A6 required Windows API header included'
        $wantedRoot=if($entry[0] -ceq 'um'){4}else{3}
        $requiredHits=0
        foreach($row in $script:includeRows){
            if($row.root -eq $wantedRoot -and [string]::Equals($row.relative,$entry[1],[StringComparison]::OrdinalIgnoreCase)){
                $requiredHits++
                Need ($entry[2] -eq 0 -or ($row.bytes -eq $entry[2] -and $row.sha256 -ceq $entry[3])) 'exact prior current post-observed Windows API header'
            }
        }
        Need ($requiredHits -eq 1) 'exact one required current protected header role'
    }
    $script:result.includeNormalization=[ordered]@{traceRows=$traceRows;ordinary=$ordinary;forwardSeparator=$slash;dotSegments=$dots;unique=$known.Count;observedBytes=$total;otherProtectedHeaders='POST_OBSERVED'}
    $script:result.includePathObservation=$null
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
                Need ($name -cin @('kernel32.dll','bcrypt.dll') -and $script:knownSystem.Contains($key) -and $script:currentStock.ContainsKey($key)) 'closed generated exact held non-API System32 role'
                $boundary='HELD_PROTECTED_SYSTEM32'
            }
            $nominal.Add([ordered]@{kind=$kind;name=$name;boundary=$boundary})
        }
    }
    Need ($g.imports -ccontains 'kernel32.dll' -and $g.imports -ccontains 'bcrypt.dll' -and $nominal.Count -le 128) 'bounded complete generated A6 expected API library nominal imports'
    return ,([ordered]@{machine='AMD64';sections=$g.sections;subsystem='CONSOLE';dllCharacteristics=$dll;manifest=[ordered]@{resourceType=24;id=1;language=$lang.id;bytes=$dataN;level='asInvoker';uiAccess=$false};unsigned=$true;nominal=$nominal.ToArray();loader='UNASSESSED'})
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

# Exact previously observed linker roles from the pinned successful same
# standard image build. No generic new PE, publisher or location admission.
function Admit-ExactLink($p,$command){
    $role=JText $p 'role'
    Need ($role -cin @('system32/msvcrt.dll','system32/user32.dll','system32/servicingcommon.dll','system32/shell32.dll','sdk-bin/midlrtmd.dll','sdk-bin/servicingcommon.dll') -and !$script:currentStock.ContainsKey($role)) 'exact distinct fixed observed A6 linker role'
    $parts=$role.Split('/')
    $root=$parts[0];$relative=$parts[1]
    $row=[ordered]@{role=$role;status='HOLD';held=$null;signature=$null;nominal=$null}
    $script:novelReceipts.Add($row)
    Need ((JLong $p 'bytes') -gt 0 -and (JLong $p 'bytes') -le 16MB) 'exact prior current bounded linker role extent'
    $h=Stock-Role (Exact-RolePath $root $relative) $role (JLong $p 'bytes') (JText $p 'sha256') (JText $p 'fileVersion')
    $row.held=$h.row
    Need ($h.row.owner -ceq (JText $p 'owner') -and $h.row.aclSha256 -ceq (JText $p 'aclSha256') -and
        $h.row.fileVersion -ceq (JText $p 'fileVersion')) 'exact prior current linker role owner ACL version'
    Observe-Signature $h $command $row
    $g=Read-Pe $h
    $pin=$p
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
    $closure=if($root -ceq 'sdk-bin'){'FINITE_NOMINAL_ONLY'}else{'CURRENT_OS_BOUNDARY_ONLY'}
    $row.nominal=[ordered]@{machine=$g.machine;sections=$g.sections;imports=$g.imports;delayImports=$g.delayImports;certificateBytes=$g.certificateBytes;closure=$closure}
    if($root -ceq 'sdk-bin'){
        $script:nominalRows.Add([ordered]@{role=$role;machine=$g.machine;sections=$g.sections;imports=$g.imports;delayImports=$g.delayImports;certificateBytes=$g.certificateBytes;dependencyClosure='FINITE_NOMINAL_ONLY'})
        $script:nominalByRole.Add($role,$g)
    }else{[void]$script:knownSystem.Add($role)}
    $script:currentStock.Add($role,$h);$script:stockByPath.Add($h.file.FullName,$h)
    $row.status='OBSERVED'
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

function Observe-A6RuntimeRole($h,$command,$row){
    $role=$h.row.role
    $wanted=if($role -ceq 'system32/kernel32.dll'){
        @('kernel32.dll',857856,'ea6ea7ae7fc4c8231e8703a20c669381ef0573122d28cda85fed8ba9d739313b','10.0.26100.33822 (WinBuild.160101.0800)')
    }elseif($role -ceq 'system32/bcrypt.dll'){
        @('bcrypt.dll',195144,'869addb035dca86e5b83c6a014c87627546eac27f114eeb7eb9111d805115e0a','10.0.26100.34029 (WinBuild.160101.0800)')
    }else{Need $false 'only two fixed A6 current runtime OS roles'}
    Need ($h.row.bytes -eq $wanted[1] -and $h.row.sha256 -ceq $wanted[2] -and $h.row.fileVersion -ceq $wanted[3] -and
        $h.row.owner -ceq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -and
        $h.row.aclSha256 -ceq '7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f' -and
        $h.file.FullName -ceq (Exact-RolePath 'system32' $wanted[0])) 'two exact protected current A6 runtime OS identities'
    Observe-Signature $h $command $row
    $s=$row.signature;$leaf=$s.signer;$chain=$s.chain
    # Separate explicit runtime scope, fixed two prior exact held file identities.
    # Ordinary current Windows publisher and primary production issuer/root
    # must independently validate. No generic role or loader/policy waiver.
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
        $chain.elements[2].derSHA256 -ceq 'df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e') 'fixed exact A6 runtime role ordinary primary chain'
    $g=Read-Pe $h
    $row.nominal=[ordered]@{machine=$g.machine;sections=$g.sections;imports=$g.imports;delayImports=$g.delayImports;
        certificateBytes=$g.certificateBytes;closure='CURRENT_OS_BOUNDARY_ONLY'}

}

# Original, bounded output contract for the separately admitted A6 self-only witness.
# Requires the actor's existing Need helper. No process/file/device action.
function Residency-UInt([string]$text){
    [uint64]$n=0
    Need ($text -cmatch '\A(?:0|[1-9][0-9]{0,19})\z' -and
        [uint64]::TryParse($text,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$n)) 'exact canonical bounded A6 decimal'
    return $n
}
function Residency-Wide([string]$v){
    return [Numerics.BigInteger]::new((Residency-UInt $v))
}
function Residency-Text([Numerics.BigInteger]$v){
    return $v.ToString([Globalization.CultureInfo]::InvariantCulture)
}
function Residency-Schedule{
    return ,@(
        @('zero','raw'),@('zero','owned'),@('zero','owned'),@('zero','raw'),
        @('near','owned'),@('near','raw'),@('near','raw'),@('near','owned'),
        @('zero','owned'),@('zero','raw'),@('zero','raw'),@('zero','owned'),
        @('near','raw'),@('near','owned'),@('near','owned'),@('near','raw'))
}
function Read-ResidencyOutput([byte[]]$body,[string]$fixture,[string]$mode){
    Need ($body.Length -gt 0 -and $body.Length -le 4096 -and $fixture -cin @('zero','near') -and $mode -cin @('raw','owned')) 'exact A6 complete bounded role'
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($body)
    $lines=$text -csplit '\r\n'
    Need ($lines.Count -eq 8 -and $lines[7] -ceq '' -and
        $lines[6] -ceq 'FLITZ_RAM_A5_SELF_RESIDENCY_COMPLETE exact=YES current_commit_and_private_ws=SEPARATE native_self=YES gpu=NO whole_os=NO timing=NO') 'exact complete A6 seven CRLF rows'
    $a=[Text.RegularExpressions.Regex]::Match($lines[0],'\AFLITZ_RAM_A5_RESIDENCY_R1 fixture=(?<fixture>zero|near) mode=(?<mode>raw|owned) logical=16777216 source_sha256=(?<sha>[0-9a-f]{64}) owner_named=(?<named>[0-9]{1,20}) object=(?<object>[0-9]{1,20}) record_capacity=(?<capacity>[0-9]{1,20}) raw_region=(?<raw>[0-9]{1,20}) common_scratch=(?<common>[0-9]{1,20}) writer_scratch=(?<writer>[0-9]{1,20}) reader_scratch=(?<reader>[0-9]{1,20}) complete_passes=2 reverse_chunks=256 cross_boundaries=255 canaries=YES raw_release=YES raw_released_before_retention=(?<release>YES|NO) self_only=YES timing=NO os_wide=NO\z',[Text.RegularExpressions.RegexOptions]::CultureInvariant)
    $want=if($fixture -ceq 'zero'){'080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e'}else{'b33fe032d1c00014d4a59096c4feddc3426df169c83785ed5c5dc146cbd7fad9'}
    Need ($a.Success -and $a.Groups['fixture'].Value -ceq $fixture -and $a.Groups['mode'].Value -ceq $mode -and
        $a.Groups['sha'].Value -ceq $want) 'exact A6 intended fixture mode and whole source digest'
    $charges=[ordered]@{}
    foreach($key in @('named','object','capacity','raw','common','writer','reader')){
        $v=$a.Groups[$key].Value;[void](Residency-UInt $v);$charges[$key]=$v
    }
    $named=Residency-Wide $charges.named;$object=Residency-Wide $charges.object
    $cap=Residency-Wide $charges.capacity;$raw=Residency-Wide $charges.raw
    $common=Residency-Wide $charges.common;$writer=Residency-Wide $charges.writer;$reader=Residency-Wide $charges.reader
    Need ($object -gt 0 -and $named -eq ($object+$cap+$raw) -and $named -le 48MB -and $writer -gt 0 -and $reader -gt 0 -and
        $common -le 1MB -and ($common % 4096) -eq 0 -and $common -ge ($writer+$reader+131074)) 'exact named and bounded common A6 charge arithmetic'
    if($mode -ceq 'raw'){
        Need ($raw -eq 16777216 -and $cap -eq 0 -and $a.Groups['release'].Value -ceq 'NO') 'exact retained raw A6 representation'
    }else{
        Need ($raw -eq 0 -and $cap -gt 0 -and $a.Groups['release'].Value -ceq 'YES') 'exact retained owned A6 representation'
    }
    $samples=[Collections.Generic.List[object]]::new()
    $order='BIRCD'
    for($i=0;$i -lt 5;$i++){
        $m=[Text.RegularExpressions.Regex]::Match($lines[$i+1],'\AFLITZ_RAM_A5_RESIDENCY_ROW phase=(?<phase>[BIRCD]) private_commit=(?<private_commit>[0-9]{1,20}) private_ws=(?<private_ws>[0-9]{1,20}) working=(?<working>[0-9]{1,20}) peak_commit=(?<peak_commit>[0-9]{1,20}) peak_working=(?<peak_working>[0-9]{1,20}) shared_commit=(?<shared_commit>[0-9]{1,20})\z',[Text.RegularExpressions.RegexOptions]::CultureInvariant)
        Need ($m.Success -and $m.Groups['phase'].Value -ceq [string]($order[$i])) 'exact A6 row phase'
        $row=[ordered]@{phase=[string]($order[$i])}
        foreach($key in @('private_commit','private_ws','working','peak_commit','peak_working','shared_commit')){
            $v=$m.Groups[$key].Value;[void](Residency-UInt $v);$row[$key]=$v
        }
        Need ((Residency-Wide $row.private_commit) -gt 0 -and (Residency-Wide $row.private_ws) -gt 0 -and
            $row.private_commit -cne '18446744073709551615' -and $row.private_ws -cne '18446744073709551615' -and
            $row.shared_commit -cne '18446744073709551615' -and
            (Residency-Wide $row.working) -ge (Residency-Wide $row.private_ws) -and
            (Residency-Wide $row.peak_commit) -ge (Residency-Wide $row.private_commit) -and
            (Residency-Wide $row.peak_working) -ge (Residency-Wide $row.working)) 'exact unsigned A6 counter geometry'
        if($i -gt 0){
            $old=$samples[$i-1]
            Need ((Residency-Wide $row.peak_commit) -ge (Residency-Wide $old.peak_commit) -and
                (Residency-Wide $row.peak_working) -ge (Residency-Wide $old.peak_working)) 'exact nondecreasing A6 peak counters'
        }
        $samples.Add($row)
    }
    return ,([ordered]@{fixture=$fixture;mode=$mode;logical='16777216';source_sha256=$want;charges=$charges;samples=$samples.ToArray();complete='YES';rawReleasedBeforeRetention=$a.Groups['release'].Value})
}
function Residency-Median4([Numerics.BigInteger[]]$values){
    Need ($values.Count -eq 4) 'exact A6 four-value median'
    $s=[Numerics.BigInteger[]]($values.Clone());[Array]::Sort($s)
    return ,([ordered]@{minimum=Residency-Text $s[0];maximum=Residency-Text $s[3];medianNumerator=Residency-Text ($s[1]+$s[2]);medianDenominator=2})
}
function Complete-ResidencyCohort([object[]]$runs){
    $schedule=Residency-Schedule
    Need ($runs.Count -eq 16 -and $schedule.Count -eq 16) 'exact complete A6 sixteen-run cohort'
    $firstRaw=$runs[0].charges;$firstOwned=$runs[1].charges
    $rawObject=Residency-Wide $firstRaw.object;$ownedObject=Residency-Wide $firstOwned.object
    Need ($ownedObject -gt $rawObject -and (($ownedObject-$rawObject)%256) -eq 0) 'same complete A6 object geometry for 256 chunks'
    for($i=0;$i -lt 16;$i++){
        $r=$runs[$i];$c=$r.charges
        Need ($r.fixture -ceq $schedule[$i][0] -and $r.mode -ceq $schedule[$i][1] -and $r.complete -ceq 'YES' -and
            $r.samples.Count -eq 5) 'exact A6 predetermined cohort order'
        Need ($c.common -ceq $firstRaw.common -and $c.writer -ceq $firstRaw.writer -and $c.reader -ceq $firstRaw.reader) 'same actual common A6 scratch geometry'
        if($r.mode -ceq 'raw'){
            Need ((Residency-Wide $c.object) -eq $rawObject -and (Residency-Wide $c.named) -eq (16777216+$rawObject)) 'same exact raw object and source extent'
        }else{
            Need ((Residency-Wide $c.object) -eq $ownedObject -and (Residency-Wide $c.named) -lt (16777216+$rawObject)) 'strict exact owned charge below complete raw incumbent'
        }
    }
    $out=[Collections.Generic.List[object]]::new()
    foreach($fixture in @('zero','near')){
        foreach($counter in @('private_commit','private_ws')){
            $pairs=[Collections.Generic.List[object]]::new()
            $savings=[Collections.Generic.List[Numerics.BigInteger]]::new()
            $rawAbsolute=[Collections.Generic.List[Numerics.BigInteger]]::new()
            $ownedAbsolute=[Collections.Generic.List[Numerics.BigInteger]]::new()
            $first=if($fixture -ceq 'zero'){0}else{4}
            foreach($block in @($first,($first+8))){
                foreach($i in @($block,($block+2))){
                    $left=$runs[$i];$right=$runs[$i+1]
                    Need ($left.fixture -ceq $fixture -and $right.fixture -ceq $fixture -and $left.mode -cne $right.mode) 'exact A6 adjacent balanced pair'
                    $raw=if($left.mode -ceq 'raw'){$left}else{$right}
                    $owned=if($left.mode -ceq 'owned'){$left}else{$right}
                    $rB=Residency-Wide $raw.samples[0][$counter];$rC=Residency-Wide $raw.samples[3][$counter]
                    $oB=Residency-Wide $owned.samples[0][$counter];$oC=Residency-Wide $owned.samples[3][$counter]
                    $rd=$rC-$rB;$od=$oC-$oB;$saving=$rd-$od
                    $rawAbsolute.Add($rC);$ownedAbsolute.Add($oC);$savings.Add($saving)
                    $pairs.Add([ordered]@{firstOrdinal=$i;rawDelta=Residency-Text $rd;ownedDelta=Residency-Text $od;saving=Residency-Text $saving})
                }
            }
            $s=Residency-Median4 $savings.ToArray()
            $allPositive=$true;foreach($v in $savings){if($v -le 0){$allPositive=$false}}
            $result=if($allPositive){'CONSISTENT_POSITIVE_IN_OBSERVED_COHORT'}else{'BENEFIT_NOT_PROVEN_FOR_ALL_PAIRS'}
            $out.Add([ordered]@{fixture=$fixture;counter=$counter;pairs=$pairs.ToArray();savingSummary=$s;
                rawAbsoluteC=Residency-Median4 $rawAbsolute.ToArray();ownedAbsoluteC=Residency-Median4 $ownedAbsolute.ToArray();interpretation=$result})
        }
    }
    return ,($out.ToArray())
}

# Authored synthetic parser/arithmetic controls only. Never measured rows.
function Residency-ControlBody([string]$fixture,[string]$mode){
    $digest=if($fixture -ceq 'zero'){'080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e'}else{'b33fe032d1c00014d4a59096c4feddc3426df169c83785ed5c5dc146cbd7fad9'}
    $charge=if($mode -ceq 'raw'){'owner_named=16777232 object=16 record_capacity=0 raw_region=16777216'}else{'owner_named=446480 object=184336 record_capacity=262144 raw_region=0'}
    $release=if($mode -ceq 'owned'){'YES'}else{'NO'}
    $rows=[Collections.Generic.List[string]]::new()
    $rows.Add("FLITZ_RAM_A5_RESIDENCY_R1 fixture=$fixture mode=$mode logical=16777216 source_sha256=$digest $charge common_scratch=401408 writer_scratch=125344 reader_scratch=143360 complete_passes=2 reverse_chunks=256 cross_boundaries=255 canaries=YES raw_release=YES raw_released_before_retention=$release self_only=YES timing=NO os_wide=NO")
    foreach($phase in @('B','I','R','C','D')){
        $commit=if($phase -ceq 'C'){if($mode -ceq 'raw'){40}else{20}}else{10}
        $ws=if($phase -ceq 'C'){if($mode -ceq 'raw'){11}else{15}}else{10}
        $rows.Add("FLITZ_RAM_A5_RESIDENCY_ROW phase=$phase private_commit=$commit private_ws=$ws working=30 peak_commit=100 peak_working=100 shared_commit=0")
    }
    $rows.Add('FLITZ_RAM_A5_SELF_RESIDENCY_COMPLETE exact=YES current_commit_and_private_ws=SEPARATE native_self=YES gpu=NO whole_os=NO timing=NO')
    return ,([Text.Encoding]::ASCII.GetBytes([string]::Join(([string][char]13+[char]10),$rows.ToArray())+([string][char]13+[char]10)))
}
function Residency-Controls{
    $schedule=Residency-Schedule
    $control=[Collections.Generic.List[object]]::new()
    foreach($entry in $schedule){$control.Add((Read-ResidencyOutput (Residency-ControlBody $entry[0] $entry[1]) $entry[0] $entry[1]))}
    $calculated=Complete-ResidencyCohort $control.ToArray()
    Need ($calculated.Count -eq 4) 'exact authored four separate A6 comparison controls'
    foreach($c in $calculated){
        if($c.counter -ceq 'private_commit'){
            Need ($c.pairs.Count -eq 4 -and $c.savingSummary.minimum -ceq '20' -and
                $c.savingSummary.maximum -ceq '20' -and $c.savingSummary.medianNumerator -ceq '40' -and
                $c.interpretation -ceq 'CONSISTENT_POSITIVE_IN_OBSERVED_COHORT') 'authored positive A6 signed commit control'
        }else{
            Need ($c.pairs.Count -eq 4 -and $c.savingSummary.minimum -ceq '-4' -and
                $c.savingSummary.maximum -ceq '-4' -and $c.savingSummary.medianNumerator -ceq '-8' -and
                $c.interpretation -ceq 'BENEFIT_NOT_PROVEN_FOR_ALL_PAIRS') 'authored negative A6 signed private WS control'
        }
    }
    $half=Residency-Median4 ([Numerics.BigInteger[]]@(-2,-1,0,9))
    Need ($half.medianNumerator -ceq '-1' -and $half.medianDenominator -eq 2) 'authored exact signed half median control'
    $raw=[Text.Encoding]::ASCII.GetString((Residency-ControlBody 'zero' 'raw'))
    $bad=@(
        @('mode=raw','mode=owned','exact A6 intended fixture mode and whole source digest'),
        @('080acf35','180acf35','exact A6 intended fixture mode and whole source digest'),
        @('object=16','object=016','exact canonical bounded A6 decimal'),
        @('object=16','object=18446744073709551616','exact canonical bounded A6 decimal'),
        @('canaries=YES','canaries=NO','exact A6 intended fixture mode and whole source digest'),
        @('phase=I','phase=B','exact A6 row phase'),
        @('owner_named=16777232','owner_named=16777231','exact named and bounded common A6 charge arithmetic'),
        @('raw_released_before_retention=NO','raw_released_before_retention=YES','exact retained raw A6 representation'),
        @('private_ws=10','private_ws=0','exact unsigned A6 counter geometry'),
        @('peak_commit=100','peak_commit=5','exact unsigned A6 counter geometry'),
        @('whole_os=NO','whole_os=YES','exact complete A6 seven CRLF rows'))
    $refused=0
    foreach($row in $bad){
        Need ($raw.Contains($row[0]) -and $row[0] -cne $row[1]) 'authored A6 control mutation present'
        $altered=[Text.Encoding]::ASCII.GetBytes($raw.Replace($row[0],$row[1]))
        $script:result.predicate=$null;$held=$false
        try{[void](Read-ResidencyOutput $altered 'zero' 'raw')}
        catch [InvalidOperationException]{
            $held=($script:result.predicate -ceq $row[2])
        }
        Need $held 'authored A6 exact malformed control refusal';$refused++
    }
    $script:result.predicate=$null
    return ,([ordered]@{syntheticRows=16;pairSummaries=4;halfMedian=1;negative=$refused;measurement='NO'})
}

$held=[Collections.Generic.List[object]]::new()
$rows=[Collections.Generic.List[object]]::new()
$stock=[Collections.Generic.List[object]]::new()
$stockRows=[Collections.Generic.List[object]]::new()
$stockBytes=0L;$reservedBytes=0L
$signatureRows=[Collections.Generic.List[object]]::new()
$nominalRows=[Collections.Generic.List[object]]::new()
$nominalByRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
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
# No novel PE roles are admitted by the selected A6 compiler boundary.
$novelReceipts=[Collections.Generic.List[object]]::new()
# Exact role-specific owner/ACL pins come from the held current manifest.
$peSpecs=[Collections.Generic.List[object]]::new()
$headerCount=0;$archives=[Collections.Generic.List[object]]::new()
$includeRows=[Collections.Generic.List[object]]::new()
$directRows=[Collections.Generic.List[object]]::new()
$outputs=[Collections.Generic.List[object]]::new()
$outputByRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$psRoot='C:\Program Files\PowerShell\7'
$oldModulePath=$env:PSModulePath;$PSModuleAutoLoadingPreference='None';$modulePathChanged=$false
$doc=$null;$sdkSvcDoc=$null;$runtimeRequested=$false;$work=$null;$owner=$null;$stageIdentity=$null;$tokenOwner=$null
$outputOwners=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$runtimeRoleRows=[Collections.Generic.List[object]]::new()
$result=[ordered]@{schema='FLITZ_RAM_STOCK_A6_SELF_RESIDENCY_R1';status='HOLD';phase='host';source=$env:GITHUB_SHA;image=$env:ImageVersion;runtimeRequested=$false;predicate=$null;accessRole=$null;deniedAccess=$null;postFailure=$null;sourceRoles=@();stockRoles=@();directories=@();nonEffectiveCreatorOwner=@();nonEffectiveCreatorOwnerRepeated=0;signatures=@();runtimeSignatures=@();imagehlp=$null;novelLinkRoles=@();linkAuxiliary=$null;nominalImports=@();nominalEdge=$null;nominalEdgeCount=0;apiContracts=@();archives=@();includeNormalizationControls=$null;includePathObservation=$null;includeNormalization=$null;includes=@();direct=@();coff=$null;linkedPE=$null;outputRoles=@();outputOwners=@();outputOwnerObservation=$null;stageIdentity=$null;tokenOwner=$null;ownerControls=$null;residencyControls=$null;selfOrdinal=$null;completedSelfRows=0;selfRows=@();comparison=@();selfHold=@();runtime='NO';device='NO';hardware='NO';timing='NO';wholeOS='NO';physical='UNASSESSED';trustScope='ORDINARY_STOCK_PROVIDER_AND_CURRENT_ONLINE_CHAIN';SDKAndCompilerDistributionRights='UNASSESSED';completeLoaderGraph='UNASSESSED';processTreeRetirement='UNASSESSED';artifactUpload='NO';SACOn='UNASSESSED'}
try{
    Need ($IsWindows -and [Environment]::Is64BitProcess -and $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and [Environment]::OSVersion.Version.Build -eq 26100 -and $env:ImageOS -ceq 'win25-vs2026' -and $env:ImageVersion -ceq '20261213.340.1') 'exact prior genuine standard hosted image'
    Need ($env:GITHUB_REPOSITORY -ceq 'strmt7/FlitzRAM' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:GITHUB_ACTOR -ceq 'strmt7' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:REPOSITORY_PRIVATE -ceq 'false' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64' -and $env:GITHUB_SHA -cmatch '^[0-9a-f]{64}$' -and $env:GITHUB_WORKFLOW_SHA -ceq $env:GITHUB_SHA -and $env:EXPECTED_MAIN -ceq $env:GITHUB_SHA) 'exact owner manual public stock main'
    Need ($env:FLITZ_SELF_RESIDENCY -cin @('true','false')) 'explicit fixed Boolean self residency authorization'
    $runtimeRequested=$env:FLITZ_SELF_RESIDENCY -ceq 'true';$result.runtimeRequested=$runtimeRequested
    foreach($n in @('CL','_CL_','LINK','_LINK_','DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','CORECLR_ENABLE_PROFILING','CORECLR_PROFILER','CORECLR_PROFILER_PATH','CORECLR_PROFILER_PATH_32','CORECLR_PROFILER_PATH_64','COR_ENABLE_PROFILING','COR_PROFILER','COR_PROFILER_PATH','COR_PROFILER_PATH_32','COR_PROFILER_PATH_64','DEVPATH','__COMPAT_LAYER')){Need ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($n,'Process'))) 'no named ambient options or startup injection selectors'}
    Need ([string]::Equals($env:SystemRoot,'C:\Windows',[StringComparison]::OrdinalIgnoreCase) -and [string]::Equals($env:windir,'C:\Windows',[StringComparison]::OrdinalIgnoreCase)) 'exact current Windows roots'
    Need ([IO.DriveInfo]::new('C:\').AvailableFreeSpace -ge 8GB) 'fresh ordinary hosted disk floor'
    $result.phase='source'
    $repo=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\')
    $source=[IO.Path]::Combine($repo,'research')
    $ownHeaders=@('self_residency\probe.hpp','self_residency\arena.hpp','adaptive_page\owned_adaptive_arena.hpp','adaptive_page\owned_adaptive_buffer.hpp','adaptive_page\owned_adaptive_page.hpp','adaptive_page\adaptive_page.hpp')
    $publicSourceNames=@($ownHeaders)+@('self_residency\adaptive_arena_self_residency.cpp')
    $specs=@(
        @('research\self_residency\adaptive_arena_self_residency.cpp',15343,'6e99cd85cf262c23bf929c4fbedde94a0164c1b7c911d8e292e03f2bc237a9eb'),
        @('research\self_residency\probe.hpp',9092,'777758311b237492e651f4c5f017612995cb298db12294c480aeed263f87e65d'),
        @('research\self_residency\arena.hpp',10821,'47813bb2b565f164cb889daa1c63e1aa4d1907cfcac2e8d31a7775ae7b47806e'),
        @('research\adaptive_page\owned_adaptive_arena.hpp',13064,'2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78'),
        @('research\adaptive_page\owned_adaptive_buffer.hpp',13051,'5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b'),
        @('research\adaptive_page\owned_adaptive_page.hpp',122892,'5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd'),
        @('research\adaptive_page\adaptive_page.hpp',12501,'66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8'),
        @('tools\native_qualification\warp_stock_role_pins.json',129701,'0b04c0733048e87afe3f824c9bef458e4e9779dac4b1ba1dc4ab8f12e00ccf2e')
    )
    foreach($spec in $specs){
        $path=[IO.Path]::Combine($repo,$spec[0])
        $row=Hold $path $spec[1] $spec[2] ($spec[0].Replace('\','/'))
        $rows.Add($row);$sourceByPath.Add($path,$row)
    }
    Need ($rows.Count -eq 8) 'closed exact current A6 original source and stock manifest roster'
    $manifestHeld=$held[$held.Count-1];$raw=[byte[]]::new([int]$manifestHeld.row.bytes)
    $manifestHeld.stream.Position=0;$manifestHeld.stream.ReadExactly($raw,0,$raw.Length)
    Need ($manifestHeld.stream.ReadByte() -eq -1 -and (Byte-Receipt $raw).sha256 -ceq $manifestHeld.row.sha256) 'exact held role manifest body'
    $doc=[System.Text.Json.JsonDocument]::Parse([Text.UTF8Encoding]::new($false,$true).GetString($raw))
    $manifest=$doc.RootElement
    Need ((JText $manifest 'schema') -ceq 'FLITZ_RAM_WARP_FIXED_ROLE_PINS_R1' -and (JText $manifest 'image') -ceq $env:ImageVersion) 'exact prior current role manifest schema and image'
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
    $result.phase='pure-authored-controls'
    $result.includeNormalizationControls=Include-PathControls
    $result.residencyControls=Residency-Controls
    $result.phase='stock-root-metadata'
    $rootPins=$manifest.GetProperty('roots');Need ($rootPins.GetArrayLength() -eq 8) 'eight exact prior stock root pins'
    foreach($p in $rootPins.EnumerateArray()){
        $role=JText $p 'role'
        Need ($role -cin @('compiler-bin','sdk-bin','sdk-shared','sdk-um','msvc-lib','sdk-ucrt-lib','sdk-um-lib','system32')) 'closed eight exact prior A6 stock root roles'
        Exact-Directory $role $roots[$role] (JText $p 'owner') (JText $p 'aclSha256')
    }
    Need ($rootRows.Count -eq 8) 'complete unique exact prior A6 root roster'
    Exact-Directory 'stock-powershell-root' $psRoot '' ''
    Exact-Directory 'stock-security-module-root' ([IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security')) '' ''
    Exact-Directory 'netfx64-fixed-delay-root' $roots['netfx64'] '' ''
    for($i=0;$i -lt $includeRoots.Count;$i++){Exact-Directory ('include-root-'+$i) $includeRoots[$i] '' ''}
    Need ($rootRows.Count -eq 14) 'complete exact A6 root and include directory roster'
    $result.phase='known-current-role-metadata'
    $selected=@(
        'compiler-bin/cl.exe',
        'compiler-bin/c1xx.dll',
        'compiler-bin/c2.dll',
        'compiler-bin/mspdbcore.dll',
        'compiler-bin/mspdbsrv.exe',
        'engine/pwsh.exe',
        'engine/System.Management.Automation.dll',
        'engine/Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1',
        'engine/Microsoft.PowerShell.Security.dll',
        'engine/Modules/Microsoft.PowerShell.Security/Security.types.ps1xml',
        'system32/advapi32.dll',
        'system32/kernel32.dll',
        'compiler-bin/vcruntime140.dll',
        'system32/ole32.dll',
        'compiler-bin/msvcp140.dll',
        'compiler-bin/vcruntime140_1.dll',
        'system32/version.dll',
        'system32/ntdll.dll',
        'system32/shlwapi.dll',
        'system32/psapi.dll',
        'system32/xmllite.dll',
        'system32/mscoree.dll',
        'system32/icuuc.dll',
        'compiler-bin/math.dll',
        'system32/oleaut32.dll',
        'system32/bcrypt.dll',
        'netfx64/tlbref.dll',
        'compiler-bin/msvcp140_atomic_wait.dll',
        'compiler-bin/tbbmalloc.dll',
        'compiler-bin/msvcdis140.dll',
        'system32/dbghelp.dll',
        'compiler-bin/msobj140.dll',
        'compiler-bin/pgodb140.dll',
        'compiler-bin/msvcp140_1.dll',
        'system32/rpcrt4.dll',
        'compiler-bin/link.exe',
        'compiler-bin/cvtres.exe',
        'compiler-bin/vctip.exe',
        'sdk-bin/mt.exe',
        'sdk-bin/rc.exe',
        'sdk-bin/rcdll.dll',
        'msvc-lib/libcmt.lib',
        'msvc-lib/libcpmt.lib',
        'msvc-lib/libvcruntime.lib',
        'msvc-lib/oldnames.lib',
        'sdk-um-lib/kernel32.lib',
        'sdk-ucrt-lib/libucrt.lib'
    )
    $all=$manifest.GetProperty('roles')
    Need ($all.GetArrayLength() -eq 71 -and $selected.Count -eq 47) 'closed exact prior and A6 selected role manifest'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $index=0
    foreach($p in $all.EnumerateArray()){
        $role=JText $p 'role'
        Need ($seen.Add($role)) 'unique exact complete prior manifest role'
        if($role -cnotin $selected){continue}
        Need ($index -lt $selected.Count -and $role -ceq $selected[$index] -and (JText $p 'phase') -ceq 'build') 'exact prior A6 selected role and order'
        if((JText $p 'root') -ceq 'system32'){[void]$knownSystem.Add($role)}
        Known-Stock $p
        $index++
    }
    Need ($index -eq 47 -and $seen.Count -eq 71 -and $currentStock.Count -eq 47 -and
        $stockBytes -eq 147874498 -and $reservedBytes -eq 147874498 -and $peSpecs.Count -eq 22 -and
        $archives.Count -eq 6 -and $headerCount -eq 0 -and $knownSystem.Count -eq 14) 'complete forty-seven exact prior A6 stock role extent and kind census'
    $result.phase='exact-current-imagehlp'
    $role='system32/imagehlp.dll'
    $ih=Stock-Role (Exact-RolePath 'system32' 'imagehlp.dll') $role 137832 '58117bbc51c4a56b6c4789e190f33a540b7734e394ada9652e2832e3d2e16588' '10.0.26100.4202 (WinBuild.160101.0800)'
    Need ($ih.row.owner -ceq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -and
        $ih.row.aclSha256 -ceq '7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f') 'exact prior current imagehlp owner and ACL'
    $currentStock.Add($role,$ih);$stockByPath.Add($ih.file.FullName,$ih);[void]$knownSystem.Add($role)
    Need ($currentStock.Count -eq 48 -and $stockBytes -eq 148012330 -and $reservedBytes -eq 148012330) 'exact current forty-eight previously observed stock roles'
    $result.phase='fixed-new-bcrypt-archive'
    $role='sdk-um-lib/bcrypt.lib'
    $bh=Stock-Role (Exact-RolePath 'sdk-um-lib' 'bcrypt.lib') $role 0 '' ''
    Need ($bh.row.bytes -ge 8 -and $bh.row.bytes -le 4MB -and $bh.row.owner -ceq 'S-1-5-18' -and
        $bh.row.aclSha256 -ceq '240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e' -and
        [string]$bh.row.fileVersion -ceq '') 'fixed qualified new ordinary SDK Bcrypt archive metadata'
    $am=[byte[]]::new(8);$bh.stream.Position=0;$bh.stream.ReadExactly($am,0,8)
    Need ([Text.Encoding]::ASCII.GetString($am) -ceq ('!<arch>'+[char]10)) 'normal selected Bcrypt COFF archive magic'
    $currentStock.Add($role,$bh);$stockByPath.Add($bh.file.FullName,$bh)
    $archives.Add([ordered]@{role=$role;bytes=$bh.row.bytes;magic='COFF_ARCHIVE';members='UNASSESSED'})
    Need ($currentStock.Count -eq 49 -and $stock.Count -eq 49 -and $stockBytes -eq $reservedBytes -and
        $stockBytes -eq (148012330L+$bh.row.bytes) -and $stockBytes -le 152206634 -and $archives.Count -eq 7) 'complete closed A6 base stock aggregate before six fixed linker boundaries'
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
    # Exact same protected role and normal actual current signature chain,
    # separate bounded known OS boundary, not a recursive loader claim.
    $imagePin=[System.Text.Json.JsonDocument]::Parse('{"kind":"Catalog","leafName":"Microsoft Windows","issuerName":"Microsoft Windows Production PCA 2026 RSA2048-SHA256","subject":"CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US","issuer":"CN=Microsoft Windows Production PCA 2026 RSA2048-SHA256, O=Microsoft Corporation, C=US","derBytes":1321,"derSHA256":"e984867eeb6c36df23ac5d84af2c0cf8553d7e6bd5af63f8ccb02de97841f07a","thumbprintSHA1":"667BBA1E1F478221AA65DE4F75187A751B03A453","chain":[{"name":"Microsoft Windows","derSHA256":"e984867eeb6c36df23ac5d84af2c0cf8553d7e6bd5af63f8ccb02de97841f07a"},{"name":"Microsoft Windows Production PCA 2026 RSA2048-SHA256","derSHA256":"3727f477eff0fde6c1707eaec91575888ccd9f429f9810e44db39552c8c7e78d"},{"name":"Microsoft Root Certificate Authority 2010","derSHA256":"df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e"}]}')
    try{Observe-KnownSignature $ih $getSig $imagePin.RootElement}finally{$imagePin.Dispose()}
    $ig=Read-Pe $ih
    Same-Strings $ig.imports @('api-ms-win-crt-string-l1-1-0.dll','api-ms-win-crt-runtime-l1-1-0.dll','api-ms-win-crt-private-l1-1-0.dll','ntdll.dll','api-ms-win-core-processthreads-l1-1-0.dll','api-ms-win-core-heap-l1-1-0.dll','api-ms-win-core-errorhandling-l1-1-0.dll','api-ms-win-core-file-l1-1-0.dll','api-ms-win-core-synch-l1-1-0.dll','api-ms-win-core-memory-l1-1-0.dll','api-ms-win-core-handle-l1-1-0.dll','api-ms-win-core-libraryloader-l1-1-0.dll','api-ms-win-core-sysinfo-l1-1-0.dll','api-ms-win-core-string-l1-1-0.dll','api-ms-win-core-misc-l1-1-0.dll','api-ms-win-core-processenvironment-l1-1-0.dll','api-ms-win-core-localregistry-l1-1-0.dll','api-ms-win-core-profile-l1-1-0.dll','api-ms-win-core-interlocked-l1-1-0.dll','api-ms-win-core-debug-l1-1-0.dll','api-ms-win-eventing-provider-l1-1-0.dll')
    Same-Strings $ig.delayImports @('dbghelp.dll')
    Need ($ig.sections -eq 9 -and $ig.certificateBytes -eq 10856) 'exact prior current imagehlp inert PE extent'
    $result.imagehlp=[ordered]@{role=$ih.row.role;machine=$ig.machine;sections=$ig.sections;imports=$ig.imports;
        delayImports=$ig.delayImports;certificateBytes=$ig.certificateBytes;closure='CURRENT_OS_BOUNDARY_ONLY'}
    Need ($signatureRows.Count -eq 23 -and $nominalRows.Count -eq 22) 'complete twenty-three A6 normal signatures and twenty-two tool nominal PEs'
    $knownEdges=0;$knownApi=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $nominalRows){
        foreach($kind in @('imports','delayImports')){foreach($name in $row[$kind]){
            $knownEdges++
            if($name -cmatch '^(api-ms-|ext-ms-)[a-z0-9_.-]+\.dll$'){[void]$knownApi.Add($name)}
        }}
    }
    Need ($knownEdges -eq 271 -and $knownApi.Count -eq 18) 'complete exact prior A6 plus three SDK auxiliary nominal direct edge census'
    $result.phase='fixed-current-linker-nominal-boundaries'
    $previousLink=$manifest.GetProperty('linkPreviouslyObserved')
    $previousRoles=@('system32/imagehlp.dll','system32/msvcrt.dll','system32/user32.dll','system32/servicingcommon.dll','system32/shell32.dll','sdk-bin/midlrtmd.dll')
    Need ($previousLink.GetArrayLength() -eq $previousRoles.Count) 'exact six prior current linker role observations'
    $index=0
    $linkPriorPins=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($p in $previousLink.EnumerateArray()){
        $role=JText $p 'role'
        Need ($role -ceq $previousRoles[$index]) 'exact ordered observed linker role pin'
        $linkPriorPins.Add($role,$p);$index++
    }
    # The successful same-image build observed the SDK sibling as distinct
    # from the also-held System32 servicingcommon body. Pin exactly that
    # body, ordinary signer/online chain, and full nominal direct geometry.
    $sdkSvcDoc=[System.Text.Json.JsonDocument]::Parse('{"role":"sdk-bin/servicingcommon.dll","bytes":1034664,"sha256":"f469074774958cbb105c74accfee4817b20f5884cd8acf71077702eda3e3d44d","owner":"S-1-5-18","aclSha256":"240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e","fileVersion":"10.0.26100.9457 (WinBuild.160101.0800)","signature":{"kind":"Authenticode","leafName":"Microsoft Corporation","issuerName":"Microsoft Windows Code Signing PCA 2024","subject":"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US","issuer":"CN=Microsoft Windows Code Signing PCA 2024, O=Microsoft Corporation, C=US","derBytes":1813,"derSHA256":"0ba22e4765f7a160178ec90535c37f024916fbce0d9da63118d69662b5fed7eb","thumbprintSHA1":"B835FC295FFB94EA2FCA23B0E9C1EDA3FBA4E07D","chain":[{"name":"Microsoft Corporation","derSHA256":"0ba22e4765f7a160178ec90535c37f024916fbce0d9da63118d69662b5fed7eb"},{"name":"Microsoft Windows Code Signing PCA 2024","derSHA256":"fe229efc927f6d77b738896752a21803a59736baa17bf5be9a50c72e219cbcd2"},{"name":"Microsoft Root Certificate Authority 2010","derSHA256":"df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e"}]},"nominal":{"imports":["kernel32.dll","ntdll.dll"],"delayImports":["advapi32.dll","ole32.dll","bcrypt.dll"],"certificateBytes":10664,"sections":9}}')
    $linkPriorPins.Add('sdk-bin/servicingcommon.dll',$sdkSvcDoc.RootElement)
    Need ($linkPriorPins.Count -eq 7) 'complete exact seven current prior linker identity pins'
    foreach($role in @('system32/msvcrt.dll','system32/user32.dll','system32/servicingcommon.dll','system32/shell32.dll')){
        Admit-ExactLink $linkPriorPins[$role] $getSig
    }
    $result.phase='fixed-linker-auxiliary-placement'
    $selectedMidl=Link-AuxiliaryPlacement
    Need ($selectedMidl -ceq 'sdk-bin/midlrtmd.dll') 'exact prior SDK midlrtmd selection'
    foreach($role in @($selectedMidl,'sdk-bin/servicingcommon.dll')){
        Admit-ExactLink $linkPriorPins[$role] $getSig
    }
    Need ($novelReceipts.Count -eq 6) 'complete six exact prior current A6 linker boundaries'
    foreach($row in $novelReceipts){Need ($row.status -ceq 'OBSERVED' -and $null -ne $row.signature -and $row.signature.chain.valid) 'every fixed exact current signature and protected role admitted before tools'}
    Need ($currentStock.Count -eq 55 -and $stock.Count -eq 55 -and $stockBytes -eq $reservedBytes -and
        $stockBytes -eq (160977970L+$bh.row.bytes) -and $stockBytes -le 165172274 -and $archives.Count -eq 7) 'complete closed A6 held current stock aggregate'
    Need ($nominalRows.Count -eq 24 -and $nominalByRole.ContainsKey($selectedMidl) -and $nominalByRole.ContainsKey('sdk-bin/servicingcommon.dll')) 'exact two additional observed SDK nominal rows'
    foreach($role in @($selectedMidl,'sdk-bin/servicingcommon.dll')){
        $g=$nominalByRole[$role]
        foreach($kind in @('imports','delayImports')){foreach($name in $g[$kind]){
            $knownEdges++
            if($name -cmatch '^(api-ms-|ext-ms-)[a-z0-9_.-]+\.dll$'){[void]$knownApi.Add($name)}
        }}
    }
    Need ($knownEdges -eq 280 -and $knownApi.Count -eq 18) 'exact completed prior observed A6 nominal census'
    $result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
    $result.phase='finite-nominal-closure'
    Check-SelectedNominal
    Need ($result.nominalEdgeCount -eq $knownEdges -and $result.apiContracts.Count -eq $knownApi.Count) 'complete exact A6 finite nominal direct edge census'
    if($runtimeRequested){
        $result.phase='separately-explicit-current-runtime-role-trust'
        foreach($role in @('system32/kernel32.dll','system32/bcrypt.dll')){
            Need ($currentStock.ContainsKey($role)) 'exact fixed current A6 runtime role held'
            $row=[ordered]@{role=$role;signature=$null;nominal=$null}
            $runtimeRoleRows.Add($row)
            Observe-A6RuntimeRole $currentStock[$role] $getSig $row
        }
        Need ($runtimeRoleRows.Count -eq 2) 'complete exact two normal A6 runtime role receipts'
    }
    $env:PSModulePath=$oldModulePath;$modulePathChanged=$false
    $result.phase='private-output'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
    Parents ([IO.Path]::Combine($temp,'boundary'))
    Need ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($temp)).AvailableFreeSpace -ge 8GB) 'actual selected private output volume free-space floor'
    $work=[IO.Path]::Combine($temp,'flitzram-self-residency-'+[guid]::NewGuid().ToString('N'))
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
    $obj=[IO.Path]::Combine($work,'residency.obj');$exe=[IO.Path]::Combine($work,'residency.exe')
    $clargs=[Collections.Generic.List[string]]::new()
    foreach($arg in @('/nologo','/std:c++20','/W4','/WX','/permissive-','/EHsc','/MT','/O2','/GS','/guard:cf','/c','/showIncludes','/X',('/Fo'+$obj))){$clargs.Add($arg)}
    foreach($dir in @([IO.Path]::Combine($source,'self_residency'),[IO.Path]::Combine($source,'adaptive_page'))){$clargs.Add('/I'+$dir)}
    foreach($dir in $includeRoots){$clargs.Add('/I'+$dir)}
    $clargs.Add([IO.Path]::Combine($source,'self_residency\adaptive_arena_self_residency.cpp'))
    $cl=Run-Direct 'CL' ($currentStock['compiler-bin/cl.exe'].file.FullName) ($clargs.ToArray()) 180000 262144
    $result.phase='actual-cpp-include-graph'
    Observe-Includes $cl.stdout
    Stage-Census $work $owner @('residency.obj')
    $o=Hold-Output $work 'residency.obj' $owner 16MB
    $result.coff=Coff-Object $o.body
    $linkargs=[Collections.Generic.List[string]]::new()
    foreach($arg in @('/NOLOGO','/WX','/MACHINE:X64','/SUBSYSTEM:CONSOLE','/INCREMENTAL:NO','/DYNAMICBASE','/HIGHENTROPYVA','/NXCOMPAT','/GUARD:CF','/NODEFAULTLIB','/MANIFEST:EMBED,ID=1',"/MANIFESTUAC:level='asInvoker' uiAccess='false'",('/OUT:'+$exe),$obj)){$linkargs.Add($arg)}
    $libRoles=@('msvc-lib/libcpmt.lib','msvc-lib/libcmt.lib','msvc-lib/libvcruntime.lib','sdk-ucrt-lib/libucrt.lib','msvc-lib/oldnames.lib','sdk-um-lib/kernel32.lib','sdk-um-lib/bcrypt.lib')
    Need ($libRoles.Count -eq 7 -and $libRoles.Count -eq $archives.Count) 'exact complete seven A6 explicit static libraries'
    foreach($role in $libRoles){$linkargs.Add($currentStock[$role].file.FullName)}
    [void](Run-Direct 'LINK' ($currentStock['compiler-bin/link.exe'].file.FullName) ($linkargs.ToArray()) 180000 32768)
    $result.phase='linked-PE-and-manifest'
    $finalNames=@('residency.obj','residency.exe')
    Stage-Census $work $owner $finalNames
    $x=Hold-Output $work 'residency.exe' $owner 16MB
    $result.linkedPE=Linked-PE $x.body
    if($runtimeRequested){
        # Explicit separately authorized runtime only. The same newly built
        # and admitted current original image stays held; no prior artifact
        # transfer or arbitrary argument, process/adapter or source input.
        $result.runtime='REQUESTED_NOT_YET_OBSERVED'
        $result.phase='separately-explicit-current-self-residency'
        $schedule=Residency-Schedule
        $samples=[Collections.Generic.List[object]]::new()
        $directIdentities=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Need ($schedule.Count -eq 16) 'exact fixed A6 runtime schedule'
        for($ordinal=0;$ordinal -lt $schedule.Count;$ordinal++){
            Stage-Census $work $owner $finalNames
            $entry=$schedule[$ordinal]
            $argsForSelf=@($entry[0],$entry[1])
            $result.selfOrdinal=$ordinal
            $r=Run-Direct 'SELF_RESIDENCY' $exe $argsForSelf 300000 4096
            $result.phase='complete-self-row'
            $id=$r.identity
            Need ($id.directExit -ceq 'OBSERVED' -and $id.dualEOF -ceq 'OBSERVED' -and $id.rc -eq 0 -and
                $id.pid -is [int] -and $id.pid -gt 0 -and $id.birthUtcTicks -cmatch '^[0-9]{1,19}$' -and
                $directIdentities.Add($id.pid.ToString([Globalization.CultureInfo]::InvariantCulture)+'|'+$id.birthUtcTicks)) 'exact distinct current own-process original direct identity'
            $samples.Add((Read-ResidencyOutput $r.stdout $entry[0] $entry[1]))
            Stage-Census $work $owner $finalNames
            $result.completedSelfRows=$samples.Count
        }
        Need ($samples.Count -eq 16 -and $directRows.Count -eq 18 -and $directIdentities.Count -eq 16) 'complete exact A6 sixteen originally retired processes'
        $result.phase='complete-self-cohort'
        $result.comparison=Complete-ResidencyCohort $samples.ToArray()
        $result.selfRows=$samples.ToArray();$result.selfOrdinal=$null
        $result.runtime='EXACT_CURRENT_SELF_ONLY_COHORT';$result.physical='SAMPLED_SELF_PRIVATE_WS_ONLY'
        $result.status='OBSERVED_SELF_RESIDENCY_COHORT'
    }else{
        Need ($directRows.Count -eq 2) 'complete exact A6 two build-only direct commands'
        $result.status='OBSERVED_STOCK_A6_COMPILE_LINK_ONLY'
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
    if($null -ne $sdkSvcDoc){$sdkSvcDoc.Dispose()}
    if($null -ne $doc){$doc.Dispose()}
    $result.predicate=$firstPredicate;$result.phase=$firstPhase;$result.accessRole=$firstAccess;$result.deniedAccess=$firstDenied;$result.outputOwnerObservation=$firstOutputOwner
    $result.sourceRoles=$rows.ToArray();$result.stockRoles=$stockRows.ToArray();$result.directories=$directoryReceipts.ToArray()
    $result.nonEffectiveCreatorOwner=$nonEffectiveCreatorOwner.ToArray();$result.nonEffectiveCreatorOwnerRepeated=$nonEffectiveCreatorOwnerRepeated
    $result.signatures=$signatureRows.ToArray();$result.runtimeSignatures=$runtimeRoleRows.ToArray();$result.novelLinkRoles=$novelReceipts.ToArray();$result.nominalImports=$nominalRows.ToArray();$result.archives=$archives.ToArray()
    $result.includes=$includeRows.ToArray();$result.direct=$directRows.ToArray();$result.outputRoles=@(foreach($h in $outputs){$h.row})
    $result.outputOwners=@(foreach($row in $outputOwners.Values){$row})
    $result.reservedBytes=$reservedBytes;$result.observedBytes=$stockBytes
    if($result.status -ceq 'HOLD'){$result.selfRows=@();$result.comparison=@();$result.physical='UNASSESSED';if($runtimeRequested){$result.runtime='HOLD'}}
}
[Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
if($result.status -cnotin @('OBSERVED_STOCK_A6_COMPILE_LINK_ONLY','OBSERVED_SELF_RESIDENCY_COHORT')){throw [InvalidOperationException]::new('fixed staged stock A6 qualification HOLD')}
