# Original nonshipping standard public-hosted recorder C++ compile-only control.
# No main, link, payload load, device, command submission, shader execution or distribution.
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
    Need ($n -gt 0 -and $n -le 32MB -and $script:stockBytes+$n -le 128MB -and $script:stock.Count -lt 64) 'bounded selected stock extent'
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
function Signed-Compiler($h,$command){
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $received=@(& $command -LiteralPath $h.file.FullName -ErrorAction Stop)
    Need ($received.Count -eq 1 -and $received[0] -is [System.Management.Automation.Signature] -and $watch.ElapsedMilliseconds -le 30000) 'one bounded stock compiler signature'
    $sig=$received[0]
    Need ([string]::Equals($sig.Path,$h.file.FullName,[StringComparison]::OrdinalIgnoreCase) -and $sig.Status -is [System.Management.Automation.SignatureStatus] -and $sig.SignatureType -is [System.Management.Automation.SignatureType]) 'exact selected stock signature identity'
    $row=[ordered]@{role=$h.row.role;status=$sig.Status.ToString();kind=$sig.SignatureType.ToString();signer=$null;chain=$null}
    $script:signatureRows.Add($row)
    try{
        Need ($row.status -ceq 'Valid' -and $row.kind -cin @('Authenticode','Catalog') -and $sig.SignerCertificate -is [Security.Cryptography.X509Certificates.X509Certificate2]) 'ordinary selected signature valid'
        $row.signer=CertMetadata $sig.SignerCertificate
        $fixedFrameworkCatalog=($h.row.role -ceq 'netfx64/tlbref.dll')
        # Closed exact five held compiler-bin runtime roles only. Each is
        # independently subject to the exact named publisher and normal current chain.
        # All five distinct file roles now have an exact observed leaf pin.
        $compatibilityRuntimePins=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        $fixedRows=[ordered]@{
            'vcruntime140.dll' = @(176576,'9d12c295fba8685169363c04bc6fccf59b411056a9e7ba4fb0c9925890c949f0','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0',1655,'224d2d27dcf6af3d93044f66a040422cc28498d8c1d26100aab1261c6b2f13c4','2650247AC56048BC7928663C02733D25898A1D6E')
            'msvcp140.dll' = @(652224,'f4e03fd1479712e9224d7a9ff10bfe03a91718639985cbfaf25dbe374d55c09f','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0',1655,'224d2d27dcf6af3d93044f66a040422cc28498d8c1d26100aab1261c6b2f13c4','2650247AC56048BC7928663C02733D25898A1D6E')
            'vcruntime140_1.dll' = @(50544,'89dacbd95c48e636dce8fccb5c67aa47db4fd1af4b83c6c8dcad3539173446e2','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0',1640,'20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45','FD696F80D310D74E24DCE1F5120B8C00C67DE42A')
            'msvcp140_1.dll' = @(35696,'aca2dcb3244aed066f3da13e69976ec9eb5645802d6b8cdf58c562688067c94c','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0',1640,'20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45','FD696F80D310D74E24DCE1F5120B8C00C67DE42A')
            'msvcp140_atomic_wait.dll' = @(58736,'64847efbac073ce862be9ddd129e14c73383f56aafd032e5d8ec0852f8cc3780','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0',1640,'20453e514c4f7183a20945ebc7fb2480e6232b524826a95ad7305c7e0c30db45','FD696F80D310D74E24DCE1F5120B8C00C67DE42A')
        }
        foreach($fixedRow in $fixedRows.GetEnumerator()){$compatibilityRuntimePins.Add($fixedRow.Key,$fixedRow.Value)}
        $fixedCompatibilityRuntime=$compatibilityRuntimePins.ContainsKey($h.row.role)
        # The actual R1fd batch independently observed every one of these five
        # exact held files. No wildcard or publisher-only new role is admitted.
        $compilerPca2024Pins=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        $pca2024Rows=[ordered]@{
            'math.dll' = @(282960,'0121d08fd72b44eb1a3d7e24922de6e23de01ac6dd44de04d557bd3717febdcf','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','19.52.37032.0','Microsoft 3rd Party Application Component','CN=Microsoft 3rd Party Application Component, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',1550,'36bdc0df7839b6e3dcbec49031c9edc06dd765fd794a6a2691e4f0ccfd01d3a2','C18BBD6EF7A93BF993072A3724004FF0357255D7')
            'tbbmalloc.dll' = @(107344,'bbda5c342528c6471078cacb525bec9ea419f227783e21d548b77ab7cf82740a','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','2021.4','Microsoft 3rd Party Application Component','CN=Microsoft 3rd Party Application Component, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',1550,'36bdc0df7839b6e3dcbec49031c9edc06dd765fd794a6a2691e4f0ccfd01d3a2','C18BBD6EF7A93BF993072A3724004FF0357255D7')
            'msvcdis140.dll' = @(2219320,'47779915ffb29f8f75cf1b76f35847009d6bfac80ec18b6f0fc3bc9b3d8deb3c','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','Microsoft Corporation','CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',1529,'d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed','AB172913A2960A224809EE8A0C371CD47A079B72')
            'msobj140.dll' = @(182624,'6812a3ad476a908a3f9764205fe2c3c9fa0f18790f07c0507aecd1211d8e9221','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0','Microsoft Corporation','CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',1544,'c30b441672c82883d92eddac6d24cb57e9960bda4486c7fb5865e74157f35850','1D77A9B9E8FE2075D9AD15123257FB90DB0DA4A1')
            'pgodb140.dll' = @(107320,'3f7652db956d6c30a69e16943c85a3260bf2bf204065fd954ad794e5e7615e58','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37029.0','Microsoft Corporation','CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',1529,'d33927e4dda9b91def9f8ed282549a49217ed8cacf54577a690963cbc5eff3ed','AB172913A2960A224809EE8A0C371CD47A079B72')
        }
        foreach($fixedRow in $pca2024Rows.GetEnumerator()){$compilerPca2024Pins.Add($fixedRow.Key,$fixedRow.Value)}
        $fixedCompilerPca2024=$compilerPca2024Pins.ContainsKey($h.row.role)
        if($fixedFrameworkCatalog){
            # This single observed protected OS catalog role is not a
            # generalized compiler signer identity or a trust override.
            Need ([string]::Equals($h.file.FullName,'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\tlbref.dll',[StringComparison]::OrdinalIgnoreCase) -and
                $h.row.bytes -eq 131640 -and $h.row.sha256 -ceq '149939a7580eb7efbf7f5cdf308842d39bd5b3ee048ebea20fed2127c3a323d6' -and
                $h.row.owner -ceq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -and
                $h.row.aclSha256 -ceq '7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f' -and
                $h.row.fileVersion -ceq '4.8.9221.0 built by: NET481REL1LAST_25H2' -and
                $row.kind -ceq 'Catalog' -and $row.signer.simpleName -ceq 'Microsoft Windows' -and
                $row.signer.issuerSimpleName -ceq 'Windows Production PCA 2023' -and
                $row.signer.subject -ceq 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -and
                $row.signer.issuer -ceq 'CN=Windows Production PCA 2023, O=Microsoft Corporation, C=US' -and
                $row.signer.derBytes -eq 1508 -and $row.signer.derSHA256 -ceq 'bd4560612d5a7e770b8cfb2d035dde90dafcf8ce13439235ff1b38fc4a3c7390' -and
                $row.signer.thumbprintSHA1 -ceq 'A28356221F80483A8509067973B88770557C9300') 'exact observed protected Framework catalog signer and held file'
        }elseif($fixedCompilerPca2024){
            # Each selected role must match the independently observed exact
            # immutable file path, owner, ACL, version, body and leaf DER.
            $fixedPin=$compilerPca2024Pins[$h.row.role]
            Need ([string]::Equals($h.file.FullName,('C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\'+$h.row.role),[StringComparison]::OrdinalIgnoreCase) -and
                $fixedPin.Count -eq 10 -and
                $h.row.bytes -eq $fixedPin[0] -and $h.row.sha256 -ceq $fixedPin[1] -and
                $h.row.owner -ceq $fixedPin[2] -and $h.row.aclSha256 -ceq $fixedPin[3] -and
                $h.row.fileVersion -ceq $fixedPin[4] -and
                $row.kind -ceq 'Authenticode' -and $row.signer.simpleName -ceq $fixedPin[5] -and
                $row.signer.issuerSimpleName -ceq 'Microsoft Code Signing PCA 2024' -and
                $row.signer.subject -ceq $fixedPin[6] -and
                $row.signer.issuer -ceq 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation, C=US' -and
                $row.signer.derBytes -eq $fixedPin[7] -and $row.signer.derSHA256 -ceq $fixedPin[8] -and
                $row.signer.thumbprintSHA1 -ceq $fixedPin[9]) 'exact observed fixed PCA2024 compiler role and signer'
        }elseif($fixedCompatibilityRuntime){
            # Exact explicit role and previously held body; neither the
            # publisher string nor the chain is a general signer exception.
            $fixedPin=$compatibilityRuntimePins[$h.row.role]
            Need ([string]::Equals($h.file.FullName,('C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\'+$h.row.role),[StringComparison]::OrdinalIgnoreCase) -and
                $h.row.bytes -eq $fixedPin[0] -and $h.row.sha256 -ceq $fixedPin[1] -and
                $h.row.owner -ceq $fixedPin[2] -and
                $h.row.aclSha256 -ceq $fixedPin[3] -and
                $h.row.fileVersion -ceq $fixedPin[4] -and
                $row.kind -ceq 'Authenticode' -and $row.signer.simpleName -ceq 'Microsoft Windows Software Compatibility Publisher' -and
                $row.signer.issuerSimpleName -ceq 'Microsoft Windows Third Party Component CA 2013' -and
                $row.signer.subject -ceq 'CN=Microsoft Windows Software Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -and
                $row.signer.issuer -ceq 'CN=Microsoft Windows Third Party Component CA 2013, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -and
                $fixedPin.Count -eq 8) 'exact stock compatibility runtime named publisher and held file'
            Need ($fixedPin[5] -gt 0 -and $row.signer.derBytes -eq $fixedPin[5] -and
                $row.signer.derSHA256 -ceq $fixedPin[6] -and $row.signer.thumbprintSHA1 -ceq $fixedPin[7]) 'exact observed compatibility runtime leaf'
        }else{
            Need ($row.signer.simpleName -ceq 'Microsoft Corporation') 'stock valid exact Microsoft signer name'
        }
        $row.chain=Normal-SignerChain $sig.SignerCertificate
        Need ($row.chain.valid -and $row.chain.elapsedMilliseconds -le 30000 -and $row.chain.flags.Count -eq 0) 'normal current online chain valid'
        foreach($element in $row.chain.elements){Need ($element.flags.Count -eq 0) 'normal current chain element status empty'}
        if($fixedFrameworkCatalog){
            # Official Microsoft PKI CA identifying information: Windows
            # Production PCA 2023 and Microsoft Root CA 2010 (SHA256).
            # The normal current system chain above must independently pass.
            Need ($row.chain.elements.Count -eq 3 -and
                $row.chain.elements[0].simpleName -ceq 'Microsoft Windows' -and
                $row.chain.elements[0].derSHA256 -ceq 'bd4560612d5a7e770b8cfb2d035dde90dafcf8ce13439235ff1b38fc4a3c7390' -and
                $row.chain.elements[1].simpleName -ceq 'Windows Production PCA 2023' -and
                $row.chain.elements[1].derSHA256 -ceq '4f771e28419476af6791f116f65e963812ee85f841a8184e85f592ba3d51a4bf' -and
                $row.chain.elements[2].simpleName -ceq 'Microsoft Root Certificate Authority 2010' -and
                $row.chain.elements[2].derSHA256 -ceq 'df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e') 'exact official Framework catalog chain nodes'
        }elseif($fixedCompilerPca2024){
            # Exact official Microsoft Code Signing PCA 2024 DER verified
            # against the exact Root 2011 public RSA signature; normal current
            # system chain above must independently pass, not an alternate root.
            Need ($row.chain.elements.Count -eq 3 -and
                $row.chain.elements[0].simpleName -ceq $fixedPin[5] -and
                $row.chain.elements[0].derSHA256 -ceq $fixedPin[8] -and
                $row.chain.elements[1].simpleName -ceq 'Microsoft Code Signing PCA 2024' -and
                $row.chain.elements[1].derSHA256 -ceq '3dadfaf812dd1bbaef45834ccbd188f3cd97139e2ed1aca69c2dd63082142f8f' -and
                $row.chain.elements[2].simpleName -ceq 'Microsoft Root Certificate Authority 2011' -and
                $row.chain.elements[2].derSHA256 -ceq '847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61') 'exact official fixed PCA2024 compiler role chain nodes'
        }elseif($fixedCompatibilityRuntime){
            # Exact publisher CA2013 and Root2011 DER, whose issuer and
            # signature were independently joined; normal current chain must pass.
            Need ($row.chain.elements.Count -eq 3 -and
                $row.chain.elements[0].simpleName -ceq 'Microsoft Windows Software Compatibility Publisher' -and
                $row.chain.elements[0].derSHA256 -ceq $row.signer.derSHA256 -and
                $row.chain.elements[1].simpleName -ceq 'Microsoft Windows Third Party Component CA 2013' -and
                $row.chain.elements[1].derSHA256 -ceq '8ef01bb5e07987053659e039e5a72580c88c444bc1a31ab412ce81a4ad53044e' -and
                $row.chain.elements[2].simpleName -ceq 'Microsoft Root Certificate Authority 2011' -and
                $row.chain.elements[2].derSHA256 -ceq '847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61') 'exact official compatibility runtime chain nodes'
        }
    }finally{
        if($null -ne $sig.SignerCertificate){$sig.SignerCertificate.Dispose()}
        if($null -ne $sig.TimeStamperCertificate -and ![object]::ReferenceEquals($sig.TimeStamperCertificate,$sig.SignerCertificate)){$sig.TimeStamperCertificate.Dispose()}
    }
}
# Monotone metadata-only observation of the exact selected and already-held
# roles below after a failed exact signer admission only. No new paths,
# loader, compiler, generic acceptance, or successor. Existing accepted rows may be reused
# only from this same attempt after an exact held-role repeat.
function Observe-FixedRemainingCompilerRoles($images,$command){
    $fixed=[ordered]@{
        'math.dll' = @(282960,'0121d08fd72b44eb1a3d7e24922de6e23de01ac6dd44de04d557bd3717febdcf','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','19.52.37032.0')
        'msvcp140_atomic_wait.dll' = @(58736,'64847efbac073ce862be9ddd129e14c73383f56aafd032e5d8ec0852f8cc3780','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0')
        'tbbmalloc.dll' = @(107344,'bbda5c342528c6471078cacb525bec9ea419f227783e21d548b77ab7cf82740a','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','2021.4')
        'msvcdis140.dll' = @(2219320,'47779915ffb29f8f75cf1b76f35847009d6bfac80ec18b6f0fc3bc9b3d8deb3c','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0')
        'msobj140.dll' = @(182624,'6812a3ad476a908a3f9764205fe2c3c9fa0f18790f07c0507aecd1211d8e9221','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0')
        'pgodb140.dll' = @(107320,'3f7652db956d6c30a69e16943c85a3260bf2bf204065fd954ad794e5e7615e58','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37029.0')
        'msvcp140_1.dll' = @(35696,'aca2dcb3244aed066f3da13e69976ec9eb5645802d6b8cdf58c562688067c94c','S-1-5-32-544','8b57ef3015261271da18ca01bde32d5686736106a4a345cb08e6bc2093275c23','14.52.37032.0')
    }
    $batch=[Collections.Generic.List[object]]::new()
    $savedPredicate=$script:result.predicate;$savedAccess=$script:result.accessRole;$savedDenied=$script:result.deniedAccess
    try{
        foreach($entry in $fixed.GetEnumerator()){
            $row=[ordered]@{role=$entry.Key;held=$false;status=$null;kind=$null;signer=$null;chain=$null;observation='UNASSESSED';predicate=$null;failureType=$null;hresult=$null}
            $batch.Add($row);$sig=$null
            try{
                $script:result.predicate=$null
                $matchesHeld=[Collections.Generic.List[object]]::new()
                foreach($imageRole in $images){if($imageRole.row.role -ceq $entry.Key){$matchesHeld.Add($imageRole)}}
                Need ($matchesHeld.Count -eq 1) 'exact one already held remaining compiler role'
                $h=$matchesHeld[0];$p=$entry.Value
                Need ([string]::Equals($h.file.FullName,('C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\'+$entry.Key),[StringComparison]::OrdinalIgnoreCase) -and
                    $h.row.bytes -eq $p[0] -and $h.row.sha256 -ceq $p[1] -and
                    $h.row.owner -ceq $p[2] -and $h.row.aclSha256 -ceq $p[3] -and $h.row.fileVersion -ceq $p[4]) 'exact remaining compiler role path and held body'
                Repeat-Stock $h
                $row.held=$true
                $previous=[Collections.Generic.List[object]]::new()
                foreach($signatureRow in $script:signatureRows){if($signatureRow.role -ceq $entry.Key){$previous.Add($signatureRow)}}
                Need ($previous.Count -le 1) 'bounded prior current signer receipt'
                if($previous.Count -eq 1 -and $null -ne $previous[0].chain){
                    $row.status=$previous[0].status;$row.kind=$previous[0].kind
                    $row.signer=$previous[0].signer;$row.chain=$previous[0].chain
                    $row.observation='EXISTING_CURRENT_CHAIN'
                }else{
                    $watch=[Diagnostics.Stopwatch]::StartNew()
                    $received=@(& $command -LiteralPath $h.file.FullName -ErrorAction Stop)
                    Need ($received.Count -eq 1 -and $received[0] -is [System.Management.Automation.Signature] -and $watch.ElapsedMilliseconds -le 30000) 'one bounded remaining stock signature'
                    $sig=$received[0]
                    Need ([string]::Equals($sig.Path,$h.file.FullName,[StringComparison]::OrdinalIgnoreCase) -and $sig.Status -is [System.Management.Automation.SignatureStatus] -and $sig.SignatureType -is [System.Management.Automation.SignatureType]) 'exact remaining stock signature identity'
                    $row.status=$sig.Status.ToString();$row.kind=$sig.SignatureType.ToString()
                    if($sig.SignerCertificate -is [Security.Cryptography.X509Certificates.X509Certificate2]){
                        $row.signer=CertMetadata $sig.SignerCertificate
                    }
                    Need ($row.status -ceq 'Valid' -and $row.kind -cin @('Authenticode','Catalog') -and $null -ne $row.signer) 'ordinary remaining selected signature valid'
                    $row.chain=Normal-SignerChain $sig.SignerCertificate
                    $row.observation='CURRENT_TYPED_CHAIN'
                }
                Repeat-Stock $h
            }catch{
                $kind=$_.Exception.GetType().FullName
                $row.failureType=if($kind -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$kind}else{'OTHER'}
                $row.hresult=[int]$_.Exception.HResult
                $row.predicate=$script:result.predicate
                $row.observation='TYPED_HOLD'
            }finally{
                if($null -ne $sig){
                    if($null -ne $sig.SignerCertificate){$sig.SignerCertificate.Dispose()}
                    if($null -ne $sig.TimeStamperCertificate -and ![object]::ReferenceEquals($sig.TimeStamperCertificate,$sig.SignerCertificate)){$sig.TimeStamperCertificate.Dispose()}
                }
            }
        }
        $script:result.remainingCompilerSigners=$batch.ToArray()
    }finally{
        $script:result.predicate=$savedPredicate;$script:result.accessRole=$savedAccess;$script:result.deniedAccess=$savedDenied
    }
}
function Read-Pe($h){
    $b=[byte[]]::new([int]$h.row.bytes);$h.stream.Position=0;$h.stream.ReadExactly($b,0,$b.Length)
    $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant()
    Need ($sha -ceq $h.row.sha256) 'exact PE held bytes'
    return ,(PeGeometry $b)
}
function Stage-Census([string]$work,[string]$owner,[string[]]$names){
    $d=[IO.DirectoryInfo]::new($work);$d.Refresh()
    Need ($d.Exists -and (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) 'exact private output directory'
    Stage-OwnPrivate $d $owner
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($entry in $d.EnumerateFileSystemInfos()){
        Need ($seen.Count -lt 1 -and $entry -is [IO.FileInfo] -and (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and $seen.Add($entry.Name)) 'closed one object output stage'
    }
    Need ($seen.SetEquals($names)) 'exact stage names'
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
$held=[Collections.Generic.List[object]]::new()
$rows=[Collections.Generic.List[object]]::new()
$toolRows=[Collections.Generic.List[object]]::new()
$stock=[Collections.Generic.List[object]]::new()
$stockRows=[Collections.Generic.List[object]]::new()
$signatureRows=[Collections.Generic.List[object]]::new()
$nominalRows=[Collections.Generic.List[object]]::new()
$nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$stockBytes=0L
$netfxTlbCandidate=$null
$netfxTlbRoot=$null
$netfxTlbRootAccess=$null
$psRoot='C:\Program Files\PowerShell\7'
$oldModulePath=$env:PSModulePath
$PSModuleAutoLoadingPreference='None'
$modulePathChanged=$false
$includeRows=[Collections.Generic.List[object]]::new()
$result=[ordered]@{schema='FLITZ_RAM_STOCK_D3D12_RECORDER_COMPILE_ONLY_R1';status='HOLD';phase='host';source=$env:GITHUB_SHA;image=$env:ImageVersion;predicate=$null;accessRole=$null;deniedAccess=$null;nonEffectiveCreatorOwner=@();postFailure=$null;sourceRoles=@();tools=@();stockRoles=@();signatures=@();remainingCompilerSigners=@();nominalImports=@();nominalRole=$null;netfxDelayTlbref=$null;apiContracts=@();includes=@();includeNormalizationControls=$null;includePathObservation=$null;includeNormalization=$null;direct=$null;trustScope='ORDINARY_STOCK_PROVIDER_AND_CURRENT_ONLINE_CHAIN';SDKAndCompilerDistributionRights='UNASSESSED';completeLoaderGraph='UNASSESSED';processTreeRetirement='UNASSESSED';object=$null;device='NO';link='NO';runtime='NO';artifactUpload='NO';SACOn='UNASSESSED';effectiveHostileLoaderTrust='UNASSESSED'}
$child=$null
try{
    Need ($IsWindows -and [Environment]::Is64BitProcess -and $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and [Environment]::OSVersion.Version.Build -eq 26100 -and $env:ImageOS -ceq 'win25-vs2026' -and $env:ImageVersion -ceq '20261213.340.1') 'exact prior genuine standard hosted image'
    Need ($env:GITHUB_REPOSITORY -ceq 'strmt7/FlitzRAM' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:GITHUB_ACTOR -ceq 'strmt7' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:REPOSITORY_PRIVATE -ceq 'false' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64' -and $env:GITHUB_SHA -cmatch '^[0-9a-f]{64}$' -and $env:GITHUB_WORKFLOW_SHA -ceq $env:GITHUB_SHA -and $env:EXPECTED_MAIN -ceq $env:GITHUB_SHA) 'exact owner manual public stock main'
    $result.phase='source'
    $root=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\')
    $source=[IO.Path]::Combine($root,'research\adaptive_page')
    $specs=@(
        @('gpu_compact_predecessor.hpp',9504,'9994f36bfa8c01718e69e4c0a7e77fbfaef10462861cae6253f770699433d06f'),
        @('gpu_compact_d3d12.hpp',17110,'05187a50728ffd597b7c83e46a19f7a4370b9520a6ada7ea85a43fc6f8ab100f'),
        @('gpu_compact_recording_compile_only.cpp',1661,'61c7cd9a99b2729fa5bd360231f0bdc48ef7deefc8f9e6e2a766e41b10267fdb'))
    foreach($spec in $specs){$rows.Add((Hold ([IO.Path]::Combine($source,$spec[0])) $spec[1] $spec[2] $spec[0]))}
    $result.sourceRoles=$rows.ToArray()
    $msvc='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025'
    $bin=[IO.Path]::Combine($msvc,'bin\Hostx64\x64')
    $sdk='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
    $includeRoots=@([IO.Path]::Combine($msvc,'include'),[IO.Path]::Combine($sdk,'ucrt'),[IO.Path]::Combine($sdk,'shared'),[IO.Path]::Combine($sdk,'um'),[IO.Path]::Combine($sdk,'winrt'))
    $result.phase='include-normalizer-controls'
    $result.includeNormalizationControls=Include-PathControls
    $result.phase='stock-include-roots'
    for($roleOrdinal=0;$roleOrdinal -lt $includeRoots.Count;$roleOrdinal++){
        $dir=$includeRoots[$roleOrdinal]
        Parents ([IO.Path]::Combine($dir,'exact-boundary'))
        [void](Stock-Access ([IO.DirectoryInfo]::new($dir)) ('include-root-'+$roleOrdinal))
    }
    [void](Stock-Access ([IO.DirectoryInfo]::new($bin)) 'compiler-bin')
    Need ([IO.DriveInfo]::new('C:\').AvailableFreeSpace -ge 8GB) 'fresh ordinary hosted disk floor'
    $result.phase='stock-tool-roles'
    $toolSpecs=@(
    @('cl.exe',784232,'d8c46a127d398eba987caecda686ec54f8563774535d364a784aaffac7daadee','19.52.37032.0'),
    @('c1xx.dll',12583264,'b81dee743af12f5447d091b132a15613e3ab28aeae69b3c16c708101a7926691','19.52.37032.0'),
    @('c2.dll',12683576,'edec5bd39cd78cf31137e7a387f94753dc69b5a1ed5a16725a61aa1bfbe67580','19.52.37032.0'),
    @('mspdbcore.dll',1528632,'b0c5a6f7ada4aa2e282d6107970b466051493297525aeddb5a0dbb8ab302f496','14.52.37032.0'),
    @('mspdbsrv.exe',230752,'bcc707840095d405d50117fcdf7a885b43959299e578caae3103fc7ae16a3e6b','14.52.37032.0'))
    $compilerImages=[Collections.Generic.List[object]]::new()
    $seenCompiler=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($spec in $toolSpecs){
        $p=[IO.Path]::Combine($bin,$spec[0])
        $h=Stock-Role $p $spec[0] $spec[1] $spec[2] $spec[3]
        $toolRows.Add($h.row);$compilerImages.Add($h);[void]$seenCompiler.Add($spec[0])
    }
    $result.tools=$toolRows.ToArray()
    # Hosted standard provider path and exact prior image bytes; no claim that
    # this substitutes for a signed installed Strong compiler or full loaded graph.
    Need ($env:CL -eq $null -or $env:CL -ceq '') 'no ambient CL options'
    Need ($env:_CL_ -eq $null -or $env:_CL_ -ceq '') 'no ambient post-CL options'
    foreach($n in @('DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','CORECLR_ENABLE_PROFILING','CORECLR_PROFILER','CORECLR_PROFILER_PATH','CORECLR_PROFILER_PATH_32','CORECLR_PROFILER_PATH_64','COR_ENABLE_PROFILING','COR_PROFILER','COR_PROFILER_PATH','COR_PROFILER_PATH_32','COR_PROFILER_PATH_64','DEVPATH','__COMPAT_LAYER')){Need ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($n,'Process'))) 'no named startup injection selectors'}
    Need ([string]::Equals($env:SystemRoot,'C:\Windows',[StringComparison]::OrdinalIgnoreCase) -and [string]::Equals($env:windir,'C:\Windows',[StringComparison]::OrdinalIgnoreCase)) 'exact current Windows roots'
    $result.phase='stock-engine'
    [void](Stock-Access ([IO.DirectoryInfo]::new($psRoot)) 'stock-powershell-root')
    [void](Stock-Access ([IO.DirectoryInfo]::new([IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security'))) 'stock-security-module-root')
    Need ($ExecutionContext.SessionState.LanguageMode.ToString() -ceq 'FullLanguage' -and [string]::Equals($PSHOME,$psRoot,[StringComparison]::OrdinalIgnoreCase)) 'exact ordinary stock PowerShell home'
    $proc=[Diagnostics.Process]::GetCurrentProcess()
    try{
        Need ($proc.Id -eq $PID -and [string]::Equals($proc.MainModule.FileName,[IO.Path]::Combine($psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'exact loaded stock engine'
    }finally{$proc.Dispose()}
    Need ([string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,[IO.Path]::Combine($psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'exact loaded stock SMA'
    [void](Stock-Role ([IO.Path]::Combine($psRoot,'pwsh.exe')) 'pwsh.exe' 301344 'd654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734' '7.6.11.500')
    [void](Stock-Role ([IO.Path]::Combine($psRoot,'System.Management.Automation.dll')) 'System.Management.Automation.dll' 19674936 'f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf' '7.6.11.500')
    foreach($rel in @('Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1','Microsoft.PowerShell.Security.dll','Modules\Microsoft.PowerShell.Security\Security.types.ps1xml')){
        [void](Stock-Role ([IO.Path]::Combine($psRoot,$rel)) $rel 0 '' '')
    }
    # Ordinary stock provider only; no cache-only/network isolation claim.
    $result.phase='stock-signature-cmdlet'
    $env:PSModulePath=[IO.Path]::Combine($psRoot,'Modules');$modulePathChanged=$true
    $import=CommandIdentity 'Microsoft.PowerShell.Core\Import-Module' 'Import-Module' 'Microsoft.PowerShell.Core' 'System.Management.Automation.dll'
    $manifest=[IO.Path]::Combine($psRoot,'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
    & $import -Name $manifest -Scope Local -ErrorAction Stop
    $getSig=CommandIdentity 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature' 'Get-AuthenticodeSignature' 'Microsoft.PowerShell.Security' 'Microsoft.PowerShell.Security.dll'
    Need ($PSModuleAutoLoadingPreference -ceq 'None' -and $env:PSModulePath -ceq [IO.Path]::Combine($psRoot,'Modules')) 'exact selected stock signature command resolution'
    $result.phase='nominal-compiler-closure'
    $seenSystem=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $api=[Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    $exactAdditionalCompilerRoles=@('vcruntime140.dll','msvcp140.dll','vcruntime140_1.dll','msvcp140_1.dll','msvcp140_atomic_wait.dll','math.dll','tbbmalloc.dll','msvcdis140.dll','msobj140.dll','pgodb140.dll')
    for($i=0;$i -lt $compilerImages.Count;$i++){
        Need ($i -lt 32) 'finite selected compiler image closure'
        $h=$compilerImages[$i]
        $meta=Read-Pe $h
        $result.phase='ordinary-compiler-signer'
        # R1fd independently observed all seven exact held roles. Every one
        # is re-admitted separately with its exact current normal full chain.
        # The batch below is retained solely as typed observation on failure.
        try{Signed-Compiler $h $getSig}catch{
            if($h.row.role -cin @('math.dll','msvcp140_atomic_wait.dll','tbbmalloc.dll','msvcdis140.dll','msobj140.dll','pgodb140.dll','msvcp140_1.dll')){
                Observe-FixedRemainingCompilerRoles $compilerImages $getSig
            }
            throw
        }
        $result.phase='nominal-compiler-closure'
        $nominalRows.Add([ordered]@{role=$h.row.role;imports=$meta.imports;delayImports=$meta.delayImports;certificateBytes=$meta.certificateBytes})
        foreach($name in (@($meta.imports)+@($meta.delayImports))){
            Need ($name -cmatch '^[-a-z0-9._]{1,124}\.dll$' -and $name -cnotmatch '\.\.') 'bounded exact nominal DLL name'
            Need ($name -cnotmatch '^(?:d3d12|dxgi|amd.*|ati.*|nvapi.*|nvcuda.*|opencl|vulkan-1|hip.*|rocm.*)\.dll$') 'no device-related nominal import'
            if($name -cmatch '^(?:api|ext)-ms-win-[-a-z0-9.]+\.dll$'){[void]$api.Add($name);Need ($api.Count -le 128) 'bounded virtual API contracts';continue}
            $delayOnly=($meta.delayImports -ccontains $name -and $meta.imports -cnotcontains $name)
            $result.nominalRole=[ordered]@{image=$h.row.role;name=$name;kind=if($delayOnly){'DELAY_ONLY'}else{'NORMAL'};pathKind='UNRESOLVED'}
            $selectedFrameworkEdge=($h.row.role -ceq 'c1xx.dll' -and $name -ceq 'tlbref.dll' -and $delayOnly)
            if($selectedFrameworkEdge){
                # The exact observed edge cannot be consumed by an earlier
                # generic closure role or admitted a second time.
                Need ($null -eq $netfxTlbCandidate -and !$seenCompiler.Contains($name) -and !$seenSystem.Contains($name)) 'exact unconsumed selected Framework delay edge'
            }elseif($null -ne $netfxTlbCandidate -and $name -ceq 'tlbref.dll'){
                Need $false 'fixed Framework candidate remains only the selected c1xx delay import'
            }
            if($seenCompiler.Contains($name) -or $seenSystem.Contains($name)){continue}
            $sibling=[IO.Path]::Combine($bin,$name)
            $exists=$true
            try{[void][IO.File]::GetAttributes($sibling)}catch [IO.FileNotFoundException]{$exists=$false}
            if($h.row.role -ceq 'c1xx.dll' -and $name -ceq 'tlbref.dll' -and $delayOnly){
                Need (!$exists) 'exact previously observed TlbRef same-bin absence'
            }
            if($exists){
                $result.nominalRole.pathKind='SAME_BIN'
                Need ($name -cin $exactAdditionalCompilerRoles -and $compilerImages.Count -lt 32 -and
                    $seenCompiler.Add($name)) 'only independently observed exact same-directory compiler roles'
                $compilerImages.Add((Stock-Role $sibling $name 0 '' ''))
            }else{
                $system=[IO.Path]::Combine('C:\Windows\System32',$name)
                $result.nominalRole.pathKind='SYSTEM32'
                if($h.row.role -ceq 'c1xx.dll' -and $name -ceq 'tlbref.dll' -and $delayOnly){
                    # Only the actual selected delay-only TlbRef edge may have a separate
                    # protected Framework64 candidate. FileNotFound is not access denied,
                    # directory-not-found, reparse, or any other missing/invalid role.
                    Parents $system
                    $systemExists=$true
                    try{[void][IO.File]::GetAttributes($system)}catch [IO.FileNotFoundException]{$systemExists=$false}
                    Need (!$systemExists) 'exact previously observed TlbRef System32 absence'
                    if(!$systemExists){
                        $result.nominalRole.pathKind='NETFX64_FIXED_DELAY_CANDIDATE'
                        $result.netfxDelayTlbref=[ordered]@{image='c1xx.dll';name='tlbref.dll';kind='DELAY_ONLY';sameBin='FILE_NOT_FOUND';system32='FILE_NOT_FOUND';candidate='UNASSESSED';candidatePE=$null;rootRepeat=$false;loaded='UNASSESSED';childPathUnchanged=$true}
                        $netfxTlbRoot=[IO.DirectoryInfo]::new('C:\Windows\Microsoft.NET\Framework64\v4.0.30319')
                        $netfxTlbPath=[IO.Path]::Combine($netfxTlbRoot.FullName,'tlbref.dll')
                        Parents $netfxTlbPath
                        $netfxTlbRootAccess=Stock-Access $netfxTlbRoot 'netfx64-fixed-delay-root'
                        $netfxTlbCandidate=Stock-Role $netfxTlbPath 'netfx64/tlbref.dll' 131640 '149939a7580eb7efbf7f5cdf308842d39bd5b3ee048ebea20fed2127c3a323d6' '4.8.9221.0 built by: NET481REL1LAST_25H2'
                        $netfxMeta=Read-Pe $netfxTlbCandidate
                        Need ($netfxMeta.machine -eq 34404 -and $netfxMeta.sections -eq 7 -and
                            [string]::Join('|',[string[]]$netfxMeta.imports) -ceq 'advapi32.dll|kernel32.dll|ole32.dll|oleaut32.dll' -and
                            $netfxMeta.delayImports.Count -eq 0 -and $netfxMeta.certificateBytes -eq 10296) 'exact observed Framework catalog PE geometry'
                        $result.netfxDelayTlbref.candidatePE=[ordered]@{machine=$netfxMeta.machine;sections=$netfxMeta.sections;imports=$netfxMeta.imports;delayImports=$netfxMeta.delayImports;certificateBytes=$netfxMeta.certificateBytes}
                        $result.phase='ordinary-framework-delay-candidate-signer'
                        Signed-Compiler $netfxTlbCandidate $getSig
                        $result.phase='nominal-compiler-closure'
                        $result.netfxDelayTlbref.candidate='HELD_PE_MICROSOFT_VALID_CURRENT_CHAIN'
                        continue
                    }
                }
                Need ($seenSystem.Add($name) -and $seenSystem.Count -le 64) 'bounded ordinary direct system boundary'
                [void](Stock-Role $system ('system32/'+$name) 0 '' '')
            }
        }
    }
    Need ($null -ne $netfxTlbCandidate -and $null -ne $result.netfxDelayTlbref -and
        $netfxTlbCandidate.row.role -ceq 'netfx64/tlbref.dll' -and
        $result.netfxDelayTlbref.image -ceq 'c1xx.dll' -and $result.netfxDelayTlbref.kind -ceq 'DELAY_ONLY' -and
        $result.netfxDelayTlbref.sameBin -ceq 'FILE_NOT_FOUND' -and $result.netfxDelayTlbref.system32 -ceq 'FILE_NOT_FOUND' -and
        $result.netfxDelayTlbref.candidate -ceq 'HELD_PE_MICROSOFT_VALID_CURRENT_CHAIN') 'exact selected Framework candidate and complete receipt mandatory'
    Need ($signatureRows.Count -eq $compilerImages.Count+1 -and $nominalRows.Count -eq $compilerImages.Count) 'complete finite nominal compiler image receipts'
    # The five original compiler tools and all ten exact same-directory
    # roles must address a unique held image; every selected role is signed.
    Need ($compilerImages.Count -eq ($toolSpecs.Count+$exactAdditionalCompilerRoles.Count)) 'closed exact compiler image count'
    foreach($runtimeRole in $exactAdditionalCompilerRoles){
        $runtimeReceipts=[Collections.Generic.List[object]]::new()
        foreach($runtimeReceipt in $signatureRows){if($runtimeReceipt.role -ceq $runtimeRole){$runtimeReceipts.Add($runtimeReceipt)}}
        Need ($runtimeReceipts.Count -eq 1 -and $runtimeReceipts[0].status -ceq 'Valid' -and
            $runtimeReceipts[0].kind -ceq 'Authenticode' -and $null -ne $runtimeReceipts[0].chain -and
            $runtimeReceipts[0].chain.valid -and $runtimeReceipts[0].chain.elements.Count -eq 3) 'complete ten fixed compiler role receipts'
    }
    $result.nominalRole=$null
    $result.apiContracts=@($api)
    foreach($h in $stock){Repeat-Stock $h}
    $env:PSModulePath=$oldModulePath;$modulePathChanged=$false
    $result.phase='private-output'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\');Parents ([IO.Path]::Combine($temp,'boundary'))
    $work=[IO.Path]::Combine($temp,'flitzram-recorder-compile-'+[guid]::NewGuid().ToString('N'))
    Need (![IO.File]::Exists($work) -and ![IO.Directory]::Exists($work)) 'fresh output stage'
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    Need ($null -ne $sid -and $sid.Value -cne 'S-1-5-18') 'ordinary current user'
    $security=[Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($sid);$security.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($principal in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($principal,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    $private=[IO.FileSystemAclExtensions]::CreateDirectory($security,$work)
    Parents ([IO.Path]::Combine($work,'boundary'))
    Stage-Census $work $sid.Value @()
    $obj=[IO.Path]::Combine($work,'recorder.obj')
    $compilerArgs=[Collections.Generic.List[string]]::new()
    foreach($arg in @('/nologo','/std:c++20','/W4','/WX','/permissive-','/EHsc','/c','/showIncludes','/X',('/Fo'+$obj))){ $compilerArgs.Add($arg) }
    foreach($dir in $includeRoots){$compilerArgs.Add('/I'+$dir)}
    $compilerArgs.Add([IO.Path]::Combine($source,'gpu_compact_recording_compile_only.cpp'))
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName=[IO.Path]::Combine($bin,'cl.exe');$si.WorkingDirectory=$work
    foreach($arg in $compilerArgs){$si.ArgumentList.Add($arg)}
    $si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true;$si.CreateNoWindow=$true
    $si.Environment['PATH']=$bin+';C:\Windows\System32';$si.Environment['VSLANG']='1033';$si.Environment['TMP']=$work;$si.Environment['TEMP']=$work
    foreach($role in $held){Repeat $role}
    foreach($h in $stock){Repeat-Stock $h}
    if($null -ne $netfxTlbCandidate){
        Parents $netfxTlbCandidate.file.FullName
        $access=Stock-Access $netfxTlbRoot 'netfx64-fixed-delay-root-repeat'
        Need ($access.owner -ceq $netfxTlbRootAccess.owner -and $access.sha256 -ceq $netfxTlbRootAccess.sha256) 'same protected Framework candidate directory access'
        $result.netfxDelayTlbref.rootRepeat=$true
    }
    $result.phase='compile-only'
    $row=[ordered]@{argv=$compilerArgs.ToArray();pid=$null;birthUtcTicks=$null;rc=$null;directExit='UNASSESSED';dualEOF='UNASSESSED';stdout=$null;stderr=$null}
    $result.direct=$row
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $child=[Diagnostics.Process]::Start($si)
    Need ($null -ne $child) 'direct original stock compiler'
    $row.pid=$child.Id;$row.birthUtcTicks=$child.StartTime.ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)
    $child.StandardInput.Close()
    $o=New-Capture $child.StandardOutput.BaseStream 262144
    $e=New-Capture $child.StandardError.BaseStream 32768
    while($true){
        Capture-Step $o;Capture-Step $e
        if($child.HasExited -and $o.done -and $e.done){break}
        Need ($watch.ElapsedMilliseconds -lt 60000) 'unknown original compiler/stream retirement'
        [Threading.Thread]::Sleep(3)
    }
    $row.rc=$child.ExitCode;$row.directExit='OBSERVED';$row.dualEOF='OBSERVED'
    Need ($watch.ElapsedMilliseconds -le 60000) 'compiler deadline'
    $ob=Captured $o;$eb=Captured $e
    $row.stdout=[ordered]@{bytes=$ob.Length;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($ob)).ToLowerInvariant()}
    $row.stderr=[ordered]@{bytes=$eb.Length;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($eb)).ToLowerInvariant()}
    # Retired streams remain private to this process. Publish exact extents and
    # hashes, plus bounded typed diagnostics only; never compiler text/base64.
    $row.diagnostics=@()
    $row.diagnosticDecode='UNASSESSED'
    $row.diagnosticRowsTruncated=$false
    $decoder=[Text.UTF8Encoding]::new($false,$true)
    if($row.rc -ne 0 -or $eb.Length -ne 0){
        $diag=[Collections.Generic.List[object]]::new()
        try{
            foreach($pair in @(@('stdout',$ob),@('stderr',$eb))){
                $label=$pair[0];$raw=$pair[1]
                foreach($line in $decoder.GetString($raw) -split '\r?\n'){
                    if($line.Length -gt 2048){$row.diagnosticRowsTruncated=$true;continue}
                    $m=[Text.RegularExpressions.Regex]::Match($line,'^(?:(?<path>[^\r\n]+)\((?<line>[0-9]{1,6})(?:,(?<column>[0-9]{1,6}))?\):\s+|CL\s*:\s+)?(?<kind>fatal error|error|warning)\s+(?<code>[CD][0-9]{4}):',[Text.RegularExpressions.RegexOptions]::CultureInvariant)
                    if(!$m.Success){continue}
                    if($diag.Count -ge 64){$row.diagnosticRowsTruncated=$true;break}
                    $relative=$null;$lineNumber=$null;$columnNumber=$null
                    if($m.Groups['path'].Success){
                        foreach($name in @('gpu_compact_predecessor.hpp','gpu_compact_d3d12.hpp','gpu_compact_recording_compile_only.cpp')){
                            if([string]::Equals($m.Groups['path'].Value,[IO.Path]::Combine($source,$name),[StringComparison]::OrdinalIgnoreCase) -or $m.Groups['path'].Value -ceq $name){
                                $relative=$name;$lineNumber=[int]$m.Groups['line'].Value
                                if($m.Groups['column'].Success){$columnNumber=[int]$m.Groups['column'].Value}
                            }
                        }
                    }
                    $diag.Add([ordered]@{stream=$label;kind=$m.Groups['kind'].Value;code=$m.Groups['code'].Value;source=$relative;line=$lineNumber;column=$columnNumber})
                }
            }
            $row.diagnosticDecode='BOUNDED_TYPED_ONLY'
        }catch [Text.DecoderFallbackException]{$row.diagnosticDecode='UTF8_HOLD'}
        $row.diagnostics=$diag.ToArray()
        Need $false 'native compiler diagnostic HOLD'
    }
    $stdout=$decoder.GetString($ob)
    $result.phase='include-graph'
    $known=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $total=0L;$traceRows=0;$ordinary=0;$slash=0;$dots=0
    $allRoots=@($source)+$includeRoots
    foreach($line in $stdout -split '\r?\n'){
        if($line -cmatch '^Note: including file:\s+(.+)$'){
            # Keep the exact captured lexical text. Trimming a trailing space
            # could alias a different DOS path and is not an allowed repair.
            $rawInclude=$Matches[1];$traceRows++
            $result.includePathObservation=[ordered]@{ordinal=$traceRows;chars=$rawInclude.Length;kind='UNASSESSED';root=-1;forwardSeparator=$false;dotSegments=0;poppedDirectories=0}
            Need ($traceRows -le 4096) 'bounded include trace rows'
            $resolved=Include-Path $rawInclude $allRoots $sdk
            $result.includePathObservation.kind=$resolved.kind
            $result.includePathObservation.root=$resolved.root
            $result.includePathObservation.forwardSeparator=$resolved.slash
            $result.includePathObservation.dotSegments=$resolved.dots
            $result.includePathObservation.poppedDirectories=$resolved.popped.Count
            Need ($resolved.ok) 'ordinary canonical include trace admission'
            $p=$resolved.path;$which=$resolved.root;$relative=$resolved.relative
            if($resolved.kind -ceq 'DOT_SEGMENTS'){$dots++}
            elseif($resolved.kind -ceq 'FORWARD_SEPARATOR'){$slash++}
            else{$ordinary++}
            # Verify even prefixes removed by lexical dot reduction. These
            # are known selected directories, never unrelated raw paths.
            foreach($prefix in $resolved.popped){
                Parents ([IO.Path]::Combine($prefix,'exact-boundary'))
                $prefixRoot=Include-RootOrdinal $prefix $allRoots $true
                if($prefixRoot -gt 0 -or [string]::Equals($prefix,$sdk,[StringComparison]::OrdinalIgnoreCase)){
                    [void](Stock-Access ([IO.DirectoryInfo]::new($prefix)) 'post-include-normalized-directory')
                }
            }
            if($which -eq 0){
                Need ($relative -cin @('gpu_compact_d3d12.hpp','gpu_compact_predecessor.hpp')) 'exact original include role'
            }
            if($known.Add($p)){
                Need ($known.Count -le 1024) 'bounded include roles'
                Parents $p;$f=[IO.FileInfo]::new($p);$stamp=Stamp $f
                if($which -gt 0){[void](Stock-Access $f ('post-include-root-'+$which))}
                Need ($f.Length -gt 0 -and $f.Length -le 8MB -and $total+$f.Length -le 128MB) 'bounded include extent'
                $fh=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                try{$n=$f.Length;$hash=Hash $fh $n;Need ((Hash $fh $n) -ceq $hash -and (Stamp $f) -ceq $stamp) 'same post-observed include role';$total+=$n;$includeRows.Add([ordered]@{root=$which;relative=$relative;bytes=$n;sha256=$hash})}finally{$fh.Dispose()}
            }
        }
        elseif($line -cne '' -and $line -cne 'gpu_compact_recording_compile_only.cpp'){Need $false 'unexpected compiler stdout beyond include trace'}
    }
    $result.includeNormalization=[ordered]@{traceRows=$traceRows;ordinary=$ordinary;forwardSeparator=$slash;dotSegments=$dots;unique=$known.Count}
    Need ($traceRows -eq ($ordinary+$slash+$dots)) 'complete include normalization census'
    $result.includePathObservation=$null
    Need ($known.Count -gt 0) 'actual include graph observed'
    foreach($name in @('gpu_compact_d3d12.hpp','gpu_compact_predecessor.hpp')){Need ($known.Contains([IO.Path]::Combine($source,$name))) 'actual original header included'}
    $result.includes=$includeRows.ToArray()
    $result.phase='coff-object'
    $f=[IO.FileInfo]::new($obj);$stamp=Stamp $f
    Need ($f.Length -ge 20 -and $f.Length -le 4MB) 'bounded actual COFF object'
    $fh=[IO.File]::Open($obj,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $n=$f.Length;$hash=Hash $fh $n;$header=[byte[]]::new(20);$fh.Position=0;$fh.ReadExactly($header,0,20)
        Need ([BitConverter]::ToUInt16($header,0) -eq 0x8664 -and [BitConverter]::ToUInt16($header,2) -gt 0 -and [BitConverter]::ToUInt16($header,16) -eq 0 -and (Hash $fh $n) -ceq $hash -and (Stamp $f) -ceq $stamp) 'actual x64 standard COFF not linked image'
        $result.object=[ordered]@{bytes=$n;sha256=$hash;machine='AMD64';sections=[BitConverter]::ToUInt16($header,2)}
    }finally{$fh.Dispose()}
    foreach($role in $held){Repeat $role}
    foreach($h in $stock){Repeat-Stock $h}
    Stage-Census $work $sid.Value @('recorder.obj')
    $result.status='OBSERVED_STOCK_COMPILE_ONLY_OBJECT';$result.phase='complete'
}catch{
    $failure=$_.Exception.GetType().FullName
    $result.failureType=if($failure -cmatch '^[A-Za-z0-9_.+]{1,160}$'){$failure}else{'OTHER'}
    $result.hresult=[int]$_.Exception.HResult
    $id=$_.FullyQualifiedErrorId
    $result.errorId=if($id -cmatch '^[A-Za-z0-9_.+,-]{1,160}$'){$id}else{'OTHER'}
    $result.errorLine=$_.InvocationInfo.ScriptLineNumber
}finally{
    if($null -ne $child -and $null -ne $result.direct -and $result.direct.directExit -ceq 'OBSERVED' -and $result.direct.dualEOF -ceq 'OBSERVED'){$child.Dispose()}
    if($modulePathChanged){$env:PSModulePath=$oldModulePath}
    $result.stockRoles=$stockRows.ToArray();$result.signatures=$signatureRows.ToArray();$result.nominalImports=$nominalRows.ToArray();$result.nonEffectiveCreatorOwner=$nonEffectiveCreatorOwner.ToArray()
    $firstPredicate=$result.predicate;$firstPhase=$result.phase
    $firstAccessRole=$result.accessRole;$firstDeniedAccess=$result.deniedAccess
    foreach($h in $stock){
        try{Repeat-Stock $h}catch{
            $result.status='HOLD'
            if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role=$h.row.role;hresult=[int]$_.Exception.HResult}}
        }finally{$h.stream.Dispose()}
    }
    foreach($role in $held){
        try{Repeat $role}catch{
            $result.status='HOLD'
            if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role=$role.row.role;hresult=[int]$_.Exception.HResult}}
        }finally{$role.stream.Dispose()}
    }
    $result.predicate=$firstPredicate;$result.phase=$firstPhase
    if($null -ne $netfxTlbCandidate){
        try{
            Parents $netfxTlbCandidate.file.FullName
            $access=Stock-Access $netfxTlbRoot 'netfx64-fixed-delay-root-post'
            Need ($access.owner -ceq $netfxTlbRootAccess.owner -and $access.sha256 -ceq $netfxTlbRootAccess.sha256) 'same protected Framework candidate directory post-access'
            $result.netfxDelayTlbref.rootRepeat=$true
        }catch{
            $result.status='HOLD';$result.netfxDelayTlbref.rootRepeat=$false
            if($null -eq $result.postFailure){$result.postFailure=[ordered]@{role='netfx64-fixed-delay-root';hresult=[int]$_.Exception.HResult}}
        }
        $result.nonEffectiveCreatorOwner=$nonEffectiveCreatorOwner.ToArray()
    }
    $result.predicate=$firstPredicate;$result.phase=$firstPhase
    $result.accessRole=$firstAccessRole;$result.deniedAccess=$firstDeniedAccess
    $result.sourceRoles=$rows.ToArray();$result.tools=$toolRows.ToArray()
}
[Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
if($result.status -cne 'OBSERVED_STOCK_COMPILE_ONLY_OBJECT'){throw [InvalidOperationException]::new('fixed recorder compile-only HOLD')}
