# Original R7c fixed two exact observed SDK shader-tool PE import-name declarations, metadata-only.
# No compiler, linker, loader, shell child, GPU, install, supplier-body export or rights authority.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_METADATA_ONLY'
$script:expectedParent='b69543b1aedf2c9087e684951c3319ffdbe876e91f0f8732825e8bf462f16ded'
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
 [pscustomobject]@{role='sdk-bin/fxc.exe';leaf='fxc.exe';dll=$false;bytes=182720L;sha256='3c1d8f3aa0d1c970732f14d61d3a4b5dfa8ca4b7c81d567643f39f6cef412010';version='10.0.26100.9457';ownerClass='SYSTEM';aclSha256='240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'}
 [pscustomobject]@{role='sdk-bin/d3dcompiler_47.dll';leaf='d3dcompiler_47.dll';dll=$true;bytes=4741568L;sha256='8d48f0096f75c46d9c2180ed0fb12c1cb8124b3f3cc6e1262538819cbb23404c';version='10.0.26100.9457';ownerClass='SYSTEM';aclSha256='240cb608f43e53449d5cc872ad0e8093377d2ccfa8bb8a04de2bdce5b0c2891e'}
)
$script:base='C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
$script:ancestors=@(
 'C:\'
 'C:\Program Files (x86)'
 'C:\Program Files (x86)\Windows Kits'
 'C:\Program Files (x86)\Windows Kits\10'
 'C:\Program Files (x86)\Windows Kits\10\bin'
 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0'
 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
)
function Need([bool]$ok,[string]$reason){
 if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7c shader-tool import metadata predicate')}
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
   if($path-ceq$script:base){
    $a=Stock-Access $d 'sdk-bin'
    Need ($a.ownerClass-cin@('SYSTEM','ADMINISTRATORS','TRUSTED_INSTALLER') -and $a.sha256-cmatch '\A[a-f0-9]{64}\z') 'OBSERVED_SDK_ROOT_ACL'
    $mark+=':'+$a.ownerClass+':'+$a.sha256
   }
   if($script:rootProof.ContainsKey($path)){Need ($script:rootProof[$path]-ceq$mark) 'DIRECTORY_REPEAT'}
   else{$script:rootProof.Add($path,$mark)}
 }
 Need ($script:rootProof.Count-eq7) 'DIRECTORY_ROSTER'
 $script:result.rootCount=7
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
    $count-ge1 -and $count-le129 -and $offset-le$h.stream.Length -and $count-le($h.stream.Length-$offset)) 'PE_EXTENT'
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
 Need (($characteristics-band 2)-ne0 -and (($characteristics-band 0x2000)-ne0)-eq$h.dll) 'PE_ROLE_KIND'
 return 'AMD64_PE32_PLUS'
}
# Import-name declaration only; no name-derived path operations, symbol,
# API-set resolution, load, trust, signer or transitive dependency claims.
function No-Overlap($ranges,[string]$reason){
 for($i=0;$i-lt$ranges.Count;$i++){
  for($j=0;$j-lt$i;$j++){
   Need ($ranges[$i][1]-le$ranges[$j][0] -or $ranges[$j][1]-le$ranges[$i][0]) $reason
  }
 }
}
function Map-Rva($maps,[long]$rva,[long]$count){
 Need ($rva-gt0L -and $rva-lt4294967296L -and $count-gt0L -and
   $count-le(4294967296L-$rva)) 'RVA_EXTENT'
 $matches=0;$offset=0L;$available=0L
 foreach($m in $maps){
  if($m[0]-le$rva -and $count-le($m[1]-$rva)){
   $matches++;$offset=$m[2]+$rva-$m[0];$available=$m[1]-$rva
  }
 }
 Need ($matches-eq1) 'RVA_MAP'
 return ,@($offset,$available)
}
function Inert-ModuleName($h,$maps,[long]$rva){
 $where=Map-Rva $maps $rva 1
 $count=[int][Math]::Min(129L,[long]$where[1])
 $raw=ReadAt $h $where[0] $count
 $n=0
 while($n-lt$raw.Length -and $raw[$n]-ne0){$n++}
 Need ($n-gt0 -and $n-lt$raw.Length -and $n-le128) 'NAME_EXTENT'
 for($i=0;$i-lt$n;$i++){Need ($raw[$i]-le127) 'NAME_SHAPE'}
 $spelling=[Text.Encoding]::ASCII.GetString($raw,0,$n)
 Need ($spelling-cmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.[dD][lL][lL]\z') 'NAME_SHAPE'
 return $spelling.ToLowerInvariant()
}
function Name-Receipt([string]$name,[string]$lane){
 $category=if($name-ceq'd3dcompiler_47.dll'){'SDK_SHADER_COMPILER'}
 elseif($name-ceq'kernel32.dll'){'SYSTEM_KERNEL32'}
 elseif($name-ceq'ntdll.dll'){'SYSTEM_NTDLL'}
 elseif($name-ceq'kernelbase.dll'){'SYSTEM_KERNELBASE'}
 elseif($name.StartsWith('api-ms-win-',[StringComparison]::Ordinal) -or $name.StartsWith('ext-ms-win-',[StringComparison]::Ordinal)){'API_SET_SHAPE'}
 else{'UNKNOWN'}
 return ,([ordered]@{lane=$lane;category=$category;digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($name))).ToLowerInvariant()})
}
function Import-Lane($h,$maps,[long]$opt,[long]$ndir,[int]$index,[int]$unit,[bool]$delay){
 Need (($index-eq1 -and $unit-eq20 -and !$delay) -or
       ($index-eq13 -and $unit-eq32 -and $delay)) 'LANE_KIND'
 $rows=[Collections.Generic.List[object]]::new()
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 if($index-ge$ndir){return [pscustomobject]@{seen=$seen;rows=$rows.ToArray()}}
 $entry=ReadAt $h ($opt+112L+8L*$index) 8
 $rva=[long][BitConverter]::ToUInt32($entry,0);$size=[long][BitConverter]::ToUInt32($entry,4)
 if($rva-eq0L -and $size-eq0L){return [pscustomobject]@{seen=$seen;rows=$rows.ToArray()}}
 Need ($rva-gt0L -and $size-ge$unit -and $size-le(257L*$unit) -and $size%$unit-eq0) 'DIRECTORY_EXTENT'
 $where=Map-Rva $maps $rva $size
 $off=[long]$where[0];$terminated=$false
 $lane=if($delay){'DELAY'}else{'REGULAR'}
 for($p=0L;$p-lt$size;$p+=$unit){
  $row=ReadAt $h ($off+$p) $unit
  $nonzero=$false
  foreach($v in $row){if($v-ne0){$nonzero=$true;break}}
  if(!$nonzero){$terminated=$true;continue}
  Need (!$terminated) 'TERMINATOR_TRAILING'
  Need ($rows.Count-lt256) 'DESCRIPTOR_CAP'
  if($delay){
   Need ([BitConverter]::ToUInt32($row,0)-eq1) 'DELAY_RVA_ATTRIBUTE'
   $nrva=[long][BitConverter]::ToUInt32($row,4)
  }else{$nrva=[long][BitConverter]::ToUInt32($row,12)}
  $name=Inert-ModuleName $h $maps $nrva
  Need ($seen.Add($name)) 'DUPLICATE_MODULE'
  $rowReceipt=Name-Receipt $name $lane
  $rows.Add($rowReceipt)
 }
 Need $terminated 'DIRECTORY_UNTERMINATED'
 return [pscustomobject]@{seen=$seen;rows=$rows.ToArray()}
}
function Import-Names($h){
 Need ([BitConverter]::IsLittleEndian) 'PE_ENDIAN'
 $n=[long]$h.stream.Length
 Need ($n-ge64L -and $n-le67108864L) 'DOS'
 $dos=ReadAt $h 0 64
 Need ($dos[0]-eq77 -and $dos[1]-eq90) 'DOS'
 $pe=[long][BitConverter]::ToUInt32($dos,60)
 Need ($pe-ge64L -and $pe-le1048576L -and $pe-le($n-24L)) 'PE_OFFSET'
 $coff=ReadAt $h $pe 24
 Need ($coff[0]-eq80 -and $coff[1]-eq69 -and $coff[2]-eq0 -and $coff[3]-eq0 -and
   [BitConverter]::ToUInt16($coff,4)-eq0x8664) 'COFF_MACHINE'
 $sections=[int][BitConverter]::ToUInt16($coff,6)
 $optional=[int][BitConverter]::ToUInt16($coff,20)
 $characteristics=[BitConverter]::ToUInt16($coff,22)
 Need ($sections-ge1 -and $sections-le96) 'SECTION_COUNT'
 Need ($optional-ge112 -and $optional-le4096 -and $optional-le($n-$pe-24L)) 'OPTIONAL_EXTENT'
 $opt=$pe+24L
 $magic=ReadAt $h $opt 2
 Need ([BitConverter]::ToUInt16($magic,0)-eq0x20b -and ($characteristics-band2)-ne0 -and
    (($characteristics-band0x2000)-ne0)-eq$h.dll) 'PE_ROLE'
 $nd=ReadAt $h ($opt+108L) 4;$ndir=[long][BitConverter]::ToUInt32($nd,0)
 Need ($ndir-le16L -and 8L*$ndir-le($optional-112)) 'DIRECTORY_COUNT'
 $table=$opt+$optional
 Need (40L*$sections-le($n-$table)) 'SECTION_TABLE'
 $hb=ReadAt $h ($opt+60L) 4;$hdr=[long][BitConverter]::ToUInt32($hb,0)
 Need ($hdr-ge($table+40L*$sections) -and $hdr-le$n) 'HEADER_EXTENT'
 $maps=[Collections.Generic.List[object]]::new()
 $rawRanges=[Collections.Generic.List[object]]::new()
 $virtualRanges=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt$sections;$i++){
  $b=ReadAt $h ($table+40L*$i) 40
  $vs=[long][BitConverter]::ToUInt32($b,8);$va=[long][BitConverter]::ToUInt32($b,12)
  $rs=[long][BitConverter]::ToUInt32($b,16);$ro=[long][BitConverter]::ToUInt32($b,20)
  Need ($vs-le(4294967296L-$va)) 'VIRTUAL_EXTENT'
  if($vs-ne0L){
   Need ($va-ge$hdr) 'VIRTUAL_HEADER_ALIAS'
   $virtualRanges.Add(@($va,($va+$vs)))
  }
  if($rs-eq0L){Need ($ro-eq0L) 'EMPTY_RAW_POINTER';continue}
  Need ($ro-ge$hdr -and $ro-le$n -and $rs-le($n-$ro) -and $vs-gt0L) 'RAW_EXTENT'
  $rawRanges.Add(@($ro,($ro+$rs)))
  $mapped=[Math]::Min($vs,$rs)
  $maps.Add(@($va,($va+$mapped),$ro))
 }
 No-Overlap $rawRanges 'RAW_ALIAS'
 No-Overlap $virtualRanges 'RVA_ALIAS'
 $regular=Import-Lane $h $maps $opt $ndir 1 20 $false
 $delayed=Import-Lane $h $maps $opt $ndir 13 32 $true
 foreach($name in $regular.seen){Need (!$delayed.seen.Contains($name)) 'CROSS_LANE_DUPLICATE'}
 return ,@($regular.rows+$delayed.rows)
}
function Same-Imports($left,$right){
 if($left.Count-ne$right.Count -or $left.Count-gt512){return $false}
 for($i=0;$i-lt$left.Count;$i++){
  if($left[$i].lane-cne$right[$i].lane -or $left[$i].category-cne$right[$i].category -or
     $left[$i].digest-cne$right[$i].digest){return $false}
 }
 return $true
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
    $h.mark[0]-gt0 -and $h.mark[0]-le16777216L -and $h.stream.Length-eq$h.mark[0] -and
    $script:result.hashCalls-lt4 -and $script:result.hashBytes-le(67108864L-$h.mark[0])) 'HASH_ROSTER'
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
 Need (!$script:result.acquireUnknown -and !$script:result.closeUnknown -and $script:held.Count-lt2 -and
   (($spec.role-ceq'sdk-bin/fxc.exe' -and $spec.leaf-ceq'fxc.exe' -and !$spec.dll) -or
    ($spec.role-ceq'sdk-bin/d3dcompiler_47.dll' -and $spec.leaf-ceq'd3dcompiler_47.dll' -and $spec.dll))) 'ACQUIRE_ROSTER'
 Root-Marks
 $path=$script:base+'\'+$spec.leaf
 $mark=Mark $path $spec.role
 Need ($mark[0]-eq$spec.bytes -and $mark[0]-gt0 -and $mark[0]-le16777216L -and
    $script:result.chargedBytes-le(33554432L-$mark[0]) -and $mark[4]-ceq$spec.aclSha256 -and $mark[5]-ceq$spec.ownerClass) 'FIXED_FILE_EXTENT_ACCESS'
 $script:result.chargedBytes+=$mark[0]
 $h=[pscustomobject]@{path=$path;mark=$mark;role=$spec.role;dll=$spec.dll;stream=$null;known=$false;reserved=$true;closeAttempted=$false;retired=$false;sha256='';pe='';version=@();imports=@()}
 $script:held.Add($h);$script:result.acquireUnknown=$true
 $h.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 Need ($h.stream-is[IO.FileStream] -and $h.stream.CanRead -and $h.stream.CanSeek -and $h.stream.Length-eq$mark[0]) 'KNOWN_STREAM'
 foreach($other in $script:held){if(![object]::ReferenceEquals($other,$h)){Need (![object]::ReferenceEquals($other.stream,$h.stream)) 'STREAM_ALIAS'}}
 $h.known=$true;$h.reserved=$false;$script:result.acquireUnknown=$false
 $h.pe=PeDeclaration $h;$h.version=VersionParts $path
 $h.sha256=Hash-One $h
 Need ($h.sha256-ceq$spec.sha256 -and ($h.version-join '.')-ceq$spec.version) 'FIXED_STRONG_VERSION'
 $h.imports=Import-Names $h
 Need ($h.imports.Count-le512) 'IMPORT_COUNT'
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
   $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'fxc-import-metadata-only' -and
   $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7c-native-fxc-import-metadata.yml@refs/heads/main' -and
   $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64') 'EVENT'
 Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
   [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
   [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
   $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and
   $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
   [string]::Equals($PSHOME,'C:\Program Files\PowerShell\7',[StringComparison]::OrdinalIgnoreCase)) 'IMAGE'
 $script:result.phase='fixed-shader-tool-import-metadata'
 Root-Marks
 foreach($spec in $script:roles){Acquire $spec}
 Need ($script:held.Count-eq2 -and $script:result.hashCalls-eq2 -and
   $script:result.hashBytes-eq$script:result.chargedBytes -and
   $script:held[0].sha256-cne$script:held[1].sha256) 'DISTINCT_TOOL_BODIES'
 foreach($h in $script:held){
  Root-Marks
  Need ((Same $h.mark (Mark $h.path $h.role)) -and (Hash-One $h)-ceq$h.sha256 -and
    (Same $h.mark (Mark $h.path $h.role)) -and
    (PeDeclaration $h)-ceq$h.pe -and ((VersionParts $h.path)-join '.')-ceq($h.version-join '.')) 'EXACT_HELD_REPEAT'
  Need (Same-Imports $h.imports (Import-Names $h)) 'EXACT_IMPORT_REPEAT'
 }
 Need ($script:result.hashCalls-eq4 -and $script:result.hashBytes-eq(2L*$script:result.chargedBytes)) 'FULL_HASH_ROSTER'
 $script:result.phase='known-close'
 Retire-All
 Need $script:result.knownClose 'KNOWN_CLOSE'
 Root-Marks
 $rows=[Collections.Generic.List[object]]::new()
 foreach($h in $script:held){
  Need ($h.retired -and (Same $h.mark (Mark $h.path $h.role))) 'POSTCLOSE_MARK'
  $rows.Add([ordered]@{role=$h.role;bytes=$h.mark[0];sha256=$h.sha256;ownerClass=$h.mark[5];aclSha256=$h.mark[4];pe=$h.pe;dll=$h.dll;fileVersion=($h.version-join '.');repeat=$true;retired=$true;imports=$h.imports;signature='UNASSESSED';dependencyClosure='UNASSESSED'})
 }
 $script:result.rows=$rows.ToArray();$script:result.toolCount=2;$script:result.postClose=$true
 $script:result.state='IMPORT_OBSERVATION_PASS';$script:result.phase='complete'
}catch{
 if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED'}
 $script:result.state='HOLD'
}finally{
 if(!$script:result.knownClose){Retire-All}
 [Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$script:result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
}
if($script:result.state-ceq'IMPORT_OBSERVATION_PASS' -and $script:result.knownClose -and $script:result.postClose -and $script:result.auxKnownClose -and $script:result.auxSlotEmpty){return 0}
return 78
