# Run only three explicit experimental adaptive-page controls; no product activation or timings.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)
Set-StrictMode -Version 3.0
$ErrorActionPreference='Stop'
function Hold([string]$Code) { throw [InvalidOperationException]::new($Code) }
function Sha([byte[]]$bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}
function Ordinary([string]$path) {
  $full=[IO.Path]::GetFullPath($path)
  $drive=[IO.Path]::GetPathRoot($full)
  if ($drive -cnotmatch '^[A-Za-z]:\\$') { return $false }
  if (([IO.File]::GetAttributes($drive) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
  $parts=$full.Substring($drive.Length).Split([char]92,[StringSplitOptions]::RemoveEmptyEntries)
  $at=$drive
  for($k=0;$k -lt $parts.Length;++$k) {
    $at=Join-Path $at $parts[$k]
    $f=[IO.File]::GetAttributes($at)
    if (($f -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        ($k+1 -lt $parts.Length -and ($f -band [IO.FileAttributes]::Directory) -eq 0)) { return $false }
  }
  return $true
}
function ReadActorTemp([string]$path) {
    if (!(Owned $path $true)) { return $null }
    $rows=@([IO.Directory]::EnumerateFileSystemEntries($path) | Select-Object -First 2)
    [pscustomobject]@{count=$rows.Count;capped=$rows.Count -eq 2;empty=$rows.Count -eq 0}
}
function NewActorTemp([string]$role) {
    $ordinaryTemp=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
    if ($role -cnotin $plannedRoles -or $actorDirs.Contains($role) -or !(Owned $parent $true) -or
        ![string]::Equals($ordinaryTemp,$parent,[StringComparison]::OrdinalIgnoreCase)) { Hold 'ACTOR_TEMP_SCOPE' }
    $fresh=[IO.Directory]::CreateTempSubdirectory('farm-act-')
    $name=$fresh.Name
    if ($name -cnotmatch '\Afarm-act-[A-Za-z0-9](?:[A-Za-z0-9._-]{0,38}[A-Za-z0-9])?\z' -or
        ![string]::Equals([IO.Path]::GetDirectoryName($fresh.FullName),$parent,[StringComparison]::OrdinalIgnoreCase) -or
        !$actorNames.Add($name)) { Hold 'ACTOR_TEMP_SCOPE' }
    $entry=[pscustomobject]@{
        path=$fresh.FullName;name=$name;nameHash=(Sha ([Text.Encoding]::ASCII.GetBytes($name)))
        observed=$false;count=$null;capped=$null;retired=$false;state='CREATED'
    }
    $actorDirs.Add($role,$entry)
    $retainedActor.name=$entry.name;$retainedActor.hash=$entry.nameHash
    $initial=ReadActorTemp $entry.path
    if ($null -eq $initial -or !$initial.empty) { Hold 'ACTOR_TEMP_SCOPE' }
    return $entry
}
function CompleteActorTemp([object]$entry,[bool]$started,[bool]$returned,[bool]$eof,[bool]$stdin,$code) {
    # Never attempt any retirement on a failed or uncertain child; preserve its owned scope.
    if (!$started -or !$returned -or !$eof -or !$stdin -or $null -eq $code) {
        $entry.state='ACTOR_TEMP_TERMINAL_UNKNOWN'
    } elseif ($code -ne 0) {
        $entry.state='ACTOR_TEMP_TOOL_FAILED'
    } else {
        try {
            $post=ReadActorTemp $entry.path
            if ($null -eq $post) { $entry.state='ACTOR_TEMP_UNOBSERVED';return }
            $entry.observed=$true;$entry.count=$post.count;$entry.capped=$post.capped
            if (!$post.empty) { $entry.state='ACTOR_TEMP_RESIDUE';return }
            # Nonrecursive: the kernel rejects a now non-empty directory. No unknown entry is opened or removed.
            $entry.state='ACTOR_TEMP_DELETE_HOLD'
            if (!(Owned $entry.path $true)) { return }
            [IO.Directory]::Delete($entry.path,$false)
            if (ExistsExact $entry.path) { return }
            $entry.retired=$true;$entry.state='RETIRED'
        } catch {
            if ($entry.state -cne 'ACTOR_TEMP_DELETE_HOLD') { $entry.state='ACTOR_TEMP_UNOBSERVED' }
        }
    }
}
function RequireNoActorTemps([string]$stage) {
    if (!(Owned $parent $true) -or !(Owned $root $true) -or $actorDirs.Count -ne $plannedRoles.Count -or
        $actorNames.Count -ne $plannedRoles.Count -or $receipts.Count -ne $plannedRoles.Count) { Hold 'CLOSEOUT_ACTOR_TEMP_ROSTER' }
    foreach($key in $plannedRoles) {
        $sub=$actorDirs[$key]
        if ($null -eq $sub -or !$sub.retired -or $sub.state -cne 'RETIRED' -or !$sub.observed -or $sub.count -ne 0 -or $sub.capped -or
            ![string]::Equals([IO.Path]::GetDirectoryName($sub.path),$parent,[StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetFileName($sub.path) -cne $sub.name -or (Sha ([Text.Encoding]::ASCII.GetBytes($sub.name))) -cne $sub.nameHash) {
            Hold 'CLOSEOUT_ACTOR_TEMP_ROSTER'
        }
        if (ExistsExact $sub.path) {
            $closeout.role=$key;$closeout.stage=$stage
            $retainedActor.name=$sub.name;$retainedActor.hash=$sub.nameHash
            # Verify only literal existence. A recreated pathname is not the directory retired during this role.
            Hold 'CLOSEOUT_ACTOR_TEMP_RECREATED'
        }
    }
}
function Capture([string]$role,[string]$image,[string[]]$arguments,[int]$deadline,[int]$cap) {
  $entry=NewActorTemp $role
  $actorTemp=$entry.path
  $s = [Diagnostics.ProcessStartInfo]::new($image)
  $s.WorkingDirectory=$root; $s.UseShellExecute=$false; $s.CreateNoWindow=$true
  $s.RedirectStandardInput=$true; $s.RedirectStandardOutput=$true; $s.RedirectStandardError=$true
  $s.Environment.Clear()
  $s.Environment['SystemRoot']=$win
  $s.Environment['WINDIR']=$win
  $s.Environment['PATH']="$bin;$win\System32;$win"
  $s.Environment['INCLUDE']=($inc -join ';')
  $s.Environment['LIB']=($lib -join ';')
  $s.Environment['VSLANG']='1033'
  $s.Environment['TEMP']=$actorTemp
  $s.Environment['TMP']=$actorTemp
  foreach ($x in $arguments) { $s.ArgumentList.Add($x) }
  $process=[Diagnostics.Process]::new(); $process.StartInfo=$s
  $out=[IO.MemoryStream]::new([byte[]]::new($cap),$true); $out.SetLength(0)
  $err=[IO.MemoryStream]::new([byte[]]::new($cap),$true); $err.SetLength(0)
  $started=$false; $returned=$false; $eof=$false; $stdin=$false; $code=$null; $at='start'
  $watch = [Diagnostics.Stopwatch]::StartNew()
  try {
    $execution.possibleActive=$true
    $started=$process.Start()
    if (!$started) { Hold 'START' }
    $at='stdio'; $process.StandardInput.Close(); $stdin=$true
    $o=$process.StandardOutput.BaseStream.CopyToAsync($out)
    $er=$process.StandardError.BaseStream.CopyToAsync($err)
    $at='wait'
    if (!$process.WaitForExit($deadline)) { Hold 'WAIT' }
    $returned=$true; $code=$process.ExitCode
    $at='eof'
    $remain=[Math]::Max(0,$deadline-[int]$watch.ElapsedMilliseconds)
    if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($o,$er),$remain) -or
        $watch.ElapsedMilliseconds -gt $deadline) { Hold 'EOF' }
    $eof=$true; $at='complete'; $execution.possibleActive=$false
  } catch {
    if ($started -and !$returned) {
      try {
        # A non-blocking read of only the identified owned Process state.
        if ($process.HasExited) { $returned=$true; $code=$process.ExitCode }
      } catch { $returned=$false }
    }
  } finally { $ob=$out.ToArray(); $eb=$err.ToArray(); $process.Dispose(); $out.Dispose(); $err.Dispose() }
  $codes=@([regex]::Matches([Text.Encoding]::ASCII.GetString($ob)+[Text.Encoding]::ASCII.GetString($eb),'\b(?:C|LNK|D)\d{4}\b') |
    ForEach-Object Value | Sort-Object -Unique | Select-Object -First 10)
  CompleteActorTemp $entry $started $returned $eof $stdin $code
  if ($entry.retired) {
      $retirement.actorDirsRetired++
      $retainedActor.name=$null;$retainedActor.hash=$null
  }
  $receipts.Add([pscustomobject]@{role=$role;started=$started;rootReturned=$returned;eof=$eof;stdinClosed=$stdin;
     step=$at;exit=$code;stdoutBytes=$ob.Length;stderrBytes=$eb.Length;stdoutSha=Sha $ob;stderrSha=Sha $eb;codes=$codes;
     tempPreEmpty=$true;tempPostObserved=$entry.observed;
     tempPostSampledCount=$entry.count;tempPostCapped=$entry.capped;tempRoleNameHash=$entry.nameHash;
     tempRetiredBeforeNextRole=$entry.retired;tempRetirementStatus=$entry.state})
  if (!$entry.retired) {
      $closeout.role=$role;$closeout.stage='immediately-after-role'
      $closeout.count=$entry.count;$closeout.capped=$entry.capped
  }
  if (!$eof -or !$returned -or !$started -or !$stdin) { Hold 'INDETERMINATE_PROCESS' }
  if ($code -ne 0) { Hold 'TOOL_EXIT' }
  if (!$entry.retired) { Hold $entry.state }
  [pscustomobject]@{stdout=$ob;stderr=$eb}
}

function Coff([string]$path) {
  $b=[IO.File]::ReadAllBytes($path)
  if ([BitConverter]::ToUInt16($b,0) -ne 0x8664 -or [BitConverter]::ToUInt16($b,2) -eq 0) {
    Hold 'COFF_NOT_X64'
  }
}

function PeCfg([string]$path) {
  $b = [IO.File]::ReadAllBytes($path)
  $p = [BitConverter]::ToInt32($b,60)
  if ([BitConverter]::ToUInt16($b,0) -ne 0x5a4d -or $p -lt 64 -or $p -gt $b.Length-24) { Hold 'PE_DOS' }
  if ([BitConverter]::ToUInt32($b,$p) -ne 0x4550 -or [BitConverter]::ToUInt16($b,$p+4) -ne 0x8664 -or
      ([BitConverter]::ToUInt16($b,$p+22) -band 0x2002) -ne 2) { Hold 'PE_COFF' }
  $n=[BitConverter]::ToUInt16($b,$p+6); $os=[BitConverter]::ToUInt16($b,$p+20); $o=$p+24
  if (!$n -or $n -gt 96 -or $os -lt 200 -or $os -gt $b.Length-$o -or
      $n*40 -gt $b.Length-$o-$os -or [BitConverter]::ToUInt16($b,$o) -ne 0x20b -or
      [BitConverter]::ToUInt16($b,$o+68) -ne 3 -or
      ([BitConverter]::ToUInt16($b,$o+70)-band 0x4140) -ne 0x4140) { Hold 'PE_OPTIONAL' }
  $nd=[BitConverter]::ToUInt32($b,$o+108)
  if ($nd -lt 11 -or $nd -gt [Math]::Floor(($os-112)/8)) { Hold 'PE_DIR_COUNT' }
  $rva=[BitConverter]::ToUInt32($b,$o+192); $len=[BitConverter]::ToUInt32($b,$o+196)
  if (!$rva -or $len -lt 148) { Hold 'PE_LOAD_CONFIG' }
  function MapRange([uint64]$rv,[uint64]$need) {
    $located = $null
    for ($i=0; $i -lt $n; ++$i) {
      $p0=$o+$os+40*$i
      $va=[uint64][BitConverter]::ToUInt32($b,$p0+12)
      $size=[uint64][BitConverter]::ToUInt32($b,$p0+16)
      $off=[uint64][BitConverter]::ToUInt32($b,$p0+20)
      if ($rv -lt $va -or $rv-$va -gt $size -or $need -gt $size-($rv-$va)) { continue }
      if ($off -gt [uint64]$b.Length -or $size -gt [uint64]$b.Length-$off -or $null -ne $located) { Hold 'PE_SECTION_MAP' }
      $located=[int]($off+$rv-$va)
    }
    if ($null -eq $located) { Hold 'PE_RVA' }
    return $located
  }
  $cfg=MapRange $rva 148
  $reported=[BitConverter]::ToUInt32($b,$cfg)
  if ($reported -lt 148 -or $reported -gt $len) { Hold 'PE_CFG_SIZE' }
  $guard=[BitConverter]::ToUInt32($b,$cfg+144)
  $table=[BitConverter]::ToUInt64($b,$cfg+128)
  $count=[BitConverter]::ToUInt64($b,$cfg+136)
  $base=[BitConverter]::ToUInt64($b,$o+24)
  $step=4+($guard -shr 28)
  if (($guard -band 0x500) -ne 0x500 -or !$table -or $table -lt $base -or
      !$count -or $count -gt [Math]::Floor($b.Length/$step)) { Hold 'PE_CFG_FIELDS' }
  [void](MapRange ($table-$base) ($count*$step))
  [pscustomobject]@{amd64=$true;console=$true;aslr=$true;nx=$true;cfgInstrumented=$true;fidTablePresent=$true}
}


function Owned([string]$path,[bool]$dir) {
    if (!(Ordinary $path)) { return $false }
    $isDir=([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::Directory) -ne 0
    ($isDir -eq $dir) -and ((Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Equals($sid))
}
function CheckInstalledAcl([string]$path,[int]$writeMask) {
    $acl=Get-Acl -LiteralPath $path
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -cnotin $trustedInstallOwners) { Hold 'PROTECTED_TOOL_OWNER' }
    $sd=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if ($null -eq $sd.DiscretionaryAcl -or
        ($sd.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) -eq 0) { Hold 'PROTECTED_TOOL_DACL' }
    foreach($ace in $sd.DiscretionaryAcl) {
        if (($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
        if ($ace -isnot [Security.AccessControl.QualifiedAce]) { Hold 'PROTECTED_TOOL_DACL' }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and
            ($ace.AccessMask -band $writeMask) -ne 0 -and
            $ace.SecurityIdentifier.Value -cnotin $trustedInstallOwners) { Hold 'PROTECTED_TOOL_DACL' }
    }
}
function RequireInstalledPath([string]$path,[bool]$dir) {
    # Conservative access check, not an ACL change or complete dependency census.
    if (!(Ordinary $path)) { Hold 'PROTECTED_TOOL_PATH' }
    $full=[IO.Path]::GetFullPath($path)
    $flag=([IO.File]::GetAttributes($full) -band [IO.FileAttributes]::Directory) -ne 0
    if ($flag -ne $dir) { Hold 'PROTECTED_TOOL_PATH' }
    $drive=[IO.Path]::GetPathRoot($full)
    # A standard volume root may allow adding a new child, not unrelated
    # replacement/removal of the existing installed tree.
    CheckInstalledAcl $drive 0x500d0150
    $at=$drive
    foreach($part in $full.Substring($drive.Length).Split([char]92,[StringSplitOptions]::RemoveEmptyEntries)) {
        $at=Join-Path $at $part
        CheckInstalledAcl $at 0x500d0156
    }
}
function ExistsExact([string]$path) {
    try { [void][IO.File]::GetAttributes($path);return $true }
    catch [IO.FileNotFoundException] { return $false }
    catch [IO.DirectoryNotFoundException] { return $false }
}
function ReadPlannedSource([string]$name,[int]$bytes,[string]$digest) {
    $path=Join-Path $PSScriptRoot $name
    if (!(Ordinary $path) -or ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::Directory) -ne 0) {
        Hold 'SOURCE_ROLE'
    }
    $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        # Git may expand LF to CRLF in a Windows checkout. Accept only the
        # exact LF bytes or their uniform CRLF representation, not a resave.
        if ($f.Length -lt $bytes -or $f.Length -gt (2*$bytes)) { Hold 'SOURCE_BYTES' }
        $b=[byte[]]::new([int]$f.Length)
        $at=0
        while($at -lt $b.Length) {
            $read=$f.Read($b,$at,$b.Length-$at)
            if ($read -eq 0) { Hold 'SOURCE_BYTES' }
            $at+=$read
        }
        if ($f.ReadByte() -ne -1) { Hold 'SOURCE_BYTES' }
        $utf8=[Text.UTF8Encoding]::new($false,$true)
        $data=$utf8.GetString($b)
        $lf=[string][char]10;$crlf=[string][char]13+$lf
        if ($data -match '\r(?!\n)' -or ($data.Contains($crlf) -and $data -match '(?<!\r)\n')) { Hold 'SOURCE_EOL' }
        $canonical=$utf8.GetBytes($data.Replace($crlf,$lf))
        if ($canonical.Length -ne $bytes -or (Sha $canonical) -cne $digest) { Hold 'SOURCE_BYTES' }
        return ,$canonical
    } finally { $f.Dispose() }
}
function CreateExact([string]$path,[byte[]]$bytes) {
    $f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.Write($bytes,0,$bytes.Length);$f.Flush($true) }
    finally { $f.Dispose() }
}
function HeldFile([string]$path,[int]$min,[int]$max) {
    if (!(Owned $path $false)) { Hold 'OWNED_FILE' }
    $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    if ($f.Length -lt $min -or $f.Length -gt $max) { $f.Dispose();Hold 'OWNED_EXTENT' }
    return $f
}
function RecordFile([string]$name,[int]$min,[int]$max) {
    $f=HeldFile (Join-Path $root $name) $min $max
    $holds.Add($f)
    $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($f)).ToLowerInvariant()
    $roster.Add($name,@($f.Length,$digest))
}
function TestManifest([string]$path) {
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null;$settings.MaxCharactersInDocument=8192
    $read=[Xml.XmlReader]::Create($path,$settings)
    try {
        $d=[Xml.XmlDocument]::new();$d.XmlResolver=$null;$d.Load($read)
        $entry=$d.SelectNodes("//*[local-name()='requestedExecutionLevel' and namespace-uri()='urn:schemas-microsoft-com:asm.v3']")
        if ($entry.Count -ne 1 -or $entry[0].GetAttribute('level') -cne 'asInvoker' -or
            $entry[0].GetAttribute('uiAccess') -cne 'false') { Hold 'MANIFEST_ROLE' }
    } finally { $read.Dispose() }
}
function ReadRuntimeEvidence([string]$path) {
    $data=[IO.File]::ReadAllText($path)
    $row=@([regex]::Matches($data,'(?im)^\s*[0-9a-f]{4}:[0-9a-f]{8,16}\s+\S+\s+[0-9a-f]{8,16}\s+(?:[fi]\s+){0,2}(libcmt|libucrt)(?:\.lib)?(?:\:[^()\r\n]+\.obj|\([^()\r\n]+\.obj\))\s*$') |
        ForEach-Object {$_.Groups[1].Value.ToLowerInvariant()})
    if ($row -cnotcontains 'libcmt' -or $row -cnotcontains 'libucrt') { Hold 'CRT_SELECTED_MAP_EVIDENCE' }
}

$sources=[ordered]@{
  'adaptive_page.hpp'=@(12501,'66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8')
  'adaptive_page_contract.cpp'=@(6146,'c12b30347086667cb6dd4eebdeffba3ebae98a5684bf3c4eb58397ac5831400d')
  'link_peer.cpp'=@(354,'95ca9ee5c83db232ed96448e5bdc13bffd55463e0880a2caa8a2b43e760181c8')
  'owned_adaptive_page.hpp'=@(122892,'5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd')
  'owned_adaptive_page_contract.cpp'=@(73677,'213c8076e59fcbd07f765c466dbfc5f3ffec0df27d6cc3a591cefda689bb5c45')
  'owned_adaptive_anchor_pool_contract.cpp'=@(23299,'6a03f2a5dc062558e0257a3d24ae24b484b14a244147d2431f2ecdfb811cb50a')
  'owned_adaptive_buffer.hpp'=@(13051,'5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b')
  'owned_adaptive_buffer_contract.cpp'=@(9029,'daf375eff1d41d7ec796e9a675f2b03a36335aed279d5079cce3f3f01cbbb80d')
  'tier_fixture.cpp'=@(11531,'e4d192986f9073313f96d9e5294a8eb0aca62c0734b7cabf89ef63a5e1a686d0')
}
$cases=@(
    @{name='adaptive_page_contract';input=@('adaptive_page_contract','link_peer');
      ownHeaders=@('adaptive_page.hpp');outLength=53;outSha='c124fbe10e26908e36c74bb43de0f3fe014c1fa46e6b5264ed2c7c947c0bb775'},
    @{name='owned_adaptive_page_contract';input=@('owned_adaptive_page_contract','owned_adaptive_anchor_pool_contract','owned_adaptive_buffer_contract');
      ownHeaders=@('adaptive_page.hpp','owned_adaptive_page.hpp');outLength=524;
      outSha='35803491f3df4a4b55c7dcb02711995a10fc577ae8796a1246371e88b33deb65'},
    @{name='tier_fixture';input=@('tier_fixture');ownHeaders=@('adaptive_page.hpp','tier_fixture_owner.hpp');outLength=93;
      outSha='41561c140b6d33ec5e98400ef2ad79cf2992462265e570d30175722abc04c9a4'}
)
$receipts=[Collections.Generic.List[object]]::new()
$actors=[Collections.Generic.List[object]]::new()
$results=[Collections.Generic.List[object]]::new()
$holds=[Collections.Generic.List[IDisposable]]::new()
$roster=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$execution=[pscustomobject]@{possibleActive=$false}
$plannedRoles=@('adaptive_page_contract-compile','link_peer-compile','adaptive_page_contract-link',
    'adaptive_page_contract-run','owned_adaptive_page_contract-compile','owned_adaptive_anchor_pool_contract-compile','owned_adaptive_buffer_contract-compile','owned_adaptive_page_contract-link',
    'owned_adaptive_page_contract-run','tier_fixture-compile','tier_fixture-link','tier_fixture-run')
$actorDirs=[Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
$actorNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$retirement=[pscustomobject]@{actorDirsRetired=0}
$retainedActor=[pscustomobject]@{name=$null;hash=$null}
$closeout=[pscustomobject]@{role=$null;stage=$null;count=$null;capped=$null}
$phase='preflight';$reason='NOT_RUN';$nativePassed=$false;$retired=$false;$exit=1
$root=$null;$scopeName=$null;$removed=0
try {
    if (!$IsWindows -or $PSVersionTable.PSVersion.Major -lt 7 -or
        [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne [Runtime.InteropServices.Architecture]::X64 -or
        [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) {
        Hold 'WINDOWS_X64_REQUIRED'
    }
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $sid=$id.User
        if ([Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            Hold 'STANDARD_USER_REQUIRED'
        }
    } finally { $id.Dispose() }
    if ($env:VSCMD_ARG_TGT_ARCH -cne 'x64' -or [string]::IsNullOrWhiteSpace($env:VCToolsInstallDir) -or
        [string]::IsNullOrWhiteSpace($env:WindowsSdkDir) -or [string]::IsNullOrWhiteSpace($env:WindowsSDKVersion)) {
        Hold 'NATIVE_TOOLS_X64_REQUIRED'
    }
    foreach($flag in 'CL','_CL_','LINK','_LINK_') {
        if (![string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($flag))) { Hold 'INJECTED_TOOL_FLAGS' }
    }
    $sdk=$env:WindowsSDKVersion.TrimEnd([char]92,[char]47)
    if ($sdk -cnotmatch '^10\.0\.\d{4,5}\.\d+$' -or
        ![IO.Path]::IsPathFullyQualified($env:VCToolsInstallDir) -or ![IO.Path]::IsPathFullyQualified($env:WindowsSdkDir)) {
        Hold 'NATIVE_TOOLS_X64_REQUIRED'
    }
    $vc=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($env:VCToolsInstallDir))
    $kits=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($env:WindowsSdkDir))
    $pf=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    $pfx=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
    $vsBase=(Join-Path $pf 'Microsoft Visual Studio')+'\'
    $kitBase=Join-Path $pfx 'Windows Kits\10'
    if (!$vc.StartsWith($vsBase,[StringComparison]::OrdinalIgnoreCase) -or
        $vc.Substring($vsBase.Length) -cnotmatch '^[A-Za-z0-9._-]+\\(?:Community|Professional|Enterprise|BuildTools|Preview)\\VC\\Tools\\MSVC\\14\.\d{2}\.\d+$' -or
        ![string]::Equals($kits,$kitBase,[StringComparison]::OrdinalIgnoreCase)) { Hold 'STANDARD_INSTALL_ROOTS' }
    $installer=[Security.Principal.NTAccount]::new('NT SERVICE','TrustedInstaller')
    $trustedInstallOwners=@('S-1-5-18','S-1-5-32-544',$installer.Translate([Security.Principal.SecurityIdentifier]).Value)
    $bin=Join-Path $vc 'bin\Hostx64\x64'
    $win=[Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    $inc=@((Join-Path $vc 'include'))+@('ucrt','shared','um' | ForEach-Object {Join-Path $kits "Include\$sdk\$_"})
    $lib=@((Join-Path $vc 'lib\x64'))+@('ucrt','um' | ForEach-Object {Join-Path $kits "Lib\$sdk\$_\x64"})
    $k32=Join-Path $lib[2] 'kernel32.lib'
    foreach($d in @($bin,$win,(Join-Path $win 'System32'))+$inc+$lib) { RequireInstalledPath $d $true }
    $nearby=@([IO.Directory]::EnumerateFileSystemEntries($bin)|Select-Object -First 513)
    if ($nearby.Count -gt 512) { Hold 'PROTECTED_ROLE_CAP' }
    foreach($path in $nearby) {
        if ([IO.Path]::GetExtension($path) -in '.dll','.exe') { RequireInstalledPath $path $false }
    }
    foreach($header in 'algorithm','array','bit','cstddef','cstdint','cstdio','cstring','functional','limits','new','span','stdexcept','utility','vector'){
        RequireInstalledPath (Join-Path $inc[0] $header) $false
    }
    $caps=[ordered]@{'cl.exe'=16777216;'link.exe'=33554432;'c1xx.dll'=67108864;'c2.dll'=134217728}
    foreach($name in $caps.Keys) {
        $at=Join-Path $bin $name
        if (!(Ordinary $at) -or ([IO.File]::GetAttributes($at) -band [IO.FileAttributes]::Directory) -ne 0) { Hold 'ACTOR_ROLE' }
        $f=[IO.File]::Open($at,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$holds.Add($f)
        if ($f.Length -lt 1 -or $f.Length -gt $caps[$name]) { Hold 'ACTOR_ROLE' }
        $h=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($f)).ToLowerInvariant()
        $s=Get-AuthenticodeSignature -LiteralPath $at
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'Microsoft') { Hold 'ACTOR_ROLE' }
        $actors.Add([pscustomobject]@{leaf=$name;sha=$h})
    }
    RequireInstalledPath $k32 $false
    $holds.Add([IO.File]::Open($k32,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
    $cl=Join-Path $bin 'cl.exe';$link=Join-Path $bin 'link.exe'

    $phase='stage'
    if (![IO.Path]::IsPathFullyQualified($ScratchRoot)) { Hold 'SCRATCH_ROOT' }
    $parent=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($ScratchRoot))
    $ordinaryTemp=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
    if (![string]::Equals($parent,$ordinaryTemp,[StringComparison]::OrdinalIgnoreCase) -or !(Owned $parent $true)) { Hold 'SCRATCH_ROOT' }
    if ($null -eq ([IO.Directory]).GetMethod('CreateTempSubdirectory',[type[]]@([string]))) { Hold 'TEMP_FACTORY_REQUIRED' }
    $fresh=[IO.Directory]::CreateTempSubdirectory('flitzram-adaptive-')
    $root=$fresh.FullName
    if (![string]::Equals([IO.Path]::GetDirectoryName($root),$parent,[StringComparison]::OrdinalIgnoreCase) -or
        !(Owned $root $true) -or $null -ne ([IO.Directory]::EnumerateFileSystemEntries($root)|Select-Object -First 1)) { Hold 'SCRATCH_SCOPE' }
    $scopeName=$fresh.Name
    $nonce=[Guid]::NewGuid().ToString('N')
    $marker='.flitzram-owner'
    CreateExact (Join-Path $root $marker) ([Text.Encoding]::ASCII.GetBytes($nonce))
    RecordFile $marker 32 32
    $ownerCanonical=$null
    foreach($name in $sources.Keys) {
        $bytes=ReadPlannedSource $name $sources[$name][0] $sources[$name][1]
        if ($name -ceq 'owned_adaptive_page.hpp') { $ownerCanonical=[byte[]]$bytes }
        CreateExact (Join-Path $root $name) $bytes
        RecordFile $name $sources[$name][0] $sources[$name][0]
        if ($roster[$name][1] -cne $sources[$name][1]) { Hold 'SOURCE_BYTES' }
    }
    if ($null -eq $ownerCanonical) { Hold 'FIXTURE_OWNER_SOURCE' }
    $needle="class OwnedAdaptivePage final {"+[char]10+"    // The separate pool checks every live record region before writing any"+[char]10+"    // caller scratch or restore destination. No record view is exposed."+[char]10+"    friend class AdaptivePagePool;"+[char]10+"    friend class AnchoredAdaptivePagePair;"+[char]10+"    friend class AnchoredAdaptivePagePool;"+[char]10+"    std::vector<Octet> record_;"
    $onlyFriend="    friend struct PrivateTierFixtureAccess; // Only in the separately admitted single-TU witness copy."+[char]10
    $canonical=[Text.UTF8Encoding]::new($false,$true).GetString($ownerCanonical)
    $at=$canonical.IndexOf($needle,[StringComparison]::Ordinal)
    if ($at -lt 0 -or $canonical.LastIndexOf($needle,[StringComparison]::Ordinal) -ne $at) { Hold 'FIXTURE_OWNER_SOURCE' }
    $addAt=$at+"class OwnedAdaptivePage final {".Length+1
    $fixtureBytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($canonical.Insert($addAt,$onlyFriend))
    $fixtureExtent=122995
    $fixturePin='3f7080adf9eb4f07fb4bad5956df2620e096cc6d9132629276db0a5b6b93756b'
    if ($fixtureBytes.Length -ne $fixtureExtent -or (Sha $fixtureBytes) -cne $fixturePin) { Hold 'FIXTURE_OWNER_SOURCE' }
    $fixtureHeader='tier_fixture_owner.hpp'
    CreateExact (Join-Path $root $fixtureHeader) $fixtureBytes
    RecordFile $fixtureHeader $fixtureExtent $fixtureExtent
    if ($roster[$fixtureHeader][1] -cne $fixturePin) { Hold 'FIXTURE_OWNER_SOURCE' }

    foreach($c in $cases) {
        $objs=@()
        foreach($stem in $c.input) {
            $phase="$stem-compile"
            $obj="$stem.obj";$o=Join-Path $root $obj;$src=Join-Path $root "$stem.cpp"
            $who=Capture $phase $cl @('/nologo','/std:c++20','/permissive-','/W4','/WX','/EHsc','/MT','/O2','/utf-8','/guard:cf','/showIncludes','/c',"/Fo$o",$src) 45000 65536
            $trace=[Text.Encoding]::ASCII.GetString($who.stdout)+[Text.Encoding]::ASCII.GetString($who.stderr)
            $seen=@([regex]::Matches($trace,'(?m)^\s*Note: including file:\s*(.+?)[\r\n]*$')|ForEach-Object {$_.Groups[1].Value.Trim()})
            $local=@($c.ownHeaders | ForEach-Object {Join-Path $root $_})
            if ($stem -ceq 'owned_adaptive_buffer_contract') { $local+=@(Join-Path $root 'owned_adaptive_buffer.hpp') }
            foreach($known in $local){if ($seen -inotcontains $known) { Hold 'PRIVATE_INCLUDE' }}
            foreach($line in $seen) {
                $path=[IO.Path]::GetFullPath($line)
                if ($path -iin $local) { continue }
                if (!@($inc|Where-Object {$path.StartsWith($_+'\',[StringComparison]::OrdinalIgnoreCase)}).Count) { Hold 'INCLUDE_ROLE' }
            }
            RecordFile $obj 32 4194304
            Coff $o
            $objs+=@($o)
        }
        $name=$c.name
        $phase="$name-link"
        $pe=Join-Path $root "$name.exe";$map=Join-Path $root "$name.map";$manifest=Join-Path $root "$name.exe.manifest"
        [void](Capture $phase $link (@('/nologo','/INCREMENTAL:NO','/MACHINE:X64','/SUBSYSTEM:CONSOLE',
            '/GUARD:CF','/DYNAMICBASE','/NXCOMPAT','/MANIFEST',"/MANIFESTFILE:$manifest","/MAP:$map","/OUT:$pe")+$objs+@($k32)) 25000 65536)
        RecordFile "$name.exe" 256 4194304
        RecordFile "$name.map" 32 4194304
        RecordFile "$name.exe.manifest" 32 8192
        $phase="$name-image"
        $cfg=PeCfg $pe
        TestManifest $manifest
        ReadRuntimeEvidence $map
        $phase="$name-run"
        $actual=Capture $phase $pe @() 20000 2048
        if ($actual.stderr.Length -ne 0 -or $actual.stdout.Length -ne $c.outLength -or (Sha $actual.stdout) -cne $c.outSha) {
            Hold 'EXACT_FIXTURE_STDOUT'
        }
        $results.Add([pscustomobject]@{name=$name;stdoutBytes=$actual.stdout.Length;stdoutSha=$c.outSha;cfg=$cfg})
    }
    if ($execution.possibleActive) { Hold 'INDETERMINATE_PROCESS' }
    $nativePassed=$true;$reason='NATIVE_PASS';$exit=0
} catch {
    $reason=$_.Exception.Message
    if ($reason -cnotmatch '^[A-Z_]{3,48}$') { $reason='EXACT_LANE_EXCEPTION' }
} finally {
    foreach($f in $holds) { $f.Dispose() }
}

# Success-only retirement: preserve the first outcome, never guess about an
# extra entry. Native pass and verified owned retirement are separate fields.
if ($nativePassed -and !$execution.possibleActive) {
    try {
        $phase='retiring-owned-literal'
        RequireNoActorTemps 'before-any-delete'
        if ($retirement.actorDirsRetired -ne $plannedRoles.Count) { Hold 'CLOSEOUT_ACTOR_TEMP_ROSTER' }
        $present=@([IO.Directory]::EnumerateFileSystemEntries($root)|Select-Object -First 27)
        $names=@($roster.Keys)
        if ($roster.Count -ne 26 -or $present.Count -ne 26 -or
            @($present|Where-Object {[IO.Path]::GetFileName($_) -cnotin $names}).Count -ne 0) {
            Hold 'CLOSEOUT_ROSTER'
        }
        function VerifyKnown([string]$item) {
            $path=Join-Path $root $item
            $size=$roster[$item][0];$expected=$roster[$item][1]
            $f=HeldFile $path $size $size
            try {
                if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($f)).ToLowerInvariant() -cne $expected) {
                    Hold 'CLOSEOUT_BYTES'
                }
            } finally { $f.Dispose() }
        }
        foreach($item in $roster.Keys) { VerifyKnown $item }
        foreach($item in $roster.Keys) {
            if ($item -ceq $marker) { continue }
            VerifyKnown $item
            $at=Join-Path $root $item
            [IO.File]::Delete($at)
            if (ExistsExact $at) { Hold 'CLOSEOUT_READBACK' }
            ++$removed
        }
        RequireNoActorTemps 'before-marker-delete'
        VerifyKnown $marker
        [IO.File]::Delete((Join-Path $root $marker))
        if (ExistsExact (Join-Path $root $marker)) { Hold 'CLOSEOUT_READBACK' }
        ++$removed
        [IO.Directory]::Delete($root,$false)
        if (ExistsExact $root) { Hold 'CLOSEOUT_READBACK' }
        $retired=$true;$phase='absent';$reason='PASS'
    } catch {
        $exit=1;$reason=$_.Exception.Message
        if ($reason -cnotmatch '^[A-Z_]{3,48}$') { $reason='EXACT_CLOSEOUT_EXCEPTION' }
    }
}
[pscustomobject]@{lane='experimental-adaptive-page';phase=$phase;status=$reason;terminalExit=$exit;
    possibleActive=$execution.possibleActive;nativePassed=$nativePassed;ownedScopeAbsent=$retired;ownedFilesRetired=$removed;
    ownedActorTempDirectoriesRetired=$retirement.actorDirsRetired;
    closeoutKnownRole=$closeout.role;closeoutCheck=$closeout.stage;closeoutCount=$closeout.count;closeoutCapped=$closeout.capped;
    retainedActorTempScopeName=$retainedActor.name;retainedActorTempScopeNameSha=$retainedActor.hash;
    retainedScopeName=$(if (!$retired) { $scopeName } else { $null });actors=$actors.ToArray();
    steps=$receipts.ToArray();fixtures=$results.ToArray()} | ConvertTo-Json -Compress -Depth 7
exit $exit
