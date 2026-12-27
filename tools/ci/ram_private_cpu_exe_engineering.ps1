# Original direct private CPU engineering compile/link; no target execution.
# Exact held source and stock; post-observed stock headers are not pre-held proof.
# Shared prior RAM/FS P2 custody and direct retirement logic provenance preserved.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:utf8=[Text.UTF8Encoding]::new($false,$true)
$script:authority='ADMITTED_ENGINEERING_ONLY'
$script:expectedParent='e7c43fa43eabf592e723bff4aaf2f7e4ecac86bf0bb71a616d4ef271d2548a1e'
$script:graphHead='c5fffb0da75a23c76f5811ce8c8474c7cee2e04266f86558552a48f92953f0db'

function Require([bool]$good,[string]$reason){if(-not $good){throw $reason}}
function Sha([byte[]]$bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()}
function Path-Mark([string]$path,[bool]$directory){
    $f=Get-Item -LiteralPath $path -ErrorAction Stop
    Require ($f.PSIsContainer -eq $directory -and ([long]$f.Attributes -band 0x455640L) -eq 0) 'PATH_CLASS'
    Require ([string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'PATH_NAME'
    if($directory){return [pscustomobject]@{bytes=0L;created=$f.CreationTimeUtc.Ticks;write=0L;attrs=[long]$f.Attributes}}
    [pscustomobject]@{bytes=[long]$f.Length;created=$f.CreationTimeUtc.Ticks;write=$f.LastWriteTimeUtc.Ticks;attrs=[long]$f.Attributes}
}
function Same-Mark($a,$b){
    $a.bytes-eq$b.bytes -and $a.created-eq$b.created -and $a.write-eq$b.write -and $a.attrs-eq$b.attrs
}
function Dir-Chain([string]$path){
    $p=[IO.Path]::GetFullPath($path)
    Require ($p.Length -le 240 -and $p -cmatch '\A[A-Za-z]:\\' -and [string]::Equals($p,$path,[StringComparison]::OrdinalIgnoreCase)) 'DIRECTORY_PATH'
    $all=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt 32;$i++){
        $all.Add([pscustomobject]@{path=$p;mark=(Path-Mark $p $true)})
        $parent=[IO.Directory]::GetParent($p)
        if($null-eq$parent){return ,$all.ToArray()}
        $p=$parent.FullName
    }
    throw 'DIRECTORY_CAP'
}
function Repeat-Chains($chains){
    foreach($r in $chains){Require (Same-Mark $r.mark (Path-Mark $r.path $true)) 'DIRECTORY_REPEAT'}
}


# Fresh exact fixed source/stock and post-observed header custody.
# Original shared held-reader structure preserves prior RAM/FS provenance.
function Digest-Input($r){
    $s=$r.stream;$n=$r.mark.bytes
    Require ($null-ne$s -and $n-gt0 -and $n-le$r.cap -and $s.Length-eq$n -and
             (Same-Mark $r.mark (Path-Mark $r.path $false))) 'INPUT_HELD_GEOMETRY'
    Require ($script:hashes-lt1082 -and $script:hashBytes-le(411120250L-$n)) 'INPUT_HASH_CAP'
    $script:hashes++;$script:hashBytes+=$n
    $s.Position=0;$buf=[byte[]]::new(65536)
    $strong=$null;$native=$null;$script:auxClosed=$false
    $nativeRequired=$r.native-cne''
    try{
        $strong=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        if($nativeRequired){
            Require ($script:nativeHashes-lt20) 'NATIVE_HASH_CAP'
            $script:nativeHashes++
            $native=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
            $native.AppendData($script:utf8.GetBytes('blob '+$n.ToString([Globalization.CultureInfo]::InvariantCulture)+[string][char]0))
        }
        $left=$n
        while($left-gt0){
            $take=[int][Math]::Min($left,$buf.Length)
            $s.ReadExactly($buf,0,$take);$strong.AppendData($buf,0,$take)
            if($nativeRequired){$native.AppendData($buf,0,$take)}
            $left-=$take
        }
        Require ($s.ReadByte()-eq -1 -and $s.Length-eq$n) 'INPUT_HELD_EOF'
        $sha=[Convert]::ToHexString($strong.GetHashAndReset()).ToLowerInvariant()
        $git=if($nativeRequired){[Convert]::ToHexString($native.GetHashAndReset()).ToLowerInvariant()}else{''}
    }finally{
        $clear=$false;$strongClosed=$false;$nativeClosed=-not$nativeRequired
        try{[Array]::Clear($buf,0,$buf.Length);$clear=$true}catch{}
        try{if($null-ne$strong){$strong.Dispose();$strongClosed=$true}}catch{}
        try{if($null-ne$native){$native.Dispose();$nativeClosed=$true}}catch{}
        if($clear -and $strongClosed -and $nativeClosed){$script:auxClosed=$true}
    }
    Require ($script:auxClosed -and (Same-Mark $r.mark (Path-Mark $r.path $false))) 'INPUT_HASH_RETIRE'
    [pscustomobject]@{sha=$sha;native=$git}
}
function Open-Input([string]$name,[string]$path,[long]$cap,[long]$expectedBytes,[string]$expectedSha,
    [string]$expectedNative,[string]$classification,$role){
    Require ($script:held.Count-lt541 -and $cap-gt0 -and $cap-le33554432L -and
             $script:paths.Add($path)) 'INPUT_ROLE_CAP'
    $known=$expectedBytes-gt0
    Require (($known -and $expectedSha-cmatch'\A[a-f0-9]{64}\z') -or
             (-not $known -and $classification-ceq'POST_OBSERVED_HEADER' -and
                  $expectedBytes-eq0 -and $expectedSha-ceq'' -and $expectedNative-ceq'')) 'INPUT_ROLE_SHAPE'
    Require (($classification-ceq'FIRST_PARTY_SOURCE_EXACT' -and $expectedNative-cmatch'\A[a-f0-9]{64}\z') -or
             ($classification-cne'FIRST_PARTY_SOURCE_EXACT' -and $expectedNative-ceq'')) 'INPUT_NATIVE_ROLE'
    $mark=Path-Mark $path $false
    Require ($mark.bytes-gt0 -and $mark.bytes-le$cap -and (-not $known -or $mark.bytes-eq$expectedBytes)) 'INPUT_ROLE_EXTENT'
    Require ($script:firstBytes-le(205560125L-$mark.bytes)) 'INPUT_AGGREGATE'
    if($classification-ceq'POST_OBSERVED_HEADER'){
        Require ($script:headerBytes-le(134217728L-$mark.bytes) -and $script:headerCount-lt512) 'HEADER_AGGREGATE'
        $script:headerBytes+=$mark.bytes;$script:headerCount++
    }
    $script:firstBytes+=$mark.bytes
    $r=[pscustomobject]@{name=$name;path=$path;mark=$mark;cap=$cap;stream=$null;sha='';native=$expectedNative;
        classification=$classification;role=$role}
    $script:held.Add($r);$script:owned.Add($r);$script:openKnown=$false
    $r.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $script:openKnown=$true
    $d=Digest-Input $r
    Require ($d-is[pscustomobject] -and (-not$known -or $d.sha-ceq$expectedSha) -and $d.native-ceq$expectedNative) 'INPUT_PIN'
    $r.sha=$d.sha
    return $r
}
function Repeat-Inputs {
    foreach($r in $script:held){
        $d=Digest-Input $r
        Require ($d-is[pscustomobject] -and $d.sha-ceq$r.sha -and $d.native-ceq$r.native) 'INPUT_REPEAT'
    }
}
function Source-Path([string]$root,[string]$relative){
    Require ($relative.Length-ge1 -and $relative.Length-le160 -and $relative-cmatch'\A[A-Za-z0-9_][A-Za-z0-9_./-]*\z') 'SOURCE_RELATIVE'
    foreach($p in $relative.Split('/')){
        Require ($p-cmatch'\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z' -and -not$p.EndsWith('.')) 'SOURCE_SEGMENT'
    }
    $candidate=$root+'\'+$relative.Replace('/','\')
    Require ($candidate.Length-le240 -and
             [string]::Equals([IO.Path]::GetFullPath($candidate),$candidate,[StringComparison]::OrdinalIgnoreCase)) 'SOURCE_CANONICAL'
    return $candidate
}

function Invoke-Fixed([string]$exe,[string[]]$arguments,[string]$cwd,[hashtable]$variables,[int]$milliseconds,[int]$limit){
    Require (-not $script:unknownDirect -and $script:directCount -lt 4 -and $milliseconds -eq 120000 -and $limit-in@(2097152,8388608) -and $script:buildWatch.ElapsedMilliseconds-lt600000) 'DIRECT_SCOPE'
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$exe;$start.WorkingDirectory=$cwd;$start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true;$start.CreateNoWindow=$true
    $start.Environment.Clear()
    foreach($k in $variables.Keys){$start.Environment[$k]=[string]$variables[$k]}
    foreach($arg in $arguments){$start.ArgumentList.Add($arg)}
    $p=[Diagnostics.Process]::new();$p.StartInfo=$start
    $script:unknownDirect=$true;$script:directCount++
    $watch=[Diagnostics.Stopwatch]::StartNew()
    Require ($p.Start()) 'DIRECT_START'
    $out=[byte[]]::new($limit+1);$err=[byte[]]::new($limit+1)
    $states=@(
      [pscustomobject]@{stream=$p.StandardOutput.BaseStream;buffer=$out;limit=$limit;used=0;eof=$false;task=$null},
      [pscustomobject]@{stream=$p.StandardError.BaseStream;buffer=$err;limit=$limit;used=0;eof=$false;task=$null}
    )
    foreach($s in $states){
        Require ($s.buffer.Length-eq($s.limit+1) -and $s.limit-eq$limit) 'DIRECT_BUFFER_GEOMETRY'
        $s.task=$s.stream.ReadAsync($s.buffer,0,$s.buffer.Length)
    }
    while($true){
        foreach($s in $states){
            if($s.eof -or -not $s.task.IsCompleted){continue}
            $n=[int]$s.task.GetAwaiter().GetResult()
            Require ($n -ge 0 -and $n -le $s.buffer.Length-$s.used) 'DIRECT_READ'
            if($n -eq 0){$s.eof=$true;continue}
            $s.used+=$n
            Require ($s.used-le$s.limit) 'DIRECT_OUTPUT_CAP'
            $next=$s.buffer.Length-$s.used
            Require ($next-gt0) 'DIRECT_POSITIVE_READ'
            $s.task=$s.stream.ReadAsync($s.buffer,$s.used,$next)
        }
        if($states[0].eof -and $states[1].eof -and $p.HasExited){break}
        Require ($watch.ElapsedMilliseconds -lt $milliseconds -and $script:buildWatch.ElapsedMilliseconds-lt600000) 'DIRECT_DEADLINE'
        [Threading.Thread]::Sleep(10)
    }
    # Measured R5: HasExited and dual EOF can precede the process-handle signal.
    # Preserve the first zero-wait observation; at most one bounded natural wait
    # only if it is false, with unchanged local and aggregate deadlines.
    $localMs=$watch.ElapsedMilliseconds;$localGood=$localMs -lt $milliseconds
    $globalMs=-1L;$globalGood=$false;$wait0Called=$false;$wait0Good=$false
    $waitBound=0;$waitCalled=$false;$waitGood=$false
    $preWaitLocal=-1L;$preWaitGlobal=-1L;$postLocal=-1L;$postGlobal=-1L
    if($localGood){
        $globalMs=$script:buildWatch.ElapsedMilliseconds;$globalGood=$globalMs-lt600000
        if($globalGood){
            $wait0Called=$true;$wait0Good=$p.WaitForExit(0);$waitGood=$wait0Good
            if(-not $wait0Good){
                $preWaitLocal=$watch.ElapsedMilliseconds;$preWaitGlobal=$script:buildWatch.ElapsedMilliseconds
                $remaining=[Math]::Min([long]$milliseconds-$preWaitLocal,600000L-$preWaitGlobal)
                $bounded=[Math]::Min(250L,$remaining-1L)
                if($bounded-gt0){
                    $waitBound=[int]$bounded;$waitCalled=$true;$waitGood=$p.WaitForExit($waitBound)
                }
            }
        }
    }
    $postLocal=$watch.ElapsedMilliseconds;$postGlobal=$script:buildWatch.ElapsedMilliseconds
    $postGood=$postLocal-lt$milliseconds -and $postGlobal-lt600000
    $retireGood=$localGood -and $globalGood -and $waitGood -and $postGood
    if($waitCalled -or -not $retireGood){
        Write-Host ("RAM_EXE_DIRECT_RETIRE_SIGNAL ordinal={0} local_ms={1} aggregate_ms={2} wait0_called={3} wait0_signaled={4} pre_wait_local_ms={5} pre_wait_aggregate_ms={6} wait_ms={7} wait_called={8} bounded_wait_signaled={9} post_local_ms={10} post_aggregate_ms={11} post_within={12} retire_gate={13} stdout_eof=1 stderr_eof=1 has_exited_observed=1" -f
            $script:ordinal,$localMs,$globalMs,[int]$wait0Called,[int]$wait0Good,$preWaitLocal,$preWaitGlobal,$waitBound,[int]$waitCalled,[int]($waitCalled -and $waitGood),$postLocal,$postGlobal,[int]$postGood,[int]$retireGood)
    }
    # Even a signaled wait cannot create an exit receipt after either deadline.
    Require ($retireGood) 'DIRECT_RETIRE'
    $result=[pscustomobject]@{code=$p.ExitCode;stdout=$script:utf8.GetString($out,0,$states[0].used);stderr=$script:utf8.GetString($err,0,$states[1].used);outBytes=$states[0].used;errBytes=$states[1].used}
    Require ($script:directBytes -le (41943040L-$result.outBytes-$result.errBytes)) 'DIRECT_AGGREGATE'
    $script:directBytes+=$result.outBytes+$result.errBytes
    $p.Dispose();$script:unknownDirect=$false
    return $result
}


function Pe-X64($r,[string]$kind){
    $s=$r.stream;Require ($r.mark.bytes -ge 512) 'PE_EXTENT'
    $s.Position=0;$head=[byte[]]::new(64);$s.ReadExactly($head,0,64)
    Require ($head[0]-eq 77 -and $head[1]-eq 90) 'PE_MZ'
    $off=[BitConverter]::ToUInt32($head,60)
    Require ($off-ge64 -and $off-le4096 -and $off+26-le$r.mark.bytes) 'PE_OFFSET'
    $s.Position=$off;$p=[byte[]]::new(26);$s.ReadExactly($p,0,26)
    Require ([BitConverter]::ToUInt32($p,0)-eq 17744 -and [BitConverter]::ToUInt16($p,4)-eq 34404 -and
             [BitConverter]::ToUInt16($p,24)-eq 523) 'PE_X64'
    $dll=([BitConverter]::ToUInt16($p,22)-band 0x2000)-ne 0
    Require (($kind -ceq 'ANY') -or ($kind -ceq 'DLL' -and $dll) -or ($kind -ceq 'EXE' -and -not $dll)) 'PE_KIND'
}

function Archive-Magic($r){
    $s=$r.stream
    Require ($r.mark.bytes-ge68 -and $s.Length-eq$r.mark.bytes) 'ARCHIVE_EXTENT'
    $s.Position=0;$h=[byte[]]::new(8);$s.ReadExactly($h,0,8)
    Require ([Convert]::ToHexString($h)-ceq'213C617263683E0A') 'ARCHIVE_MAGIC'
    Require (Same-Mark $r.mark (Path-Mark $r.path $false)) 'ARCHIVE_MARK'
}

# Original small private CPU include relation. No observed pathname is opened here.
# Historical FS R10 parser geometry used as reference, not a bulk grammar transplant.
function Parse-PrivateCpuIncludes($receipt,$tu,[string]$sourceRoot,$project,$edges,$roots){
    Require ($receipt.code-eq0 -and $receipt.stdout.Length-gt0 -and $receipt.stdout.Length-le2097152 -and
             $receipt.stdout-cnotmatch'[^\x09\x0a\x0d\x20-\x7e]') 'COMPILER_TEXT'
    Require ($tu.role.path-cin@('research/private_app_cpu/ram_private_cpu_main.cpp','research/private_app_cpu/ram_private_cpu_gui_win32.cpp')) 'TU_ROLE'
    $basename=[IO.Path]::GetFileName($tu.path)
    $stderrExpected=$basename+[string][char]13+[string][char]10
    $stderrName=($receipt.errBytes-eq$script:utf8.GetByteCount($stderrExpected) -and $receipt.stderr-ceq$stderrExpected)
    Require ($receipt.errBytes-eq0 -or $stderrName) 'COMPILER_STDERR'
    $lines=$receipt.stdout -split '\r?\n'
    Require ($lines.Length-le16384 -and $roots.Count-eq4 -and $project.Count-eq10 -and $edges.Count-eq9) 'INCLUDE_ROSTER'
    $stack=[string[]]::new(65);$stack[0]='P|'+$tu.role.path
    $depth=0;$nameCount=[int]$stderrName;$count=0;$parentRelative=0
    $stock=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $projectSeen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($i=0;$i-lt$lines.Length;$i++){
        $line=$lines[$i]
        if($line-ceq''){continue}
        if($line-ceq$basename -or [string]::Equals($line,$tu.path,[StringComparison]::OrdinalIgnoreCase)){
            Require ($nameCount-eq0 -and $count-eq0) 'TU_DIAGNOSTIC'
            $nameCount++;continue
        }
        $m=[regex]::Match($line,'\ANote: including file:( +)([A-Za-z]:\\[A-Za-z0-9_.\\ /()-]+)\z')
        Require ($m.Success -and $nameCount-eq1 -and $count-lt8192) 'INCLUDE_GRAMMAR'
        $next=$m.Groups[1].Value.Length;$path=$m.Groups[2].Value
        Require ($next-ge1 -and $next-le64 -and $next-le($depth+1) -and $path.Length-le240) 'INCLUDE_GEOMETRY'
        $parent=$stack[$next-1];Require ($null-ne$parent) 'INCLUDE_PARENT'
        if($path.StartsWith($sourceRoot+'\',[StringComparison]::OrdinalIgnoreCase)){
            $suffix=$path.Substring($sourceRoot.Length+1)
            $relative=$suffix.Replace('\','/')
            $fixedParent='research/private_app_cpu/ram_private_cpu_harness.hpp'
            $fixedChild='research/adaptive_page/owned_adaptive_arena.hpp'
            if($suffix-ceq'research\private_app_cpu\../adaptive_page/owned_adaptive_arena.hpp'){
                Require ($parent-ceq('P|'+$fixedParent) -and $edges.Contains($fixedParent+'|'+$fixedChild) -and
                         $project.ContainsKey($fixedParent) -and $project.ContainsKey($fixedChild) -and
                         $project[$fixedParent].role.kind-ceq'HEADER' -and $project[$fixedChild].role.kind-ceq'HEADER' -and
                         $null-ne$project[$fixedParent].stream -and $null-ne$project[$fixedChild].stream -and
                         $parentRelative-eq0) 'FIXED_PARENT_EDGE'
                Require ((Same-Mark $project[$fixedParent].mark (Path-Mark $project[$fixedParent].path $false)) -and
                         (Same-Mark $project[$fixedChild].mark (Path-Mark $project[$fixedChild].path $false))) 'FIXED_PARENT_MARK'
                # Never pass reported .. spelling to a path API. Select the fixed held child.
                $relative=$fixedChild;$path=$project[$fixedChild].path;$parentRelative++
            }else{
                Require ($project.ContainsKey($relative)) 'INCLUDE_UNKNOWN_PROJECT'
                $known=$project[$relative]
                Require ([string]::Equals($sourceRoot+'\'+$suffix.Replace('/','\'),$known.path,[StringComparison]::OrdinalIgnoreCase)) 'PROJECT_SPELLING'
                $path=$known.path
            }
            $r=$project[$relative]
            Require ($r.role.kind-ceq'HEADER' -and $null-ne$r.stream -and
                [string]::Equals($path,$r.path,[StringComparison]::OrdinalIgnoreCase) -and
                (Same-Mark $r.mark (Path-Mark $r.path $false)) -and
                $parent.StartsWith('P|',[StringComparison]::Ordinal) -and
                $edges.Contains($parent.Substring(2)+'|'+$relative)) 'INCLUDE_PROJECT_EDGE'
            $null=$projectSeen.Add($relative);$stack[$next]='P|'+$relative
        }else{
            $matched=$null
            foreach($root in $roots){
                if($path.StartsWith($root.path+'\',[StringComparison]::OrdinalIgnoreCase)){
                    Require ($null-eq$matched) 'INCLUDE_ROOT_ALIAS';$matched=$root
                }
            }
            Require ($null-ne$matched -and $matched.kind-cin@('VC','UCRT','SDK_SHARED','SDK_UM')) 'INCLUDE_UNKNOWN_STOCK'
            $tail=$path.Substring($matched.path.Length+1)
            Require ($tail.Length-gt0 -and $tail.Length-le180 -and
                     (-not $tail.Contains('/') -or $matched.kind-ceq'UCRT')) 'STOCK_SEPARATOR'
            $tail=$tail.Replace('/','\')
            Require ($tail-cmatch'\A[A-Za-z0-9_.\\ ()-]+\z') 'STOCK_TAIL'
            foreach($segment in $tail.Split([char]92)){
                Require ($segment-cmatch'\A[A-Za-z0-9_][A-Za-z0-9_. ()-]*\z' -and
                    -not $segment.EndsWith('.') -and -not $segment.EndsWith(' ') -and
                    $segment-notmatch'\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\z)') 'STOCK_SEGMENT'
            }
            $canonical=$matched.path+'\'+$tail
            Require ($canonical.Length-le240 -and
                     [string]::Equals([IO.Path]::GetFullPath($canonical),$canonical,[StringComparison]::OrdinalIgnoreCase)) 'STOCK_CANONICAL'
            if($stock.ContainsKey($canonical)){Require ($stock[$canonical]-ceq$matched.kind) 'STOCK_CLASS'}
            else{Require ($stock.Count-lt512) 'STOCK_UNIQUE_CAP';$stock.Add($canonical,$matched.kind)}
            $stack[$next]='S|'+$matched.kind
        }
        $depth=$next;$count++
    }
    $expected=if($tu.role.path.EndsWith('ram_private_cpu_main.cpp',[StringComparison]::Ordinal)){5}else{8}
    Require ($nameCount-eq1 -and $count-gt0 -and $projectSeen.Count-eq$expected -and $stock.Count-gt0) 'INCLUDE_MISSING'
    # Actual caller must compare exact project set with the precomputed graph target,
    # then independently observe and repeat stock headers. This relation alone is post-observation.
    [pscustomobject]@{count=$count;project=$projectSeen;stock=$stock;parentRelative=$parentRelative;stderrName=$stderrName}
}

function Scratch-Roster([string]$root,$chain){
    Repeat-Chains $chain
    $listed=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop | Select-Object -First 2)
    Require ($listed.Count-le1) 'SCRATCH_ROSTER_COUNT'
    foreach($item in $listed){
        Require ($item-is[IO.DirectoryInfo] -and $item.PSIsContainer -and
            ([long]$item.Attributes-band0x455640L)-eq0) 'SCRATCH_ROSTER_CLASS'
        $name=$item.Name
        Require ($name-is[string] -and $name.Length-ge1 -and $name.Length-le128 -and
            $name-cmatch '\A[A-Za-z0-9_.-][A-Za-z0-9_. -]*\z' -and
            $name-cnotmatch '[. ]\z' -and
            $name-notmatch '\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\z)') 'SCRATCH_ROSTER_NAME'
        Require ($item.FullName-is[string] -and $item.FullName.Length-le240 -and
            [string]::Equals($item.FullName,$root+'\'+$name,[StringComparison]::OrdinalIgnoreCase)) 'SCRATCH_ROSTER_PATH'
    }
    Repeat-Chains $chain
    return [int]$listed.Count
}
# Fresh generated object/executable/map bodies remain held. No output export or target entry.
function Check-InputMarks{
    foreach($r in $script:held){
        Require ($null-ne$r.stream -and $r.stream.Length-eq$r.mark.bytes -and
                 (Same-Mark $r.mark (Path-Mark $r.path $false))) 'INPUT_MARK_REPEAT'
    }
}
function Generated-Raw($r){
    Require ($null-ne$r.stream -and $r.mark.bytes-gt0 -and $r.mark.bytes-le$r.cap -and
             $r.stream.Length-eq$r.mark.bytes -and (Same-Mark $r.mark (Path-Mark $r.path $false))) 'GENERATED_GEOMETRY'
    Require ($script:generatedHashes-lt12 -and $script:generatedReadBytes-le(234881024L-$r.mark.bytes)) 'GENERATED_HASH_CAP'
    $script:generatedHashes++;$script:generatedReadBytes+=$r.mark.bytes
    $r.stream.Position=0;$raw=[byte[]]::new([int]$r.mark.bytes)
    $r.stream.ReadExactly($raw,0,$raw.Length)
    Require ($r.stream.ReadByte()-eq -1 -and $r.stream.Length-eq$r.mark.bytes -and
             (Same-Mark $r.mark (Path-Mark $r.path $false))) 'GENERATED_EOF'
    return ,$raw
}
function Open-Generated([string]$name,[string]$path,[long]$cap){
    Require ($script:generated.Count-lt6 -and $cap-in@(8388608L,16777216L,33554432L) -and
             $script:paths.Add($path)) 'GENERATED_ROLE'
    $mark=Path-Mark $path $false
    Require ($mark.bytes-gt0 -and $mark.bytes-le$cap -and
             $script:generatedFirst-le(117440512L-$mark.bytes)) 'GENERATED_EXTENT'
    $script:generatedFirst+=$mark.bytes
    $r=[pscustomobject]@{name=$name;path=$path;mark=$mark;cap=$cap;stream=$null;sha=''}
    $script:generated.Add($r);$script:owned.Add($r);$script:openKnown=$false
    $r.stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $script:openKnown=$true
    return $r
}
function Read-GeneratedOnce($r){
    Require ($r.sha-ceq'') 'GENERATED_FIRST'
    $raw=Generated-Raw $r;$r.sha=Sha $raw
    return ,$raw
}
function Repeat-Generated{
    foreach($r in $script:generated){
        $raw=Generated-Raw $r
        Require ($r.sha-cmatch'\A[a-f0-9]{64}\z' -and (Sha $raw)-ceq$r.sha) 'GENERATED_REPEAT'
        [Array]::Clear($raw,0,$raw.Length)
    }
}
function Output-Roster([string]$root,$chain,[string[]]$expected){
    Require ($expected.Count-le6) 'OUTPUT_EXPECTED_CAP'
    Repeat-Chains $chain
    $list=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop|Select-Object -First ($expected.Count+1))
    Require ($list.Count-eq$expected.Count) 'OUTPUT_ROSTER_COUNT'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($item in $list){
        Require ($item-is[IO.FileInfo] -and -not$item.PSIsContainer -and
            ([long]$item.Attributes-band0x455640L)-eq0 -and $item.Name-cin$expected -and $seen.Add($item.Name) -and
            [string]::Equals($item.FullName,$root+'\'+$item.Name,[StringComparison]::OrdinalIgnoreCase)) 'OUTPUT_ROSTER_ROLE'
    }
    Repeat-Chains $chain
}
function Link-Trace($receipt,$libs){
    Require ($receipt.code-eq0 -and $receipt.errBytes-eq0 -and
             $receipt.stdout-cnotmatch'[^\x09\x0a\x0d\x20-\x7e]' -and
             $receipt.stdout.Length-le8388608) 'LINK_TEXT'
    $lines=$receipt.stdout -split '\r?\n'
    Require ($lines.Length-le65536 -and $libs.Count-in@(6,7)) 'LINK_TRACE_CAP'
    $full=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $bare=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($r in $libs){
        $full.Add($r.path,$r.name);$bare.Add([IO.Path]::GetFileName($r.path),$r.name)
    }
    $searched=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $selected=[Collections.Generic.List[object]]::new()
    $searchRole='';$found='';$unknown=0;$unknownFirst=-1;$firstSha='';$firstBytes=0
    for($i=0;$i-lt$lines.Length;$i++){
        $line=$lines[$i].Trim([char[]]@([char]32,[char]9))
        if($line-ceq'' -or $line-ceq'Searching libraries' -or $line-ceq'Finished searching libraries'){continue}
        $m=[regex]::Match($line,'\ASearching (.+):\z')
        if($m.Success){
            $p=$m.Groups[1].Value
            if($full.ContainsKey($p)){$searchRole=$full[$p]}
            elseif($bare.ContainsKey($p)){$searchRole=$bare[$p]}
            else{throw 'LINK_UNBOUND_SEARCH'}
            $null=$searched.Add($searchRole);$found='';continue
        }
        $m=[regex]::Match($line,'\AFound ([\x21-\x7e]{1,512})\z')
        if($m.Success -and $searchRole-cne''){
            $found=$m.Groups[1].Value;continue
        }
        $m=[regex]::Match($line,'\AReferenced in [\x20-\x7e]{1,1024}\z')
        if($m.Success -and $found-cne''){continue}
        $m=[regex]::Match($line,'\ALoaded (.+[.]lib)[(]([\x21-\x7e]{1,512})[)]\z',
                         [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if($m.Success -and $searchRole-cne'' -and $found-cne''){
            $p=$m.Groups[1].Value;$member=$m.Groups[2].Value
            if($full.ContainsKey($p)){$role=$full[$p]}
            elseif($bare.ContainsKey($p)){$role=$bare[$p]}
            else{throw 'LINK_UNBOUND_MEMBER'}
            Require ($role-ceq$searchRole -and $selected.Count-lt4096 -and
                     $member-cnotmatch'[/\\:]') 'LINK_MEMBER_CLASS'
            $selected.Add([pscustomobject]@{role=$role;member=$member;symbol=$found})
            $found='';continue
        }
        # Exact safe first diagnostic summary, not an arbitrary message waiver:
        # unknown human trace shape remains unqualified for member rights.
        $unknown++
        if($unknownFirst-eq -1){
            $unknownFirst=$i;$firstBytes=$script:utf8.GetByteCount($line);$firstSha=Sha ($script:utf8.GetBytes($line))
        }
    }
    [pscustomobject]@{searched=$searched;selected=$selected.ToArray();unknown=$unknown;
        unknownFirst=$unknownFirst;unknownFirstBytes=$firstBytes;unknownFirstSha=$firstSha}
}

# Original bounded inert generated COFF/PE and import/resource relation.
# Microsoft PE/COFF wire facts, no supplier parser, loader or target.
# Targeted metadata only; COFF relocation/symbol spans and other PE resource subtrees are unassessed.
# Bounded diagnostic-only projection of an already retired CL direct child.
# No source/message/path extraction or authority; recognized project roles
# are existing exact held literals, stock identities are root classes only.
function Gui-DiagnosticLocation([string]$path,$project,$roots){
    $canonical=$path.Replace([char]47,[char]92)
    $found=[Collections.Generic.List[string]]::new()
    foreach($r in $project.Values){
        if([string]::Equals($canonical,$r.path.Replace([char]47,[char]92),[StringComparison]::OrdinalIgnoreCase)){
            $found.Add($r.role.path)
        }
    }
    if($found.Count-eq1){return [pscustomobject]@{kind='PROJECT';role=$found[0]}}
    if($found.Count-gt1){return [pscustomobject]@{kind='AMBIGUOUS';role='NONE'}}
    $kinds=[Collections.Generic.List[string]]::new()
    foreach($root in $roots){
        $prefix=$root.path.Replace([char]47,[char]92)+'\'
        if(-not$canonical.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){continue}
        $relative=$canonical.Substring($prefix.Length)
        if($relative.Length-eq0 -or $relative.Length-gt240 -or $relative.Contains(':')){continue}
        $valid=$true
        foreach($part in $relative.Split([char]92)){
            if($part-ceq'' -or $part-ceq'.' -or $part-ceq'..' -or
                $part.EndsWith('.',[StringComparison]::Ordinal) -or $part.EndsWith(' ',[StringComparison]::Ordinal)){
                $valid=$false
            }
        }
        if($valid -and $root.kind-cin@('VC','UCRT','SDK_SHARED','SDK_UM')){$kinds.Add($root.kind)}
    }
    if($kinds.Count-eq1){return [pscustomobject]@{kind=('STOCK_'+$kinds[0]);role='NONE'}}
    if($kinds.Count-gt1){return [pscustomobject]@{kind='AMBIGUOUS';role='NONE'}}
    return [pscustomobject]@{kind='UNJOINED';role='NONE'}
}
function Gui-DiagnosticRows([string]$body,$project,$roots,[string]$stream){
    Require ($null-ne$body -and $body.Length-le2097152 -and $project.Count-le10 -and
             $roots.Count-le4 -and $stream-cin@('STDOUT','STDERR')) 'DIAG_BODY'
    $lineCount=1;$scan=0
    while($scan-lt$body.Length){
        $next=$body.IndexOf([char]10,$scan)
        if($next-lt0){break}
        $lineCount++
        if($lineCount-gt16384){
            return [pscustomobject]@{stream=$stream;state='LINE_CAP';lines=$lineCount;processed=0;recognized=0;
                unclassified=0;overlong=0;omitted=0;rows=@()}
        }
        $scan=$next+1
    }
    $options=[Text.RegularExpressions.RegexOptions]::CultureInvariant
    $time=[TimeSpan]::FromMilliseconds(100)
    $located=[regex]::new('\A(?<path>[A-Za-z]:[\\/][^\r\n]{1,512})\((?<line>[1-9][0-9]{0,5})(?:,(?<column>[1-9][0-9]{0,5}))?\):[ \t]+(?<severity>fatal error|error|warning)[ \t]+(?<code>C[0-9]{3,4}|D[0-9]{4})[ \t]*:[^\r\n]*\z',$options,$time)
    $globalPattern=[regex]::new('\A(?:cl[ \t]*:[ \t]*)?(?:Command line[ \t]+)?(?<severity>fatal error|error|warning)[ \t]+(?<code>C[0-9]{3,4}|D[0-9]{4})[ \t]*:[^\r\n]*\z',$options,$time)
    $possible=[regex]::new('(?:fatal error|error|warning)[ \t]+(?:C[0-9]{3,4}|D[0-9]{4})',$options,$time)
    $rows=[Collections.Generic.List[object]]::new()
    $recognized=0;$unclassified=0;$overlong=0;$omitted=0
    $lines=$body -split '\r?\n'
    Require ($lines.Length-eq$lineCount) 'DIAG_LINE_JOIN'
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $processed=0;$state='OBSERVED'
    for($i=0;$i-lt$lines.Length;$i++){
        if($watch.ElapsedMilliseconds-ge3000){$state='TIME_CAP';break}
        $processed++
        $line=$lines[$i]
        if($line.Length-gt8192){$overlong++;continue}
        $m=$located.Match($line)
        $kind='NO_LOCATION';$role='NONE';$lineNo=0;$columnNo=0
        if($m.Success){
            $location=Gui-DiagnosticLocation $m.Groups['path'].Value $project $roots
            $kind=$location.kind;$role=$location.role
            $lineNo=[int]::Parse($m.Groups['line'].Value,[Globalization.CultureInfo]::InvariantCulture)
            if($m.Groups['column'].Success){
                $columnNo=[int]::Parse($m.Groups['column'].Value,[Globalization.CultureInfo]::InvariantCulture)
            }
        }else{
            $m=$globalPattern.Match($line)
            if(-not$m.Success){if($possible.IsMatch($line)){$unclassified++};continue}
        }
        $severity=switch -CaseSensitive ($m.Groups['severity'].Value){
            'fatal error' {'FATAL';break}
            'error' {'ERROR';break}
            'warning' {'WARNING';break}
            default {throw 'DIAG_SEVERITY'}
        }
        $recognized++
        if($rows.Count-ge64){$omitted++;continue}
        $rows.Add([pscustomobject]@{ordinal=$i;severity=$severity;code=$m.Groups['code'].Value;
            kind=$kind;role=$role;line=$lineNo;column=$columnNo})
    }
    Require ($rows.Count+$omitted-eq$recognized -and $recognized+$unclassified+$overlong-le$processed -and
             $processed-le$lineCount -and ($state-ceq'TIME_CAP' -or $processed-eq$lineCount)) 'DIAG_COUNTS'
    [pscustomobject]@{stream=$stream;state=$state;lines=$lineCount;processed=$processed;recognized=$recognized;
        unclassified=$unclassified;overlong=$overlong;omitted=$omitted;rows=$rows.ToArray()}
}
function Observe-GuiCompileFailure($direct,$target,$project,$roots){
    try{
        Require ($direct.code-ne0 -and $target.name-ceq'gui' -and $project.Count-eq10 -and $roots.Count-eq4) 'DIAG_SCOPE'
        foreach($pair in @(@('STDOUT',$direct.stdout),@('STDERR',$direct.stderr))){
            $d=Gui-DiagnosticRows $pair[1] $project $roots $pair[0]
            foreach($r in $d.rows){
                Write-Host ("RAM_EXE_GUI_COMPILE_DIAGNOSTIC stream={0} ordinal={1} severity={2} code={3} location={4} role={5} line={6} column={7}" -f
                    $d.stream,$r.ordinal,$r.severity,$r.code,$r.kind,$r.role,$r.line,$r.column)
            }
            Write-Host ("RAM_EXE_GUI_COMPILE_DIAGNOSTIC_SUM stream={0} state={1} lines={2} recognized={3} emitted={4} unclassified={5} overlong={6} omitted={7} processed={8}" -f
                $d.stream,$d.state,$d.lines,$d.recognized,$d.rows.Count,$d.unclassified,$d.overlong,$d.omitted,$d.processed)
        }
    }catch{
        # The original COMPILE_RESULT refusal always remains authoritative.
        Write-Host 'RAM_EXE_GUI_COMPILE_DIAGNOSTIC_HOLD bounded_observer=0'
    }
}

function W-Range([byte[]]$raw,[long]$at,[long]$n){
    Require ($at-ge0 -and $n-ge0 -and $at-le$raw.LongLength -and $n-le$raw.LongLength-$at) 'WIRE_RANGE'
}
function W-U16([byte[]]$raw,[long]$at){W-Range $raw $at 2;return [long][BitConverter]::ToUInt16($raw,[int]$at)}
function W-U32([byte[]]$raw,[long]$at){W-Range $raw $at 4;return [long][BitConverter]::ToUInt32($raw,[int]$at)}
function W-U64([byte[]]$raw,[long]$at){W-Range $raw $at 8;return [UInt64][BitConverter]::ToUInt64($raw,[int]$at)}
function W-Bytes([byte[]]$raw,[long]$at,[int]$n){
    W-Range $raw $at $n;$b=[byte[]]::new($n);[Array]::Copy($raw,[int]$at,$b,0,$n);return ,$b
}
function W-Ascii([byte[]]$raw,[long]$at,[int]$n){
    W-Range $raw $at $n
    for($i=0;$i-lt$n;$i++){Require ($raw[$at+$i]-le127) 'WIRE_ASCII'}
    return [Text.Encoding]::ASCII.GetString($raw,[int]$at,$n)
}
function W-Intervals($ranges){
    $ordered=@($ranges|Sort-Object -Property start,end)
    $prev=0L
    foreach($r in $ordered){
        Require ($r.start-ge$prev -and $r.end-gt$r.start) 'WIRE_OVERLAP'
        $prev=$r.end
    }
}
function Read-Coff([byte[]]$raw){
    Require ([BitConverter]::IsLittleEndian -and $raw.LongLength-ge60 -and $raw.LongLength-le33554432 -and
             (W-U16 $raw 0)-eq34404 -and (W-U16 $raw 16)-eq0) 'COFF_HEADER'
    $count=W-U16 $raw 2
    Require ($count-ge1 -and $count-le8192 -and 20+40*$count-le$raw.LongLength) 'COFF_SECTIONS'
    $headerEnd=20+40*$count;$ranges=[Collections.Generic.List[object]]::new()
    $directive=$null
    for($i=0;$i-lt$count;$i++){
        $o=20+40*$i;$name=(W-Ascii $raw $o 8).TrimEnd([char]0)
        $size=W-U32 $raw ($o+16);$ptr=W-U32 $raw ($o+20);$flags=W-U32 $raw ($o+36)
        if($ptr-eq0){Require ($size-eq0 -or ($flags-band128L)-ne0) 'COFF_NO_RAW'}
        elseif($size-gt0){
            Require ($ptr-ge$headerEnd) 'COFF_RAW_HEADER';W-Range $raw $ptr $size
            $ranges.Add([pscustomobject]@{start=$ptr;end=$ptr+$size})
        }
        if($name-ceq'.drectve'){
            Require ($null-eq$directive -and $ptr-ge$headerEnd -and $size-gt0 -and $size-le65536) 'COFF_DIRECTIVE'
            $directive=(W-Ascii $raw $ptr ([int]$size)).TrimEnd([char]0)
        }
    }
    W-Intervals $ranges
    Require ($null-ne$directive -and $directive.Length-gt0 -and
             $directive-cnotmatch'[^\x09\x20-\x7e]') 'COFF_DIRECTIVE_TEXT'
    $tokens=[Collections.Generic.List[object]]::new();$pos=0
    $pattern='\G[ \t]*[/\-]([A-Za-z]+):(?:"([^"]+)"|([^ \t"]+))'
    while($pos-lt$directive.Length){
        if($directive.Substring($pos).Trim([char[]]@([char]32,[char]9)).Length-eq0){break}
        # Each iteration starts at zero in the exact remaining suffix.
        $suffix=$directive.Substring($pos)
        $m=[regex]::Match($suffix,$pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,
            [TimeSpan]::FromMilliseconds(100))
        Require ($m.Success -and $m.Index-eq0 -and $m.Length-gt0 -and $tokens.Count-lt1024) 'COFF_DIRECTIVE_TOKEN'
        $kind=$m.Groups[1].Value.ToUpperInvariant()
        $value=if($m.Groups[2].Success){$m.Groups[2].Value}else{$m.Groups[3].Value}
        Require ($value.Length-gt0 -and $value.Length-le512) 'COFF_DIRECTIVE_VALUE'
        if($kind-ceq'DEFAULTLIB'){
            $lib=$value.ToLowerInvariant()
            if($lib.EndsWith('.lib',[StringComparison]::Ordinal)){$lib=$lib.Substring(0,$lib.Length-4)}
            Require ($lib-cin@('msvcprt','msvcrt','vcruntime','oldnames','ucrt','kernel32','user32')) 'COFF_DEFAULTLIB'
        }elseif($kind-ceq'FAILIFMISMATCH'){
            Require ($value-cmatch'\A[A-Za-z0-9_]+=[A-Za-z0-9_+.-]+\z') 'COFF_MISMATCH'
        }elseif($kind-ceq'INCLUDE'){
            Require ($value-cmatch'\A[A-Za-z0-9_@$?.-]+\z') 'COFF_INCLUDE'
        }elseif($kind-ceq'ALTERNATENAME'){
            Require ($value-cmatch'\A[A-Za-z0-9_@$?.-]+=[A-Za-z0-9_@$?.-]+\z') 'COFF_ALTERNATE'
        }else{throw 'COFF_DIRECTIVE_CLASS'}
        $tokens.Add([pscustomobject]@{kind=$kind;value=$value});$pos+=$m.Length
    }
    Require ($tokens.Count-gt0) 'COFF_DIRECTIVE_EMPTY'
    [pscustomobject]@{sections=$count;directiveBytes=$directive.Length;directiveSha=(Sha ($script:utf8.GetBytes($directive)));directives=$tokens.ToArray()}
}
function Pe-Map($pe,[long]$rva,[long]$n){
    Require ($rva-gt0 -and $rva-le4294967295L -and $n-gt0 -and $n-le4294967296L-$rva) 'PE_RVA_EXTENT'
    $found=$null
    foreach($s in $pe.sections){
        if($rva-ge$s.va -and $rva-$s.va-lt$s.fileBacked){
            Require ($null-eq$found -and $n-le$s.fileBacked-($rva-$s.va)) 'PE_RVA_ALIAS'
            $found=[pscustomobject]@{at=$s.raw+($rva-$s.va);remain=$s.fileBacked-($rva-$s.va)}
        }
    }
    Require ($null-ne$found) 'PE_RVA_MISSING'
    return $found
}
function Pe-String($pe,[long]$rva,[int]$cap,[long]$skip=0){
    Require ($cap-ge1 -and $cap-le512 -and $skip-ge0 -and $skip-le2) 'PE_STRING_CAP'
    $p=Pe-Map $pe $rva ($skip+1)
    $n=0;$max=[Math]::Min([long]$cap+1,$p.remain-$skip)
    while($n-lt$max -and $pe.raw[$p.at+$skip+$n]-ne0){
        $v=$pe.raw[$p.at+$skip+$n];Require ($v-ge33 -and $v-le126) 'PE_STRING_ASCII';$n++
    }
    Require ($n-gt0 -and $n-le$cap -and $n-lt$max) 'PE_STRING_END'
    return (W-Ascii $pe.raw ($p.at+$skip) $n)
}
function Pe-Headers([byte[]]$raw,[int]$subsystem){
    Require ([BitConverter]::IsLittleEndian -and $raw.LongLength-ge512 -and $raw.LongLength-le16777216 -and
             $raw[0]-eq77 -and $raw[1]-eq90) 'PE_MZ'
    $o=W-U32 $raw 60
    Require ($o-ge64 -and $o-le4096 -and (W-U32 $raw $o)-eq17744 -and
             (W-U16 $raw ($o+4))-eq34404 -and (W-U16 $raw ($o+20))-eq240) 'PE_HEADER'
    $n=W-U16 $raw ($o+6);$character=W-U16 $raw ($o+22);$op=$o+24
    Require ($n-ge1 -and $n-le96 -and ($character-band2L)-ne0 -and ($character-band8192L)-eq0 -and
             (W-U16 $raw $op)-eq523 -and (W-U16 $raw ($op+68))-eq$subsystem -and
             (W-U32 $raw ($op+108))-eq16) 'PE_IMAGE_CLASS'
    $dll=W-U16 $raw ($op+70)
    Require (($dll-band0x4160L)-eq0x4160L) 'PE_MITIGATION_BITS'
    $headBytes=W-U32 $raw ($op+60);$sectionAt=$op+240
    Require ($sectionAt+40*$n-le$headBytes -and $headBytes-le$raw.LongLength) 'PE_HEADER_EXTENT'
    $sections=[Collections.Generic.List[object]]::new()
    $fileRanges=[Collections.Generic.List[object]]::new();$virtualRanges=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$n;$i++){
        $p=$sectionAt+40*$i;$vs=W-U32 $raw ($p+8);$va=W-U32 $raw ($p+12)
        $rs=W-U32 $raw ($p+16);$rp=W-U32 $raw ($p+20)
        $vspan=[Math]::Max($vs,$rs)
        Require ($va-gt0 -and $vspan-gt0 -and $vspan-le4294967296L-$va) 'PE_VIRTUAL_EXTENT'
        $virtualRanges.Add([pscustomobject]@{start=$va;end=$va+$vspan})
        if($rs-gt0){
            Require ($rp-ge$headBytes) 'PE_RAW_HEADER';W-Range $raw $rp $rs
            $fileRanges.Add([pscustomobject]@{start=$rp;end=$rp+$rs})
        }
        $backed=if($vs-gt0){[Math]::Min($vs,$rs)}else{$rs}
        $sections.Add([pscustomobject]@{va=$va;raw=$rp;fileBacked=$backed})
    }
    W-Intervals $fileRanges;W-Intervals $virtualRanges
    $dirs=[object[]]::new(16)
    for($i=0;$i-lt16;$i++){
        $va=W-U32 $raw ($op+112+8*$i);$size=W-U32 $raw ($op+116+8*$i)
        Require (($va-eq0 -and $size-eq0) -or ($va-gt0 -and $size-gt0)) 'PE_DIRECTORY_PAIR'
        $dirs[$i]=[pscustomobject]@{rva=$va;size=$size}
    }
    foreach($i in @(4,11,13,14)){Require ($dirs[$i].rva-eq0) 'PE_UNEXPECTED_DIRECTORY'}
    [pscustomobject]@{raw=$raw;sections=$sections.ToArray();dirs=$dirs;subsystem=$subsystem;mitigations=$dll}
}
function Read-PeImports($pe){
    $dir=$pe.dirs[1]
    Require ($dir.rva-gt0 -and $dir.size-ge40 -and $dir.size-le1048576) 'PE_IMPORT_DIRECTORY'
    $mapped=Pe-Map $pe $dir.rva $dir.size
    $rows=[Collections.Generic.List[object]]::new();$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $done=$false;$allSymbols=0
    for($k=0;$k-lt256;$k++){
        $at=$mapped.at+20*$k
        Require (20*($k+1)-le$dir.size) 'PE_IMPORT_END'
        $oft=W-U32 $pe.raw $at;$stamp=W-U32 $pe.raw ($at+4);$forward=W-U32 $pe.raw ($at+8)
        $nameRva=W-U32 $pe.raw ($at+12);$iat=W-U32 $pe.raw ($at+16)
        if($oft-eq0 -and $stamp-eq0 -and $forward-eq0 -and $nameRva-eq0 -and $iat-eq0){
            $done=$true;break
        }
        Require ($stamp-eq0 -and $forward-in@(0L,4294967295L) -and $nameRva-gt0 -and $iat-gt0) 'PE_IMPORT_DESCRIPTOR'
        $name=Pe-String $pe $nameRva 128
        Require ($name-match'\A[A-Za-z0-9_.-]+[.]dll\z' -and $names.Add($name)) 'PE_IMPORT_DLL'
        $lookup=if($oft-gt0){$oft}else{$iat}
        $symbols=[Collections.Generic.List[string]]::new();$symbolSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $term=$false
        for($i=0;$i-lt2049;$i++){
            $l=Pe-Map $pe ($lookup+8L*$i) 8;$m=Pe-Map $pe ($iat+8L*$i) 8
            $u=W-U64 $pe.raw $l.at;$v=W-U64 $pe.raw $m.at
            Require ($u-eq$v) 'PE_IAT_UNBOUND'
            if($u-eq0){$term=$true;break}
            Require ($allSymbols-lt2048) 'PE_SYMBOL_CAP'
            if(($u-shr63)-eq1){
                $ordinal=$u-band[UInt64]0x7fffffffffffffffL
                Require ($ordinal-ge1 -and $ordinal-le65535) 'PE_ORDINAL'
                $key='O:'+([long]$ordinal).ToString([Globalization.CultureInfo]::InvariantCulture)
            }else{
                Require ($u-gt0 -and $u-le4294967295L) 'PE_IMPORT_NAME_RVA'
                $s=Pe-String $pe ([long]$u) 512 2
                $key='N:'+([Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes($s)).ToLowerInvariant())
            }
            Require ($symbolSet.Add($key)) 'PE_SYMBOL_DUPLICATE'
            $symbols.Add($key);$allSymbols++
        }
        Require ($term -and $symbols.Count-gt0) 'PE_THUNK_END'
        $rows.Add([pscustomobject]@{dll=$name;symbols=$symbols.ToArray()})
    }
    Require ($done -and $rows.Count-gt0 -and $allSymbols-gt0) 'PE_IMPORT_EMPTY'
    [pscustomobject]@{rows=$rows.ToArray();symbols=$allSymbols;delay=0}
}
function Pe-ResourceDirectory($pe,$resource,[long]$relative){
    Require ($relative-ge0 -and $relative-le$resource.size-16) 'PE_RESOURCE_OFFSET'
    $header=Pe-Map $pe ($resource.rva+$relative) 16
    $named=W-U16 $pe.raw ($header.at+12);$ids=W-U16 $pe.raw ($header.at+14)
    $count=$named+$ids
    Require ($count-ge1 -and $count-le128 -and 16+8*$count-le$resource.size-$relative) 'PE_RESOURCE_COUNT'
    $whole=Pe-Map $pe ($resource.rva+$relative) (16+8*$count)
    $rows=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt$count;$i++){
        $name=W-U32 $pe.raw ($whole.at+16+8*$i);$target=W-U32 $pe.raw ($whole.at+20+8*$i)
        $isNamed=($name-band2147483648L)-ne0;$directory=($target-band2147483648L)-ne0
        Require ($isNamed-eq($i-lt$named)) 'PE_RESOURCE_NAME_ORDER'
        $rows.Add([pscustomobject]@{named=$isNamed;id=$name-band2147483647L;directory=$directory;offset=$target-band2147483647L})
    }
    return $rows.ToArray()
}
function Read-PeManifest($pe){
    $r=$pe.dirs[2]
    Require ($r.rva-gt0 -and $r.size-ge48 -and $r.size-le1048576) 'PE_RESOURCE_DIRECTORY'
    # Entire declared resource extent must be file-backed in one mapped section.
    $null=Pe-Map $pe $r.rva $r.size
    $root=@(Pe-ResourceDirectory $pe $r 0)
    $manifest=@($root|Where-Object {-not$_.named -and $_.id-eq24})
    Require ($manifest.Count-eq1 -and $manifest[0].directory -and $manifest[0].offset-gt0) 'PE_MANIFEST_TYPE'
    $id=@(Pe-ResourceDirectory $pe $r $manifest[0].offset)
    Require ($id.Count-eq1 -and -not$id[0].named -and $id[0].id-eq1 -and $id[0].directory -and
             $id[0].offset-gt0 -and $id[0].offset-ne$manifest[0].offset) 'PE_MANIFEST_ID'
    $lang=@(Pe-ResourceDirectory $pe $r $id[0].offset)
    Require ($lang.Count-eq1 -and -not$lang[0].named -and -not$lang[0].directory -and
             $lang[0].id-le65535 -and $lang[0].offset-ge16 -and $lang[0].offset-le$r.size-16 -and
             $lang[0].offset-ne$manifest[0].offset -and $lang[0].offset-ne$id[0].offset) 'PE_MANIFEST_LANG'
    $data=Pe-Map $pe ($r.rva+$lang[0].offset) 16
    $vr=W-U32 $pe.raw $data.at;$n=W-U32 $pe.raw ($data.at+4)
    Require ($n-gt0 -and $n-le65536 -and (W-U32 $pe.raw ($data.at+12))-eq0 -and
             $vr-ge$r.rva -and $vr-$r.rva-le$r.size -and
             $n-le$r.size-($vr-$r.rva)) 'PE_MANIFEST_DATA'
    # Selected directory records, selected data-entry record and manifest payload
    # are entirely in this resource span and may not alias each other.
    # This is not a validation of unrelated named or ID resource subtrees.
    $ranges=@(
        [pscustomobject]@{start=0L;end=16L+8L*$root.Count}
        [pscustomobject]@{start=$manifest[0].offset;end=$manifest[0].offset+16L+8L*$id.Count}
        [pscustomobject]@{start=$id[0].offset;end=$id[0].offset+16L+8L*$lang.Count}
        [pscustomobject]@{start=$lang[0].offset;end=$lang[0].offset+16L}
        [pscustomobject]@{start=$vr-$r.rva;end=$vr-$r.rva+$n}
    )
    W-Intervals $ranges
    $p=Pe-Map $pe $vr $n
    $manifestBody=W-Bytes $pe.raw $p.at ([int]$n)
    $hash=Sha $manifestBody
    $stream=[IO.MemoryStream]::new($manifestBody,$false)
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null
    $settings.CloseInput=$false;$settings.MaxCharactersInDocument=65536L;$settings.MaxCharactersFromEntities=1L
    $reader=$null;$script:auxClosed=$false
    $nodes=0;$roots=0;$found=0;$stack=[string[]]::new(17);$stackNs=[string[]]::new(17)
    try{
        $reader=[Xml.XmlReader]::Create($stream,$settings)
        while($reader.Read()){
            $nodes++;Require ($nodes-le4096 -and $reader.Depth-le16) 'PE_MANIFEST_XML_NODES'
            if($reader.NodeType-eq[Xml.XmlNodeType]::Element){
                $d=$reader.Depth;$local=$reader.LocalName;$ns=$reader.NamespaceURI
                $stack[$d]=$local;$stackNs[$d]=$ns
                Require ($reader.AttributeCount-le32) 'PE_MANIFEST_XML_ATTRS'
                if($d-eq0){
                    $roots++;Require ($roots-eq1 -and $local-ceq'assembly' -and
                        $ns-ceq'urn:schemas-microsoft-com:asm.v1') 'PE_MANIFEST_ROOT'
                }
                if($local-ceq'requestedExecutionLevel'){
                    $found++;Require ($found-eq1 -and $d-eq4 -and $ns-ceq'urn:schemas-microsoft-com:asm.v3' -and
                        $stack[1]-ceq'trustInfo' -and $stack[2]-ceq'security' -and $stack[3]-ceq'requestedPrivileges' -and
                        $stackNs[1]-ceq'urn:schemas-microsoft-com:asm.v3' -and
                        $stackNs[2]-ceq'urn:schemas-microsoft-com:asm.v3' -and
                        $stackNs[3]-ceq'urn:schemas-microsoft-com:asm.v3' -and $reader.AttributeCount-eq2 -and
                        $reader.GetAttribute('level')-ceq'asInvoker' -and $reader.GetAttribute('uiAccess')-ceq'false') 'PE_MANIFEST_UAC'
                }
            }elseif($reader.NodeType-eq[Xml.XmlNodeType]::DocumentType -or
                $reader.NodeType-eq[Xml.XmlNodeType]::EntityReference -or
                $reader.NodeType-eq[Xml.XmlNodeType]::ProcessingInstruction){throw 'PE_MANIFEST_NODE'}
        }
        Require ($roots-eq1 -and $found-eq1) 'PE_MANIFEST_MISSING_UAC'
    }finally{
        $readerClosed=$false;$streamClosed=$false
        try{if($null-ne$reader){$reader.Dispose();$readerClosed=$true}}catch{}
        try{$stream.Dispose();$streamClosed=$true}catch{}
        if($readerClosed -and $streamClosed){$script:auxClosed=$true}
    }
    Require $script:auxClosed 'PE_MANIFEST_RETIRE'
    [pscustomobject]@{bytes=$n;sha=$hash;language=$lang[0].id;asInvoker=$true;uiAccess=$false}
}
function Read-EngineeringPe([byte[]]$raw,[int]$subsystem){
    $pe=Pe-Headers $raw $subsystem
    $imports=Read-PeImports $pe
    $manifest=Read-PeManifest $pe
    if($pe.dirs[9].rva-gt0){$null=Pe-Map $pe $pe.dirs[9].rva $pe.dirs[9].size}
    if($pe.dirs[10].rva-gt0){$null=Pe-Map $pe $pe.dirs[10].rva $pe.dirs[10].size}
    [pscustomobject]@{sections=$pe.sections.Count;subsystem=$subsystem;mitigationBits=$pe.mitigations;
        imports=$imports;manifest=$manifest;tls=($pe.dirs[9].rva-gt0);loadConfig=($pe.dirs[10].rva-gt0)}
}


$script:held=[Collections.Generic.List[object]]::new()
$script:owned=[Collections.Generic.List[object]]::new()
$script:generated=[Collections.Generic.List[object]]::new()
$script:paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:hashes=0;$script:nativeHashes=0;$script:hashBytes=0L;$script:firstBytes=0L
$script:headerCount=0;$script:headerBytes=0L;$script:generatedHashes=0;$script:generatedFirst=0L;$script:generatedReadBytes=0L
$script:unknownDirect=$false;$script:directCount=0;$script:directBytes=0L;$script:ordinal=0
$script:openKnown=$true;$script:auxClosed=$true;$script:closed=$false
$script:buildWatch=[Diagnostics.Stopwatch]::StartNew();$script:phase='UNADMITTED';$decision=78
try{
    Require ($script:authority-ceq'ADMITTED_ENGINEERING_ONLY') 'AUTHORITY_UNADMITTED'
    $script:phase='EVENT'
    Require ($env:GITHUB_REPOSITORY-ceq'strmt7/FlitzRAM' -and $env:GITHUB_REF-ceq'refs/heads/main' -and
        $env:GITHUB_ACTIONS-ceq'true' -and $env:GITHUB_EVENT_NAME-ceq'push' -and
        $env:GITHUB_ACTOR-ceq'strmt7' -and $env:GITHUB_TRIGGERING_ACTOR-ceq'strmt7' -and
        $env:GITHUB_RUN_ATTEMPT-ceq'1' -and $env:GITHUB_RUN_ID-cmatch'\A[1-9][0-9]{0,19}\z' -and
        $env:RUNNER_ENVIRONMENT-ceq'github-hosted' -and $env:RUNNER_OS-ceq'Windows' -and $env:RUNNER_ARCH-ceq'X64' -and
        $env:REPOSITORY_PRIVATE-ceq'false' -and $env:FLITZ_EXPECTED_PARENT-ceq$script:expectedParent -and
        $env:FLITZ_EVENT_BEFORE-ceq$script:expectedParent -and $env:FLITZ_EVENT_CREATED-ceq'false' -and
        $env:FLITZ_EVENT_DELETED-ceq'false' -and $env:FLITZ_EVENT_FORCED-ceq'false' -and
        $env:FLITZ_EVENT_HEAD_COMMIT-ceq$env:GITHUB_SHA -and $env:FLITZ_EVENT_FIRST-ceq$env:GITHUB_SHA -and
        $env:FLITZ_EVENT_SECOND_NULL-ceq'true' -and $env:FLITZ_EXPECTED_HEAD-cmatch'\A[a-f0-9]{64}\z' -and
        $env:GITHUB_SHA-cne$script:expectedParent -and $env:GITHUB_SHA-ceq$env:FLITZ_EXPECTED_HEAD -and
        $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and
        $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/p0-private-cpu-exe-engineering.yml@refs/heads/main') 'EVENT_GATE'
    Require ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
        [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
        [Environment]::OSVersion.Version.Build-eq26100 -and [BitConverter]::IsLittleEndian) 'IMAGE_GATE'
    $script:phase='FIXED_STOCK'
    $pw='C:\Program Files\PowerShell\7'
    Require ([string]::Equals($PSHOME,$pw,[StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals([Environment]::ProcessPath,[IO.Path]::Combine($pw,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals([Management.Automation.PSObject].Assembly.Location,[IO.Path]::Combine($pw,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'SHELL_PATH'
    $vc='C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025'
    $bin=Join-Path $vc 'bin\Hostx64\x64'
    $vclib=Join-Path $vc 'lib\x64'
    $vcinc=Join-Path $vc 'include'
    $sdk='C:\Program Files (x86)\Windows Kits\10'
    $sdkbin=Join-Path $sdk 'bin\10.0.26100.0\x64'
    $licenseDir=Join-Path $sdk 'Licenses\10.0.26100.0'
    $ucrtlib=Join-Path $sdk 'Lib\10.0.26100.0\ucrt\x64'
    $umlib=Join-Path $sdk 'Lib\10.0.26100.0\um\x64'
    $ucrtinc=Join-Path $sdk 'Include\10.0.26100.0\ucrt'
    $sharedinc=Join-Path $sdk 'Include\10.0.26100.0\shared'
    $uminc=Join-Path $sdk 'Include\10.0.26100.0\um'
    $chains=[Collections.Generic.List[object]]::new()
    foreach($path in @($pw,$bin,$vclib,$vcinc,$sdkbin,$licenseDir,$ucrtlib,$umlib,$ucrtinc,$sharedinc,$uminc,'C:\Windows\System32')){
        foreach($row in (Dir-Chain $path)){$chains.Add($row)}
    }
    Require ($chains.Count-gt0 -and $chains.Count-le384) 'STOCK_DIRECTORY_ROSTER'
    $stockSpec=@(
        @('PWSH',(Join-Path $pw 'pwsh.exe'),1048576L,301344L,'d654a4b483453f5dde56c8529100387e3996023dce1c4b414156fdc0cc44b734'),
        @('SMA',(Join-Path $pw 'System.Management.Automation.dll'),33554432L,19674936L,'f650c1e47a91991bb2abea37f1cbd3bc73c17d28c096d91f25896f37e0c34fcf'),
        @('CL',(Join-Path $bin 'cl.exe'),33554432L,784232L,'d8c46a127d398eba987caecda686ec54f8563774535d364a784aaffac7daadee'),
        @('C1XX',(Join-Path $bin 'c1xx.dll'),33554432L,12583264L,'b81dee743af12f5447d091b132a15613e3ab28aeae69b3c16c708101a7926691'),
        @('C1_DLL',(Join-Path $bin 'c1.dll'),33554432L,3511608L,'afc642f7f1f8aa0b872ce021ad5539689425f2b6a8338bdf017063d069ea1f14'),
        @('C2',(Join-Path $bin 'c2.dll'),33554432L,12683576L,'edec5bd39cd78cf31137e7a387f94753dc69b5a1ed5a16725a61aa1bfbe67580'),
        @('SDK_LICENSE',(Join-Path $licenseDir 'sdk_license.rtf'),1048576L,248573L,'0f4a26ac9dc50066f8a1bfeaaf3f092d1b9e4791df5487b9f3c31e7c3dc4d7f5'),
        @('SDK_NOTICES',(Join-Path $licenseDir 'sdk_third_party_notices.rtf'),1048576L,22279L,'ebb6640a8246b39b70322c5cec9aad7a71e86ea7b86c9c604d3a7f3ff1b30e89'),
        @('LINK',(Join-Path $bin 'link.exe'),33554432L,3592544L,'5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276'),
        @('RC',(Join-Path $sdkbin 'rc.exe'),1048576L,55736L,'9e2ee68da28b3318f50a9f1008d64567a9b402bda384a007a9b71a3f16bd011b'),
        @('MT',(Join-Path $sdkbin 'mt.exe'),8388608L,1976744L,'fa74dd31612c78de40169599640fb955ef9ccb9f2dfabf80f100022ff1b8bc22'),
        @('OLDNAMES',(Join-Path $vclib 'oldnames.lib'),8388608L,150126L,'12d4d6b34cf13c22371ce765877fb746b545c01fff4747ea085f772cdc0ba048'),
        @('KERNEL32_LIB',(Join-Path $umlib 'kernel32.lib'),8388608L,311908L,'842f5ce7ad8cf5aab7491b791e7968d2be510ae93f4019d3311797289399d221'),
        @('MSVCPRT',(Join-Path $vclib 'msvcprt.lib'),33554432L,6280454L,'33036728ad5962dad8e28737d7c813790e760c17058765c9ac83bc9ed6a09793'),
        @('MSVCRT',(Join-Path $vclib 'msvcrt.lib'),16777216L,8163522L,'e61d5927b64d5448675b403b3cb43c33ae737237408cc18a8944da3d27b8acdb'),
        @('VCRUNTIME',(Join-Path $vclib 'vcruntime.lib'),16777216L,269956L,'54707f836c459a6bab635ca0f91f46f25bab88559b40c6d69ed36c7a1563481b'),
        @('UCRT',(Join-Path $ucrtlib 'ucrt.lib'),33554432L,285588L,'7ef4eac926bf597d2f243f16cdfed7e0db22cb3ca34a1d7e088a84c994a03d66'),
        @('USER32_LIB',(Join-Path $umlib 'user32.lib'),16777216L,170460L,'e86009160c44b11e57565e2eefa78d1e878dc12e50f760ef25bbea143b74a773'),
        @('CVTRES',(Join-Path $bin 'cvtres.exe'),1048576L,46536L,'3ff5863a972cfffd3761161d1ae70c2f663723e84c8c37b3a66661c765207c97')
    )
    $stock=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($spec in $stockSpec){
        $r=Open-Input $spec[0] $spec[1] $spec[2] $spec[3] $spec[4] '' 'STOCK_EXACT' $null
        Require ($r-is[pscustomobject]) 'STOCK_ROLE'
        $stock.Add($spec[0],$r)
        Write-Host ("RAM_EXE_FIXED_STOCK role={0} bytes={1} sha256={2}" -f $r.name,$r.mark.bytes,$r.sha)
    }
    Require ($stock.Count-eq19 -and $script:held.Count-eq19 -and $script:firstBytes-eq71113386L -and $script:hashes-eq19) 'STOCK_ROSTER'
    foreach($name in @('PWSH','CL','LINK','RC','MT','CVTRES')){Pe-X64 $stock[$name] 'EXE'}
    foreach($name in @('C1XX','C1_DLL','C2')){Pe-X64 $stock[$name] 'DLL'}
    Require ((Get-Item -LiteralPath ($stock['CL'].path)).VersionInfo.FileVersionRaw.ToString()-ceq'19.52.37032.0' -and
        (Get-Item -LiteralPath ($stock['LINK'].path)).VersionInfo.FileVersionRaw.ToString()-ceq'14.52.37032.0') 'TOOL_VERSION'
    foreach($name in @('MSVCPRT','MSVCRT','VCRUNTIME','OLDNAMES','UCRT','KERNEL32_LIB','USER32_LIB')){
        Archive-Magic $stock[$name]
    }
    $script:phase='EXACT_SOURCE'
    $sourceRoot=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
    Require ($sourceRoot.Length-le160 -and
        $sourceRoot.EndsWith('\FlitzRAM\FlitzRAM',[StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals($sourceRoot,$env:GITHUB_WORKSPACE,[StringComparison]::OrdinalIgnoreCase)) 'SOURCE_ROOT'
    foreach($path in @($sourceRoot,(Join-Path $sourceRoot 'research\adaptive_page'),(Join-Path $sourceRoot 'research\private_app_cpu'))){
        foreach($row in (Dir-Chain $path)){$chains.Add($row)}
    }
    Require ($chains.Count-le480) 'SOURCE_DIRECTORY_ROSTER'
    $projectSpec=@(
        @('research/adaptive_page/adaptive_page.hpp','HEADER',12501L,'66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8','e2b1df5a1988b23729718d82b203d9e0736b09d03122e06435373b430f6266a9'),
        @('research/adaptive_page/owned_adaptive_arena.hpp','HEADER',13064L,'2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78','d67ac631ffd10c3319004c95217249637b531a978c4609e20816f886a251cf79'),
        @('research/adaptive_page/owned_adaptive_buffer.hpp','HEADER',13051L,'5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b','cec30b6693aa1afd4bdfac9a5f2952f70fe691ffee2958fb72e45ea7f100f79d'),
        @('research/adaptive_page/owned_adaptive_page.hpp','HEADER',122892L,'5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd','d1b07efc71f41c3245512486535a74951f7f872673ce01aba77ed7273775898e'),
        @('research/private_app_cpu/ram_private_cpu_harness.hpp','HEADER',17153L,'53114f7f90649c50028378deabbb695091b1e41a87b86e64d766751a81a12528','da0aeb7870677a2b7a138a6fdd8926268408d31025499c4114840361481c36cf'),
        @('research/private_app_cpu/ram_private_cpu_main.cpp','TU',2466L,'6b6d35c06946b65d70d2a4d7cf4fc1f7b00dfc5dd85888ed181188f81f19e734','ad6a14b24713ef327fe5373a9d9de391c67b3943b66f2099e220c72c586fddcd'),
        @('research/private_app_cpu/ram_private_cpu_gui_win32.cpp','TU',20025L,'def2bd49fff38e41460426c9143efeaaf1ae444620f4bcc69fa02f8fa411c73d','e334260a2e64f274eafbc4c157317c0e3edd92320787e5cfb02d1ce55600d84b'),
        @('research/private_app_cpu/ram_private_cpu_view_model.hpp','HEADER',11385L,'80120479ca8155aea0bca5166799774853f3a0981fe26d943bbd636ea78711a3','d21bef1ef4972bb829ad3e68025fd0a23638c71589ab312461e78c5460f6229c'),
        @('research/private_app_cpu/ram_private_cpu_worker_bridge.hpp','HEADER',12152L,'65f35607d6ed3017838f3a5644e21f2a9b92e8c83087911af546fead1873fa0a','afb4c347e7e5d5f0dd1651c94e4bb15f0bcc2f3e5e9828585639a1a53cb1200a'),
        @('research/private_app_cpu/ram_private_cpu_worker_win32.hpp','HEADER',4322L,'7352665cef9340fe3568b552cac2f75611e2d72ffeff50cd8bf1d5c674e6e313','cd22f805ee15a5421742bde466caab19a4633b8f18ba5f9e5c738d8923f90d2b')
    )
    $project=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($spec in $projectSpec){
        $path=Source-Path $sourceRoot $spec[0]
        $role=[pscustomobject]@{path=$spec[0];kind=$spec[1];bytes=$spec[2];sha=$spec[3];git256=$spec[4]}
        $r=Open-Input $spec[0] $path 1048576L $spec[2] $spec[3] $spec[4] 'FIRST_PARTY_SOURCE_EXACT' $role
        Require ($r-is[pscustomobject]) 'PROJECT_ROLE'
        $project.Add($spec[0],$r)
        Write-Host ("RAM_EXE_SOURCE path={0} kind={1} bytes={2} sha256={3} git256={4}" -f $role.path,$role.kind,$role.bytes,$role.sha,$role.git256)
    }
    Require ($project.Count-eq10 -and $script:held.Count-eq29 -and $script:firstBytes-eq71342397L -and
             $script:hashes-eq29 -and $script:nativeHashes-eq10) 'PROJECT_ROSTER'
    $edges=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($edge in @(
        'research/adaptive_page/owned_adaptive_arena.hpp|research/adaptive_page/owned_adaptive_buffer.hpp',
        'research/adaptive_page/owned_adaptive_buffer.hpp|research/adaptive_page/owned_adaptive_page.hpp',
        'research/adaptive_page/owned_adaptive_page.hpp|research/adaptive_page/adaptive_page.hpp',
        'research/private_app_cpu/ram_private_cpu_harness.hpp|research/adaptive_page/owned_adaptive_arena.hpp',
        'research/private_app_cpu/ram_private_cpu_main.cpp|research/private_app_cpu/ram_private_cpu_harness.hpp',
        'research/private_app_cpu/ram_private_cpu_gui_win32.cpp|research/private_app_cpu/ram_private_cpu_worker_win32.hpp',
        'research/private_app_cpu/ram_private_cpu_view_model.hpp|research/private_app_cpu/ram_private_cpu_harness.hpp',
        'research/private_app_cpu/ram_private_cpu_worker_bridge.hpp|research/private_app_cpu/ram_private_cpu_view_model.hpp',
        'research/private_app_cpu/ram_private_cpu_worker_win32.hpp|research/private_app_cpu/ram_private_cpu_worker_bridge.hpp'
    )){Require ($edges.Add($edge)) 'EDGE_DUPLICATE'}
    Require ($edges.Count-eq9) 'EDGE_ROSTER'
    $targets=@(
        [pscustomobject]@{name='console';tu='research/private_app_cpu/ram_private_cpu_main.cpp';subsystem=3;headers=@('research/adaptive_page/adaptive_page.hpp','research/adaptive_page/owned_adaptive_arena.hpp','research/adaptive_page/owned_adaptive_buffer.hpp','research/adaptive_page/owned_adaptive_page.hpp','research/private_app_cpu/ram_private_cpu_harness.hpp')},
        [pscustomobject]@{name='gui';tu='research/private_app_cpu/ram_private_cpu_gui_win32.cpp';subsystem=2;headers=@('research/adaptive_page/adaptive_page.hpp','research/adaptive_page/owned_adaptive_arena.hpp','research/adaptive_page/owned_adaptive_buffer.hpp','research/adaptive_page/owned_adaptive_page.hpp','research/private_app_cpu/ram_private_cpu_harness.hpp','research/private_app_cpu/ram_private_cpu_view_model.hpp','research/private_app_cpu/ram_private_cpu_worker_bridge.hpp','research/private_app_cpu/ram_private_cpu_worker_win32.hpp')}
    )
    $roots=@(
        [pscustomobject]@{kind='VC';path=$vcinc},
        [pscustomobject]@{kind='UCRT';path=$ucrtinc},
        [pscustomobject]@{kind='SDK_SHARED';path=$sharedinc},
        [pscustomobject]@{kind='SDK_UM';path=$uminc}
    )
    $headers=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $headerParents=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $script:phase='OWN_OUTPUT'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP)
    Require ($temp.Length-le160 -and [string]::Equals($temp,$env:RUNNER_TEMP,[StringComparison]::OrdinalIgnoreCase)) 'TEMP_ROOT'
    $tempChain=Dir-Chain $temp
    $outRoot=Join-Path $temp 'flitz-ram-private-cpu-exe-out-r1'
    $scratch=Join-Path $temp 'flitz-ram-private-cpu-exe-scratch-r1'
    Require (-not(Test-Path -LiteralPath $outRoot) -and -not(Test-Path -LiteralPath $scratch) -and
        -not[string]::Equals($outRoot,$scratch,[StringComparison]::OrdinalIgnoreCase)) 'OUTPUT_ABSENCE'
    $null=New-Item -ItemType Directory -Path $outRoot -ErrorAction Stop
    $null=New-Item -ItemType Directory -Path $scratch -ErrorAction Stop
    $outChain=Dir-Chain $outRoot;$scratchChain=Dir-Chain $scratch
    $fixedEnv=@{SystemRoot='C:\Windows';WINDIR='C:\Windows';SystemDrive='C:';
        PATH=($bin+';'+$sdkbin+';C:\Windows\System32;C:\Windows');TEMP=$scratch;TMP=$scratch;VSLANG='1033'}
    $expected=[Collections.Generic.List[string]]::new()
    $objects=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $executables=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $scratchCount=Scratch-Roster $scratch $scratchChain
    Require ($scratchCount-eq0) 'SCRATCH_FRESH'
    Output-Roster $outRoot $outChain ($expected.ToArray())
    foreach($target in $targets){
        $script:phase='COMPILE_'+$target.name.ToUpperInvariant()
        $script:ordinal++
        Check-InputMarks;Repeat-Chains $chains;Repeat-Chains $tempChain
        foreach($chain in $headerParents.Values){Repeat-Chains $chain}
        $null=Scratch-Roster $scratch $scratchChain
        Output-Roster $outRoot $outChain ($expected.ToArray())
        $tu=$project[$target.tu];$objectName=$target.name+'.obj';$objectPath=Join-Path $outRoot $objectName
        $argv=@('/nologo','/c','/TP','/std:c++20','/Zc:__cplusplus','/permissive-','/utf-8','/X','/W4','/WX','/EHsc','/MD','/O2','/GS','/sdl','/guard:cf','/showIncludes','/FC',
                ('/I'+$vcinc),('/I'+$ucrtinc),('/I'+$sharedinc),('/I'+$uminc),('/Fo'+$objectPath),$tu.path)
        $direct=Invoke-Fixed ($stock['CL'].path) $argv $scratch $fixedEnv 120000 2097152
        $stdoutBytes=$script:utf8.GetBytes($direct.stdout);$stderrBytes=$script:utf8.GetBytes($direct.stderr)
        Require ($stdoutBytes.Length-eq$direct.outBytes -and $stderrBytes.Length-eq$direct.errBytes) 'DIRECT_ENCODING'
        Write-Host ("RAM_EXE_COMPILE_DIRECT role={0} rc={1} stdout_bytes={2} stdout_sha256={3} stderr_bytes={4} stderr_sha256={5} natural=1 dual_eof=1 direct_retired=1" -f
            $target.name,$direct.code,$direct.outBytes,(Sha $stdoutBytes),$direct.errBytes,(Sha $stderrBytes))
        Check-InputMarks;Repeat-Chains $chains;Repeat-Chains $tempChain
        $null=Scratch-Roster $scratch $scratchChain
        if($direct.code-ne0 -and $target.name-ceq'gui'){
            Observe-GuiCompileFailure $direct $target $project $roots
        }
        Require ($direct.code-eq0) 'COMPILE_RESULT'
        $expected.Add($objectName)
        Output-Roster $outRoot $outChain ($expected.ToArray())
        $obj=Open-Generated $objectName $objectPath 33554432L
        $raw=Read-GeneratedOnce $obj
        try{
            Write-Host ("RAM_EXE_OBJECT role={0} bytes={1} sha256={2}" -f $target.name,$obj.mark.bytes,$obj.sha)
            $coff=Read-Coff $raw
            Write-Host ("RAM_EXE_COFF role={0} sections={1} directive_bytes={2} directive_sha256={3} directive_tokens={4}" -f
                $target.name,$coff.sections,$coff.directiveBytes,$coff.directiveSha,$coff.directives.Count)
        }finally{[Array]::Clear($raw,0,$raw.Length)}
        $objects.Add($target.name,$obj)
        $relation=Parse-PrivateCpuIncludes $direct $tu $sourceRoot $project $edges $roots
        Require ($relation.project.Count-eq$target.headers.Count) 'PROJECT_TARGET_COUNT'
        foreach($needed in $target.headers){Require ($relation.project.Contains($needed)) 'PROJECT_TARGET_EDGE'}
        $headerPaths=[string[]]::new($relation.stock.Count);$relation.stock.Keys.CopyTo($headerPaths,0)
        [Array]::Sort($headerPaths,[StringComparer]::OrdinalIgnoreCase)
        foreach($headerPath in $headerPaths){
            $kind=$relation.stock[$headerPath]
            if($headers.ContainsKey($headerPath)){
                $held=$headers[$headerPath]
                Require ($held.role.kind-ceq$kind -and (Same-Mark $held.mark (Path-Mark $held.path $false))) 'HEADER_REPEAT_MARK'
                continue
            }
            $root=@($roots|Where-Object {$_.kind-ceq$kind})
            Require ($root.Count-eq1 -and $headerPath.StartsWith($root[0].path+'\',[StringComparison]::OrdinalIgnoreCase)) 'HEADER_ROOT'
            $parentPath=[IO.Path]::GetDirectoryName($headerPath)
            if(-not$headerParents.ContainsKey($parentPath)){
                Require ($headerParents.Count-lt256) 'HEADER_PARENT_CAP'
                $headerParents.Add($parentPath,(Dir-Chain $parentPath))
            }
            $relative=$headerPath.Substring($root[0].path.Length+1)
            $id='H'+$script:headerCount.ToString('D4',[Globalization.CultureInfo]::InvariantCulture)
            $role=[pscustomobject]@{kind=$kind;relative=$relative}
            $held=Open-Input $id $headerPath 8388608L 0L '' '' 'POST_OBSERVED_HEADER' $role
            $headers.Add($headerPath,$held)
            Write-Host ("RAM_EXE_HEADER role={0} kind={1} relative={2} bytes={3} sha256={4} custody=POST_OBSERVED_ONLY" -f
                $id,$kind,$relative,$held.mark.bytes,$held.sha)
        }
        Write-Host ("RAM_EXE_INCLUDE role={0} project_headers={1} stock_unique={2} include_lines={3} fixed_parent_relative={4} stderr_basename={5}" -f
            $target.name,$relation.project.Count,$relation.stock.Count,$relation.count,$relation.parentRelative,[int]$relation.stderrName)
    }
    Require ($objects.Count-eq2 -and $script:directCount-eq2 -and $headers.Count-eq$script:headerCount) 'COMPILE_ROSTER'
    foreach($target in $targets){
        $script:phase='LINK_'+$target.name.ToUpperInvariant()
        $script:ordinal++
        Check-InputMarks;Repeat-Chains $chains;Repeat-Chains $tempChain
        foreach($chain in $headerParents.Values){Repeat-Chains $chain}
        $null=Scratch-Roster $scratch $scratchChain
        Output-Roster $outRoot $outChain ($expected.ToArray())
        $obj=$objects[$target.name]
        Require ($obj.stream.Length-eq$obj.mark.bytes -and (Same-Mark $obj.mark (Path-Mark $obj.path $false))) 'OBJECT_HELD'
        $exeName=$target.name+'.exe';$mapName=$target.name+'.map'
        $exePath=Join-Path $outRoot $exeName;$mapPath=Join-Path $outRoot $mapName
        $libNames=@('MSVCPRT','MSVCRT','VCRUNTIME','OLDNAMES','UCRT','KERNEL32_LIB')
        if($target.name-ceq'gui'){$libNames+=@('USER32_LIB')}
        $libraries=@(foreach($name in $libNames){$stock[$name]})
        $subsystem=if($target.subsystem-eq3){'/SUBSYSTEM:CONSOLE'}else{'/SUBSYSTEM:WINDOWS'}
        $argv=@('/NOLOGO','/MACHINE:X64','/WX','/INCREMENTAL:NO','/NODEFAULTLIB','/DYNAMICBASE','/HIGHENTROPYVA','/NXCOMPAT','/GUARD:CF',
                '/MANIFEST:EMBED',"/MANIFESTUAC:level='asInvoker' uiAccess='false'",$subsystem,'/VERBOSE:LIB',
                ('/MAP:'+$mapPath),('/OUT:'+$exePath),$obj.path)
        foreach($r in $libraries){$argv+=@($r.path)}
        $direct=Invoke-Fixed ($stock['LINK'].path) $argv $scratch $fixedEnv 120000 8388608
        $stdoutBytes=$script:utf8.GetBytes($direct.stdout);$stderrBytes=$script:utf8.GetBytes($direct.stderr)
        Require ($stdoutBytes.Length-eq$direct.outBytes -and $stderrBytes.Length-eq$direct.errBytes) 'DIRECT_ENCODING'
        Write-Host ("RAM_EXE_LINK_DIRECT role={0} rc={1} stdout_bytes={2} stdout_sha256={3} stderr_bytes={4} stderr_sha256={5} natural=1 dual_eof=1 direct_retired=1 explicit_libs={6}" -f
            $target.name,$direct.code,$direct.outBytes,(Sha $stdoutBytes),$direct.errBytes,(Sha $stderrBytes),$libraries.Count)
        Check-InputMarks;Repeat-Chains $chains;Repeat-Chains $tempChain
        foreach($chain in $headerParents.Values){Repeat-Chains $chain}
        $null=Scratch-Roster $scratch $scratchChain
        Require ($direct.code-eq0 -and $direct.errBytes-eq0) 'LINK_RESULT'
        $expected.Add($exeName);$expected.Add($mapName)
        Output-Roster $outRoot $outChain ($expected.ToArray())
        $exe=Open-Generated $exeName $exePath 16777216L;$raw=Read-GeneratedOnce $exe
        try{
            Write-Host ("RAM_EXE_IMAGE role={0} bytes={1} sha256={2}" -f $target.name,$exe.mark.bytes,$exe.sha)
            $pe=Read-EngineeringPe $raw $target.subsystem
            Write-Host ("RAM_EXE_PE role={0} sections={1} subsystem={2} mitigation_bits={3} normal_dlls={4} symbols={5} delay={6} manifest_bytes={7} manifest_sha256={8} manifest_language={9} asInvoker=1 uiAccess=0 tls_present={10} load_config_present={11}" -f
                $target.name,$pe.sections,$pe.subsystem,$pe.mitigationBits,$pe.imports.rows.Count,$pe.imports.symbols,$pe.imports.delay,
                $pe.manifest.bytes,$pe.manifest.sha,$pe.manifest.language,[int]$pe.tls,[int]$pe.loadConfig)
            foreach($row in $pe.imports.rows){
                Write-Host ("RAM_EXE_IMPORT_DLL role={0} dll={1} symbols={2}" -f $target.name,$row.dll,$row.symbols.Count)
                foreach($sym in $row.symbols){Write-Host ("RAM_EXE_IMPORT_SYMBOL role={0} dll={1} key={2}" -f $target.name,$row.dll,$sym)}
            }
        }finally{[Array]::Clear($raw,0,$raw.Length)}
        $executables.Add($target.name,$exe)
        $map=Open-Generated $mapName $mapPath 8388608L;$mapRaw=Read-GeneratedOnce $map
        try{Write-Host ("RAM_EXE_MAP role={0} bytes={1} sha256={2}" -f $target.name,$map.mark.bytes,$map.sha)}
        finally{[Array]::Clear($mapRaw,0,$mapRaw.Length)}
        $trace=Link-Trace $direct $libraries
        $memberRows=[Collections.Generic.List[string]]::new()
        foreach($row in $trace.selected){
            $member=[Convert]::ToHexString($script:utf8.GetBytes($row.member)).ToLowerInvariant()
            $symbol=[Convert]::ToHexString($script:utf8.GetBytes($row.symbol)).ToLowerInvariant()
            $memberRows.Add($row.role+'|'+$member+'|'+$symbol)
            if($memberRows.Count-le32){
                Write-Host ("RAM_EXE_TRACE_SAMPLE role={0} lib_role={1} member_hex={2} symbol_hex={3}" -f $target.name,$row.role,$member,$symbol)
            }
        }
        $traceSha=Sha ($script:utf8.GetBytes($memberRows-join([string][char]10)))
        Write-Host ("RAM_EXE_LINK_TRACE role={0} searched={1} observed_pairs={2} pair_sha256={3} unknown_lines={4} unknown_first={5} unknown_first_bytes={6} unknown_first_sha256={7} member_relation=UNASSESSED" -f
            $target.name,$trace.searched.Count,$trace.selected.Count,$traceSha,$trace.unknown,$trace.unknownFirst,$trace.unknownFirstBytes,$trace.unknownFirstSha)
    }
    $script:phase='FINAL_REPEAT'
    Require ($script:directCount-eq4 -and $script:ordinal-eq4 -and $objects.Count-eq2 -and $executables.Count-eq2 -and
             $script:generated.Count-eq6 -and $script:generatedHashes-eq6 -and $script:held.Count-eq(29+$headers.Count)) 'FINAL_ROSTER'
    Repeat-Inputs;Repeat-Generated;Repeat-Chains $chains;Repeat-Chains $tempChain
    foreach($chain in $headerParents.Values){Repeat-Chains $chain}
    $scratchCount=Scratch-Roster $scratch $scratchChain
    Output-Roster $outRoot $outChain ($expected.ToArray())
    Require ($script:hashes-eq(2*$script:held.Count) -and $script:hashBytes-eq(2L*$script:firstBytes) -and
             $script:nativeHashes-eq20 -and $script:generatedHashes-eq12 -and $script:generatedReadBytes-eq(2L*$script:generatedFirst) -and
             $script:buildWatch.ElapsedMilliseconds-lt600000) 'FINAL_REPEAT'
    $decision=0
}catch{
    Write-Host ("FLITZ_RAM_PRIVATE_CPU_EXE_ENGINEERING_R1 HOLD phase={0} direct={1} unknown_direct={2}" -f $script:phase,$script:directCount,[int]$script:unknownDirect)
    $reason=$_.Exception.Message
    if($reason-cmatch'\A[A-Z_]{1,48}\z'){Write-Host ('RAM_EXE_REASON '+$reason)}
    else{Write-Host ('RAM_EXE_EXCEPTION_CLASS '+$_.Exception.GetType().Name)}
}finally{
    if(-not$script:unknownDirect){
        $script:closed=$script:openKnown -and $script:auxClosed
        for($i=$script:owned.Count-1;$i-ge0;$i--){
            try{
                $owned=$script:owned[$i].stream
                if($null-eq$owned){$script:closed=$false;continue}
                $script:owned[$i].stream=$null
                $owned.Dispose()
            }catch{$decision=78;$script:closed=$false}
        }
    }
}
if($decision-eq0 -and $script:closed){
    Write-Host ("FLITZ_RAM_PRIVATE_CPU_EXE_ENGINEERING_R1 PASS direct=4 compile=2 link=2 objects=2 exe=2 map=2 fixed_stock=19 source=10 post_observed_headers={0} header_bytes={1} input_hashes={2} input_hash_bytes={3} source_native_hashes=20 generated_hashes=12 generated_bytes={4} known_managed_retire=1 scratch_top_dirs={5} member_relation=UNASSESSED rights=UNASSESSED runtime=UNASSESSED target=0 package=0 driver=0 system_ram=0 device=0" -f
        $script:headerCount,$script:headerBytes,$script:hashes,$script:hashBytes,$script:generatedFirst,$scratchCount)
    return 0
}
Write-Host ("RAM_EXE_ENGINEERING_FINAL HOLD known_managed_retire={0} unknown_direct={1}" -f [int]$script:closed,[int]$script:unknownDirect)
return 78
