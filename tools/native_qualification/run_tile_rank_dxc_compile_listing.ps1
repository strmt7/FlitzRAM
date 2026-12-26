# Original nonshipping standard hosted stock DXC tile-rank compile/listing research.
# Exactly eight fixed DXC compiler children, no CL/LINK/FXC, shader/device/runtime, signing policy or artifact upload.
Microsoft.PowerShell.Core\Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Need([bool]$ok,[string]$reason){if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed admission predicate')}}
# Original fixed public push bridge. The existing manual route remains explicit.
function Pulse-HoldBytes([string]$path,[string]$role,[int]$cap){
    Need ([IO.Path]::GetFullPath($path) -ceq $path) 'pulse canonical path'
    Parents $path
    $f=[IO.FileInfo]::new($path);$stamp=Stamp $f
    Need ($f.Length -gt 0 -and $f.Length -le $cap) 'pulse bounded extent'
    $s=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        Need ($s.Length -eq $f.Length) 'pulse held extent'
        $body=[byte[]]::new([int]$s.Length);$s.ReadExactly($body,0,$body.Length)
        Need ($s.ReadByte() -eq -1 -and (Stamp $f) -ceq $stamp) 'pulse held EOF and stamp'
        $sha=(Byte-Receipt $body).sha256
        $row=[ordered]@{role=$role;bytes=$body.Length;sha256=$sha;stamp=$stamp;repeat=$false}
        $script:held.Add([ordered]@{file=$f;stream=$s;row=$row})
        return ,([ordered]@{body=$body;row=$row})
    }catch{$s.Dispose();throw}
}
function Pulse-JsonClosed($value,[int]$depth){
    $script:pulseNodes++
    Need ($depth -le 32 -and $script:pulseNodes -le 200000) 'pulse bounded event tree'
    switch($value.ValueKind){
        ([System.Text.Json.JsonValueKind]::Object){
            $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach($property in $value.EnumerateObject()){
                Need ($property.Name.Length -le 1024 -and $names.Add($property.Name)) 'pulse unique JSON member'
                Pulse-JsonClosed $property.Value ($depth+1)
            }
        }
        ([System.Text.Json.JsonValueKind]::Array){
            foreach($item in $value.EnumerateArray()){Pulse-JsonClosed $item ($depth+1)}
        }
        ([System.Text.Json.JsonValueKind]::String){}
        ([System.Text.Json.JsonValueKind]::Number){
            $numeric=0.0
            Need ($value.TryGetDouble([ref]$numeric) -and [double]::IsFinite($numeric)) 'pulse finite JSON number'
        }
        ([System.Text.Json.JsonValueKind]::True){}
        ([System.Text.Json.JsonValueKind]::False){}
        ([System.Text.Json.JsonValueKind]::Null){}
        default{Need $false 'pulse fixed JSON kind'}
    }
}
function Pulse-Event($value,[string]$head,[string]$before){
    Need ($value.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) 'pulse JSON event object'
    $repo=$value.GetProperty('repository')
    Need ($repo.ValueKind -eq [System.Text.Json.JsonValueKind]::Object -and
          (JText $repo 'full_name') -ceq 'strmt7/FlitzRAM' -and
          (JText $repo 'visibility') -ceq 'public' -and
          $repo.GetProperty('private').ValueKind -eq [System.Text.Json.JsonValueKind]::False -and
          (JText ($repo.GetProperty('owner')) 'login') -ceq 'strmt7') 'pulse exact public repository'
    Need ((JText $value 'ref') -ceq 'refs/heads/main' -and
          (JText $value 'before') -ceq $before -and (JText $value 'after') -ceq $head) 'pulse exact event transition'
    foreach($name in @('created','deleted','forced')){
        Need ($value.GetProperty($name).ValueKind -eq [System.Text.Json.JsonValueKind]::False) 'pulse ordinary push flags'
    }
    $commits=$value.GetProperty('commits');$last=$value.GetProperty('head_commit')
    Need ($commits.ValueKind -eq [System.Text.Json.JsonValueKind]::Array -and $commits.GetArrayLength() -eq 1 -and
          $last.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) 'pulse singleton event'
    $first=$commits[0]
    Need ((JText $first 'id') -ceq $head -and (JText $last 'id') -ceq $head -and
          $first.GetProperty('distinct').ValueKind -eq [System.Text.Json.JsonValueKind]::True -and
          $last.GetProperty('distinct').ValueKind -eq [System.Text.Json.JsonValueKind]::True) 'pulse singleton identity'
    # All authority values are independently type-checked and exact above.
    # This closed ASCII projection compares semantic authority, not unrelated
    # payload members or cross-host JSON formatting; both local raw bodies
    # retain independent exact held receipts.
    $authority=@(
        'flitz-ram-tile-dxc-event-authority/2',
        ('repository='+(JText $repo 'full_name')),
        ('visibility='+(JText $repo 'visibility')),
        ('private='+$repo.GetProperty('private').GetBoolean().ToString().ToLowerInvariant()),
        ('owner='+(JText ($repo.GetProperty('owner')) 'login')),
        ('ref='+(JText $value 'ref')),
        ('before='+(JText $value 'before')),
        ('after='+(JText $value 'after')),
        ('created='+$value.GetProperty('created').GetBoolean().ToString().ToLowerInvariant()),
        ('deleted='+$value.GetProperty('deleted').GetBoolean().ToString().ToLowerInvariant()),
        ('forced='+$value.GetProperty('forced').GetBoolean().ToString().ToLowerInvariant()),
        ('commit_count='+$commits.GetArrayLength().ToString([Globalization.CultureInfo]::InvariantCulture)),
        ('commit_id='+(JText $first 'id')),
        ('commit_distinct='+$first.GetProperty('distinct').GetBoolean().ToString().ToLowerInvariant()),
        ('head_commit_id='+(JText $last 'id')),
        ('head_commit_distinct='+$last.GetProperty('distinct').GetBoolean().ToString().ToLowerInvariant())
    )
    $body=[Text.Encoding]::ASCII.GetBytes(([string]::Join("`n",[string[]]$authority)+"`n"))
    Need ($body.Length -gt 0 -and $body.Length -le 1024) 'pulse canonical authority extent'
    return (Byte-Receipt $body).sha256
}
function Pulse-AuthorityBytes([byte[]]$body,[string]$head,[string]$before){
    Need ($body.Length -gt 0 -and $body.Length -le 4MB) 'pulse bounded event bytes'
    $options=[System.Text.Json.JsonDocumentOptions]::new();$options.MaxDepth=32
    $doc=[System.Text.Json.JsonDocument]::Parse([Text.UTF8Encoding]::new($false,$true).GetString($body),$options)
    try{
        $script:pulseNodes=0
        Pulse-JsonClosed $doc.RootElement 0
        return (Pulse-Event $doc.RootElement $head $before)
    }finally{$doc.Dispose()}
}
function Pulse-AuthorityControls{
    $head='1111111111111111111111111111111111111111111111111111111111111111';$before='2222222222222222222222222222222222222222222222222222222222222222'
    $row='{"id":"HEAD","distinct":true}'.Replace('HEAD',$head)
    $compact='{"repository":{"full_name":"strmt7/FlitzRAM","visibility":"public","private":false,"owner":{"login":"strmt7"}},"ref":"refs/heads/main","before":"BEFORE","after":"HEAD","created":false,"deleted":false,"forced":false,"commits":[ROW],"head_commit":ROW}'.Replace('BEFORE',$before).Replace('HEAD',$head).Replace('ROW',$row)
    $other='{"irrelevant":{"flag":true},"head_commit":ROW,"commits":[ROW],"forced":false,"deleted":false,"created":false,"after":"HEAD","before":"BEFORE","ref":"refs/heads/main","repository":{"owner":{"login":"strmt7"},"private":false,"visibility":"public","full_name":"strmt7/FlitzRAM"}}'.Replace('BEFORE',$before).Replace('HEAD',$head).Replace('ROW',$row).Replace(',',",`r`n ")
    $expected='9db42272d424fe364b0e1e981c7966b995bfa96f6369e9d6412ef0861b52c50b'
    $first=[Text.Encoding]::UTF8.GetBytes($compact);$second=[Text.Encoding]::UTF8.GetBytes($other)
    Need ((Byte-Receipt $first).sha256 -cne (Byte-Receipt $second).sha256 -and
          (Pulse-AuthorityBytes $first $head $before) -ceq $expected -and
          (Pulse-AuthorityBytes $second $head $before) -ceq $expected) 'pulse canonical positive controls'
    $cases=@(
        @($compact.Replace('"login":"strmt7"','"login":"other"'),'pulse exact public repository'),
        @($compact.Replace('"private":false','"private":true'),'pulse exact public repository'),
        @($compact.Replace('"ref":"refs/heads/main"','"ref":"refs/heads/other"'),'pulse exact event transition'),
        @($compact.Replace('"forced":false','"forced":true'),'pulse ordinary push flags'),
        @($compact.Replace('"distinct":true','"distinct":false'),'pulse singleton identity'),
        @($compact.Replace('"commits":['+$row+']','"commits":['+$row+','+$row+']'),'pulse singleton event'),
        @($compact.Replace('"forced":false','"forced":false,"forced":false'),'pulse unique JSON member'),
        @($compact.Insert(1,'"irrelevant":1e9999,'),'pulse finite JSON number')
    )
    $refusals=0
    foreach($case in $cases){
        $saved=$script:result.predicate;$refused=$false
        Need ($case[0] -cne $compact) 'pulse authority control changed body'
        try{[void](Pulse-AuthorityBytes ([Text.Encoding]::UTF8.GetBytes($case[0])) $head $before)}
        catch{
            $observed=$script:result.predicate;$script:result.predicate=$saved
            Need ($observed -ceq $case[1]) 'pulse authority control exact predicate'
            $refused=$true
        }
        Need $refused 'pulse authority control refusal'
        $refusals++
    }
    Need ($refusals -eq 8) 'pulse authority controls exact count'
    $script:result['pulseAuthorityControls']=[ordered]@{positive=2;refusals=8;authoritySHA256=$expected;rawDifferent=$true}
}
function Pulse-Admission{
    $before='d98b89f054a2423e0c729f85b06b46526ff6fc3fae8d6040c27c4b91ffb05935'
    $beforeTree='bfc116d33a9ba45cc7e2f08a4c9641e50c325aef80c243fd6cbee5f4b9c862ef'
    Need ($env:GITHUB_EVENT_NAME -ceq 'push' -and $env:GITHUB_ACTIONS -ceq 'true' -and
          $env:GITHUB_REPOSITORY -ceq 'strmt7/FlitzRAM' -and $env:GITHUB_ACTOR -ceq 'strmt7' -and
          $env:GITHUB_TRIGGERING_ACTOR -ceq 'strmt7' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and
          $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:REPOSITORY_PRIVATE -ceq 'false' -and
          $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:RUNNER_OS -ceq 'Windows' -and
          $env:RUNNER_ARCH -ceq 'X64' -and $env:GITHUB_JOB -ceq 'qualify-tile-dxc-push' -and
          $env:GITHUB_WORKFLOW_REF -ceq 'strmt7/FlitzRAM/.github/workflows/flitz-d3d12-tile-dxc-compile-listing-pulse.yml@refs/heads/main' -and
          $env:GITHUB_SHA -cmatch '^[0-9a-f]{64}$' -and $env:GITHUB_SHA -cne $before -and
          $env:GITHUB_SHA -cne ('0'*64) -and $env:GITHUB_WORKFLOW_SHA -ceq $env:GITHUB_SHA -and
          $env:EXPECTED_MAIN -ceq $env:GITHUB_SHA -and $env:GITHUB_RUN_ID -cmatch '^[1-9][0-9]{0,19}$' -and
          [string]::IsNullOrEmpty($env:GH_TOKEN) -and [string]::IsNullOrEmpty($env:GITHUB_TOKEN)) 'pulse exact owner public Windows job'
    Need ($env:FLITZ_TILE_PULSE_SCHEMA -ceq 'flitz-ram-tile-dxc-pulse/2' -and
          $env:FLITZ_TILE_PULSE_RUN -ceq $env:GITHUB_RUN_ID -and $env:FLITZ_TILE_PULSE_ATTEMPT -ceq '1' -and
          $env:FLITZ_TILE_PULSE_HEAD -ceq $env:GITHUB_SHA -and $env:FLITZ_TILE_PULSE_BEFORE -ceq $before -and
          $env:FLITZ_TILE_PULSE_BEFORE_TREE -ceq $beforeTree -and
          $env:FLITZ_TILE_PULSE_TREE -cmatch '^[0-9a-f]{64}$' -and $env:FLITZ_TILE_PULSE_TREE -cne ('0'*64) -and
          $env:FLITZ_TILE_PULSE_EVENT_RAW -cmatch '^[0-9a-f]{64}$' -and
          $env:FLITZ_TILE_PULSE_EVENT_AUTHORITY -cmatch '^[0-9a-f]{64}$' -and
          $env:FLITZ_TILE_PULSE_DIFF -cmatch '^[0-9a-f]{64}$' -and
          $env:FLITZ_TILE_PULSE_SOURCE -cmatch '^[0-9a-f]{64}$') 'pulse closed same-run Linux receipt'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
    $eventPath=[IO.Path]::GetFullPath($env:GITHUB_EVENT_PATH)
    Need ($eventPath.StartsWith($temp+'\',[StringComparison]::OrdinalIgnoreCase)) 'pulse event strictly within runner temp'
    $event=Pulse-HoldBytes $eventPath 'pulse/event' 4MB
    Pulse-AuthorityControls
    $eventAuthority=Pulse-AuthorityBytes $event.body $env:GITHUB_SHA $before
    Need ($eventAuthority -ceq $env:FLITZ_TILE_PULSE_EVENT_AUTHORITY) 'pulse same canonical event authority'
    $repo=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\')
    $sourcePaths=@(
        '.gitattributes',
        '.github/workflows/flitz-d3d12-tile-dxc-compile-listing-pulse.yml',
        '.github/workflows/flitz-d3d12-tile-dxc-compile-listing.yml',
        'LICENSING.md',
        'tools/ci/test_tile_dxc_public_pulse.py',
        'tools/ci/tile_dxc_public_pulse.py',
        'tools/native_qualification/run_tile_rank_dxc_compile_listing.ps1'
    )
    $digestRows=[Text.StringBuilder]::new()
    foreach($relative in $sourcePaths){
        $path=[IO.Path]::Combine($repo,$relative.Replace('/','\'))
        $source=Pulse-HoldBytes $path ('pulse/source/'+$relative) 512KB
        Need ([Array]::IndexOf($source.body,[byte]0) -lt 0 -and [Array]::IndexOf($source.body,[byte]13) -lt 0) 'pulse exact LF source'
        $native=Tile-BlobHash $source.body
        $size=$source.body.Length.ToString([Globalization.CultureInfo]::InvariantCulture)
        [void]$digestRows.Append($relative+"`t100644`t"+$size+"`t"+$source.row.sha256+"`t"+$native+"`n")
    }
    $sourceDigest=(Byte-Receipt ([Text.Encoding]::ASCII.GetBytes($digestRows.ToString()))).sha256
    Need ($sourcePaths.Count -eq 7 -and $sourceDigest -ceq $env:FLITZ_TILE_PULSE_SOURCE) 'pulse exact seven same checkout source rows'
    $script:result['pulse']=[ordered]@{schema='flitz-ram-tile-dxc-pulse/2';run=$env:GITHUB_RUN_ID;attempt=1;head=$env:GITHUB_SHA;before=$before;
        tree=$env:FLITZ_TILE_PULSE_TREE;beforeTree=$beforeTree;linuxEventSHA256=$env:FLITZ_TILE_PULSE_EVENT_RAW;
        windowsEventSHA256=$event.row.sha256;eventAuthoritySHA256=$eventAuthority;
        rawEventEqual=($event.row.sha256 -ceq $env:FLITZ_TILE_PULSE_EVENT_RAW);diffSHA256=$env:FLITZ_TILE_PULSE_DIFF;
        sourceSHA256=$sourceDigest;sourceRows=7;eventAndSourceHeld=$true;sourceScope='SAME_RUN_IMMUTABLE_HEAD'}
}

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
        $f.DirectoryName -ceq $script:work -and $f.Name -cin (Tile-OutputNames)) 'exact private tile output file'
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
        Need ($script:outputOwners.Count -lt 16) 'closed sixteen generated file owner observations'
        $script:outputOwners.Add($f.Name,$ob)
    }
    $script:result.outputOwnerObservation=$null
}
function Stage-Census([string]$work,[string]$owner,[string[]]$names){
    $fixed=Tile-OutputNames
    Need ($names.Count -le 16 -and $names.Count%2 -eq 0) 'bounded exact tile output roster'
    for($i=0;$i -lt $names.Count;$i++){Need ($names[$i] -ceq $fixed[$i]) 'closed ordered tile output roster'}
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
    $fixed=Tile-OutputNames;$ordinal=$script:outputs.Count
    $expectedCap=if($ordinal%2 -eq 0){1MB}else{4MB}
    Need ($ordinal -lt $fixed.Count -and $name -ceq $fixed[$ordinal] -and
        $cap -eq $expectedCap) 'exact ordered tile output role and bound'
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
# Child-only fixed environment: the parent keeps its own authenticated workflow
# context, but no inherited host selectors or credentials enter a compiler child.
function Tile-EnvironmentSpec([string]$sdkBin,[string]$system32,[string]$work){
    Need ($sdkBin -ceq 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64' -and
          $system32 -ceq 'C:\Windows\System32' -and
          $work.Length -ge 4 -and $work.Length -le 240 -and
          $work -cmatch '^[A-Za-z]:\\[^\\].*$' -and
          $work -cnotmatch '[;\x00-\x1f]' -and !$work.EndsWith('\')) 'tile exact child environment roots'
    Need ([IO.Path]::IsPathFullyQualified($work) -and
          [IO.Path]::GetFullPath($work) -ceq $work) 'tile exact child environment roots'
    return ,([ordered]@{
        SystemRoot='C:\Windows';WINDIR='C:\Windows';PATH=$sdkBin+';'+$system32
        TMP=$work;TEMP=$work;VSLANG='1033';INCLUDE='';LIB='';LIBPATH=''
    })
}
function Tile-CheckEnvironment($environment,$expected){
    $keys=[string[]]@($environment.Keys)
    $names=[string[]]@('SystemRoot','WINDIR','PATH','TMP','TEMP','VSLANG','INCLUDE','LIB','LIBPATH')
    Need ($environment.Count -eq $names.Count -and $expected.Count -eq $names.Count -and
          $keys.Count -eq $names.Count) 'tile exact child environment whitelist'
    foreach($name in $names){
        Need ($name -cin $keys -and $expected.Contains($name) -and
              $environment[$name] -is [string] -and
              $environment[$name] -ceq $expected[$name]) 'tile exact child environment whitelist'
    }
}
function Tile-InstallEnvironment($environment,[string]$sdkBin,[string]$system32,[string]$work){
    $expected=Tile-EnvironmentSpec $sdkBin $system32 $work
    $environment.Clear()
    foreach($name in $expected.Keys){$environment.Add([string]$name,[string]$expected[$name])}
    Tile-CheckEnvironment $environment $expected
    return ,$expected
}
function Tile-EnvironmentCopy($expected){
    $copy=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach($name in $expected.Keys){$copy.Add([string]$name,[string]$expected[$name])}
    return ,$copy
}
function Tile-EnvironmentRefusal($environment,$expected){
    $saved=$script:result.predicate;$observed=$false
    try{Tile-CheckEnvironment $environment $expected}
    catch [InvalidOperationException]{$observed=$script:result.predicate -ceq 'tile exact child environment whitelist'}
    $script:result.predicate=$saved
    Need $observed 'tile environment fixture expected refusal'
}
function Tile-EnvironmentControls{
    # Authored dictionaries only: no host environment read, process or file.
    $sdk='C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
    $system='C:\Windows\System32';$work='D:\synthetic\stage'
    $fake=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $fake.Add('GH_TOKEN','authored-not-a-secret');$fake.Add('Path','authored-fallback')
    $fake.Add('USERPROFILE','authored-unrelated')
    $expected=Tile-InstallEnvironment $fake $sdk $system $work
    Need ($fake.Count -eq 9 -and !$fake.ContainsKey('GH_TOKEN') -and !$fake.ContainsKey('Path') -and
          !$fake.ContainsKey('USERPROFILE') -and
          $fake['PATH'] -ceq ($sdk+';'+$system) -and $fake['TMP'] -ceq $work -and $fake['TEMP'] -ceq $work) 'tile authored environment reconstruction'
    $refused=0
    foreach($name in $expected.Keys){
        $bad=Tile-EnvironmentCopy $expected;$bad[$name]='authored-wrong-value'
        Tile-EnvironmentRefusal $bad $expected;$refused++
    }
    for($i=0;$i -lt 5;$i++){
        $bad=Tile-EnvironmentCopy $expected
        switch($i){
            0{[void]$bad.Remove('LIBPATH')}
            1{$bad.Add('GH_TOKEN','authored-not-a-secret')}
            2{[void]$bad.Remove('PATH');$bad.Add('Path',$expected['PATH'])}
            3{[void]$bad.Remove('VSLANG');$bad.Add('GITHUB_TOKEN','authored-not-a-secret')}
            4{$bad.Add('Path',$expected['PATH'])}
        }
        Tile-EnvironmentRefusal $bad $expected;$refused++
    }
    $rootRefused=0
    $badRoots=@(
        @('C:\synthetic\sdk',$system,$work),
        @($sdk,'C:\synthetic\system32',$work),
        @($sdk,$system,'relative\stage'),
        @($sdk,$system,'D:\synthetic;fallback\stage'),
        @($sdk,$system,'D:\synthetic\..\stage'),
        @($sdk,$system,'D:\synthetic\stage\')
    )
    foreach($tuple in $badRoots){
        $saved=$script:result.predicate;$observed=$false
        try{[void](Tile-EnvironmentSpec $tuple[0] $tuple[1] $tuple[2])}
        catch [InvalidOperationException]{$observed=$script:result.predicate -ceq 'tile exact child environment roots'}
        $script:result.predicate=$saved
        Need $observed 'tile environment fixture expected refusal';$rootRefused++
    }
    Need ($refused -eq 14 -and $rootRefused -eq 6) 'tile authored environment fixture census'
    return ,([ordered]@{positive=1;whitelistRefusals=14;rootRefusals=6;exactVariables=9;
        syntheticOnly=$true;hostEnvironmentRead='NO';child='NO';fileIo='NO'})
}
function Run-Direct([string]$role,[string]$path,[string[]]$arguments,[int]$milliseconds,[int]$cap){
    $profiles=Tile-Profiles
    $ordinal=$script:directRows.Count
    Need ($ordinal -lt $profiles.Count -and $role -ceq $profiles[$ordinal].role -and
          $milliseconds -eq 120000 -and $cap -eq 32768 -and
          $script:result.shaders.Count -eq $ordinal -and $script:outputs.Count -eq 2*$ordinal) 'exact tile direct ordinal and successful predecessor'
    $p=$profiles[$ordinal]
    Need ($script:currentStock.ContainsKey('sdk-bin/dxc.exe') -and
          $path -ceq $script:currentStock['sdk-bin/dxc.exe'].file.FullName) 'only exact held stock DXC direct tool'
    Same-Strings $arguments (Tile-Arguments $p $script:work $script:shader)
    # No shell, response file, profile, actor PATH lookup, HLSL execution or retry.
    # Prior stock role census is metadata; no other compiler or linker runs.
    $row=[ordered]@{role=$role;pid=$null;birthUtcTicks=$null;rc=$null;directExit='UNASSESSED';dualEOF='UNASSESSED';stdout=$null;stderr=$null;diagnostics=@();diagnosticDecode='UNASSESSED';diagnosticRowsTruncated=$false;childEnvironment='UNASSESSED'}
    $script:directRows.Add($row)
    $script:result.phase='direct-'+$role
    Repeat-Admission
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName=$path;$si.WorkingDirectory=$script:work
    foreach($arg in $arguments){$si.ArgumentList.Add($arg)}
    $si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true;$si.CreateNoWindow=$true
    # Only the ProcessStartInfo child dictionary changes. No host environment
    # mutation, implicit PATH lookup or unverified fallback.
    $expectedEnvironment=Tile-InstallEnvironment $si.Environment $script:roots['sdk-bin'] $script:roots['system32'] $script:work
    Tile-CheckEnvironment $si.Environment $expectedEnvironment
    $row.childEnvironment='EXACT_NINE_FIXED_PARENT_PRESTART'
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
            Tile-PollOutputExtent $p
            Need ($watch.ElapsedMilliseconds -lt $milliseconds) 'unknown original direct or stream retirement'
            [Threading.Thread]::Sleep(3)
        }
        $row.rc=$child.ExitCode;$row.directExit='OBSERVED';$row.dualEOF='OBSERVED'
        Need ($watch.ElapsedMilliseconds -le $milliseconds) 'exact direct deadline'
        $ob=Captured $o;$eb=Captured $e
        $row.stdout=Byte-Receipt $ob;$row.stderr=Byte-Receipt $eb
        for($i=0;$i -lt $ordinal;$i++){Need ($script:directRows[$i].pid -ne $row.pid -or $script:directRows[$i].birthUtcTicks -cne $row.birthUtcTicks) 'distinct exact fresh direct process identity'}
        if($row.rc -ne 0 -or $ob.Length -ne 0 -or $eb.Length -ne 0){
            Typed-Diagnostics $ob $eb $row
            Need $false 'tile direct compiler HOLD'
        }
        return ,([ordered]@{stdout=$ob;stderr=$eb;identity=$row})
    }finally{
        # Only known direct natural termination and both original EOF may
        # dispose the Process wrapper. Unknown is sticky; no late signal or
        # successor. No claim about all implicit stock child descendants.
        if($null -ne $child -and $row.directExit -ceq 'OBSERVED' -and $row.dualEOF -ceq 'OBSERVED'){$child.Dispose()}
    }
}
# Original finite tile-profile metadata grammar. No vendor implementation, bitcode
# validator, COM reflection, device or loader admission. A future mismatch
# remains HOLD; no alternate profile, compiler, extra binding or fallback.
function Tile-Profile([int]$width,[int]$stage){
    Need ($width -cin @(128,256) -and $stage -ge 1 -and $stage -le 4) 'tile fixed profile'
    [string[]]$srv=@();[string[]]$uav=@()
    switch($stage){
        1{$srv=@('input_order','rank_values');$uav=@('lane_digit','lane_before','tile_histogram','tile_status')}
        2{$srv=@('tile_histogram','tile_status');$uav=@('tile_before','bin_total','bin_status')}
        3{$srv=@('bin_total','bin_status');$uav=@('bin_base','base_status')}
        4{$srv=@('input_order','rank_values','lane_digit','lane_before','tile_histogram','tile_before','bin_total',
                'bin_base','tile_status','bin_status','base_status');$uav=@('output_order','destination_by_input','scatter_status')}
    }
    $role='tile-l{0}-s{1}' -f $width,$stage
    return ,([ordered]@{width=$width;stage=$stage;role=$role;srv=$srv;uav=$uav;
        dxil=$role+'.dxil';listing=$role+'.txt'})
}
function Tile-Profiles{
    $p=[Collections.Generic.List[object]]::new()
    foreach($width in @(128,256)){foreach($stage in @(1,2,3,4)){$p.Add((Tile-Profile $width $stage))}}
    Need ($p.Count -eq 8) 'tile fixed profile'
    return ,$p.ToArray()
}
function Tile-OutputNames{
    $names=[Collections.Generic.List[string]]::new()
    foreach($p in (Tile-Profiles)){$names.Add($p.dxil);$names.Add($p.listing)}
    return ,$names.ToArray()
}
function Tile-Arguments($p,[string]$work,[string]$shader){
    return ,([string[]]@('-T','cs_6_0','-E','main','-HV','2021','-Ges','-WX','-O3',
        '-D',('FLITZ_TILE_LANES='+$p.width),'-D',('FLITZ_TILE_STAGE='+$p.stage),
        '-Fo',[IO.Path]::Combine($work,$p.dxil),'-Fc',[IO.Path]::Combine($work,$p.listing),$shader))
}
function Tile-U32([byte[]]$b,[long]$at){
    Need ($at -ge 0 -and $at -le ($b.Length-4) -and [BitConverter]::IsLittleEndian) 'tile fixed bounded field'
    return [BitConverter]::ToUInt32($b,[int]$at)
}
function Tile-Bytes([byte[]]$b,[long]$at,[byte[]]$expected){
    Need ($at -ge 0 -and $at -le ($b.Length-$expected.Length)) 'tile fixed bounded field'
    for($i=0;$i -lt $expected.Length;$i++){if($b[$at+$i] -ne $expected[$i]){return $false}}
    return $true
}
function Tile-Zero([byte[]]$b,[long]$at,[long]$length){
    Need ($at -ge 0 -and $length -ge 0 -and $at -le ($b.Length-$length)) 'tile fixed bounded field'
    for($i=0;$i -lt $length;$i++){if($b[$at+$i] -ne 0){return $false}}
    return $true
}
function Tile-PlainHash([byte[]]$b,[long]$at){
    Need ($at -ge 0 -and $at -le ($b.Length-16)) 'tile fixed bounded field'
    $nonzero=$false;$nonpreview=$false
    for($i=0;$i -lt 16;$i++){
        if($b[$at+$i] -ne 0){$nonzero=$true}
        if($b[$at+$i] -ne 2){$nonpreview=$true}
    }
    return ($nonzero -and $nonpreview)
}
function Tile-ProgramFrame([byte[]]$b,[long]$at,[long]$length){
    # The outer part and local program frame must both close fully. The
    # bitcode magic/length/padding are structural only, never an LLVM reader.
    Need ($length -ge 28 -and $length%4 -eq 0 -and $at -ge 0 -and
          $at -le ($b.Length-$length)) 'tile program frame'
    Need ((Tile-U32 $b $at) -eq 327776 -and (Tile-U32 $b ($at+4)) -eq ($length/4) -and
          (Tile-U32 $b ($at+8)) -eq 1279875140 -and (Tile-U32 $b ($at+12)) -eq 256 -and
          (Tile-U32 $b ($at+16)) -eq 16) 'tile program frame'
    $n=[long](Tile-U32 $b ($at+20));$available=$length-24
    Need ($n -ge 4 -and $n -le $available -and ($available-$n) -le 3 -and
          (Tile-U32 $b ($at+24)) -eq [uint32]3737142082 -and
          (Tile-Zero $b ($at+24+$n) ($available-$n))) 'tile program frame'
    return $n
}
function Tile-Binding([byte[]]$b,[long]$at,[uint32]$kind,[uint32]$resource,[uint32]$slot){
    Need ((Tile-U32 $b $at) -eq $kind -and (Tile-U32 $b ($at+4)) -eq 0 -and
          (Tile-U32 $b ($at+8)) -eq $slot -and (Tile-U32 $b ($at+12)) -eq $slot -and
          (Tile-U32 $b ($at+16)) -eq $resource -and (Tile-U32 $b ($at+20)) -eq 0) 'tile PSV bindings'
}
function Tile-Container([byte[]]$b,$p){
    Need ($b.Length -ge 60 -and $b.Length -le 1MB -and
          (Tile-Bytes $b 0 ([byte[]]@(68,88,66,67))) -and (Tile-PlainHash $b 4) -and
          (Tile-U32 $b 20) -eq 1 -and (Tile-U32 $b 24) -eq $b.Length -and
          (Tile-U32 $b 28) -eq 7) 'tile container header'
    $names=@('SFI0','ISG1','OSG1','PSV0','STAT','HASH','DXIL')
    $parts=[Collections.Generic.List[object]]::new()
    $next=60L
    for($i=0;$i -lt $names.Count;$i++){
        $off=[long](Tile-U32 $b (32+4*$i))
        Need ($off -eq $next -and $off%4 -eq 0 -and $off -le ($b.Length-8) -and
              (Tile-Bytes $b $off ([Text.Encoding]::ASCII.GetBytes($names[$i])))) 'tile part table'
        $size=[long](Tile-U32 $b ($off+4))
        Need ($size -gt 0 -and $size%4 -eq 0 -and $size -le ($b.Length-$off-8)) 'tile part table'
        $parts.Add([ordered]@{name=$names[$i];offset=$off;bytes=$size})
        $next=$off+8+$size
    }
    Need ($next -eq $b.Length) 'tile part table'
    Need ($parts[0].bytes -eq 8 -and (Tile-Zero $b ($parts[0].offset+8) 8)) 'tile feature/signature shape'
    foreach($i in @(1,2)){
        $at=$parts[$i].offset+8
        Need ($parts[$i].bytes -eq 8 -and (Tile-U32 $b $at) -eq 0 -and
              (Tile-U32 $b ($at+4)) -eq 8) 'tile feature/signature shape'
    }
    $count=1+$p.srv.Count+$p.uav.Count;$psv=$parts[3].offset+8
    Need ($parts[3].bytes -eq (80+24*$count)) 'tile PSV extent'
    Need ((Tile-U32 $b $psv) -eq 52 -and (Tile-Zero $b ($psv+4) 16) -and
          (Tile-U32 $b ($psv+20)) -eq 0 -and (Tile-U32 $b ($psv+24)) -eq [uint32]::MaxValue -and
          (Tile-U32 $b ($psv+28)) -eq 5 -and (Tile-Zero $b ($psv+32) 8) -and
          (Tile-U32 $b ($psv+40)) -eq $p.width -and (Tile-U32 $b ($psv+44)) -eq 1 -and
          (Tile-U32 $b ($psv+48)) -eq 1 -and (Tile-U32 $b ($psv+52)) -eq 1) 'tile PSV runtime/group'
    Need ((Tile-U32 $b ($psv+56)) -eq $count -and (Tile-U32 $b ($psv+60)) -eq 24) 'tile PSV bindings'
    $at=$psv+64;Tile-Binding $b $at 2 13 0;$at+=24
    for($slot=0;$slot -lt $p.srv.Count;$slot++){
        Tile-Binding $b $at 5 12 $slot;$at+=24
    }
    for($slot=0;$slot -lt $p.uav.Count;$slot++){
        Tile-Binding $b $at 8 12 $slot;$at+=24
    }
    Need ((Tile-U32 $b $at) -eq 8 -and (Tile-Bytes $b ($at+4) ([byte[]]@(0,109,97,105,110,0,0,0))) -and
          (Tile-U32 $b ($at+12)) -eq 0) 'tile PSV string closure'
    $stat=Tile-ProgramFrame $b ($parts[4].offset+8) $parts[4].bytes
    $ha=$parts[5].offset+8
    Need ($parts[5].bytes -eq 20 -and (Tile-U32 $b $ha) -eq 0 -and
          (Tile-PlainHash $b ($ha+4))) 'tile shader hash shape'
    $declaredHash=[Convert]::ToHexString($b,[int]($ha+4),16).ToLowerInvariant()
    $il=Tile-ProgramFrame $b ($parts[6].offset+8) $parts[6].bytes
    return ,([ordered]@{profile='cs_6_0';width=$p.width;stage=$p.stage;parts=$parts.ToArray();
        srv=$p.srv.Count;uav=$p.uav.Count;bindingCount=$count;psvBytes=$parts[3].bytes;
        group=@($p.width,1,1);statBitcodeBytes=$stat;shaderBitcodeBytes=$il;
        declaredShaderHash=$declaredHash;hashRecomputed='NO';fullValidator='UNASSESSED'})
}
function Tile-OneLine([string[]]$lines,[string]$pattern,[string]$predicate){
    $found=-1
    for($i=0;$i -lt $lines.Count;$i++){
        if($lines[$i] -cmatch $pattern){Need ($found -eq -1) $predicate;$found=$i}
    }
    Need ($found -ge 0) $predicate
    return $found
}
function Tile-Block([string[]]$lines,[int]$first,[int]$end){
    Need ($first -ge 0 -and $first -lt $end -and $end -le $lines.Count -and
          ($end-$first) -le 64) 'tile listing buffer definitions'
    $out=[Collections.Generic.List[string]]::new()
    for($i=$first+1;$i -lt $end;$i++){
        if($lines[$i] -cmatch '^;\s*$'){continue}
        $out.Add($lines[$i])
    }
    return ,$out.ToArray()
}
function Tile-Listing([byte[]]$b,$p,$shape){
    # Fixed textual metadata rows only. Never return arbitrary disassembler
    # text, source path or LLVM instructions. This is not a full reflection.
    Need ($b.Length -gt 0 -and $b.Length -le 4MB) 'tile listing extent'
    try{$text=[Text.UTF8Encoding]::new($false,$true).GetString($b)}
    catch [Text.DecoderFallbackException]{Need $false 'tile listing encoding'}
    Need ($text -cnotmatch '[^\x09\x0a\x0d\x20-\x7e]') 'tile listing encoding'
    $text=$text.Replace(([string][char]13+[char]10),[string][char]10)
    Need (!$text.Contains([char]13) -and $text.EndsWith([string][char]10,[StringComparison]::Ordinal)) 'tile listing encoding'
    [string[]]$lines=$text.Split([char]10)
    Need ($lines.Count -gt 0 -and $lines.Count -le 200001) 'tile listing extent'
    foreach($line in $lines){Need ($line.Length -le 16384) 'tile listing extent'}
    $groupPattern='^;\s*NumThreads=\({0},1,1\)\s*$' -f $p.width
    $groupAt=Tile-OneLine $lines '^;\s*NumThreads=' 'tile listing group/hash'
    $computeAt=Tile-OneLine $lines '^;\s*Compute Shader\s*$' 'tile listing group/hash'
    $hashAt=Tile-OneLine $lines '^;\s*shader hash:' 'tile listing group/hash'
    $hashPattern='^;\s*shader hash:\s*'+$shape.declaredShaderHash+'\s*$'
    Need ($lines[$groupAt] -cmatch $groupPattern -and $computeAt -lt $groupAt -and
          $lines[$hashAt] -cmatch $hashPattern) 'tile listing group/hash'
    $definitions=Tile-OneLine $lines '^;\s*Buffer Definitions:' 'tile listing headers'
    $table=Tile-OneLine $lines '^;\s*Resource Bindings:' 'tile listing headers'
    Need ($definitions -lt $table -and $table+4 -lt $lines.Count -and
          $lines[$definitions] -cmatch '^;\s*Buffer Definitions:\s*$' -and
          $lines[$table] -cmatch '^;\s*Resource Bindings:\s*$') 'tile listing headers'
    $cb=Tile-OneLine $lines '^;\s*cbuffer\s+' 'tile listing buffer definitions'
    Need ($cb -gt $definitions -and $cb -lt $table -and
          $lines[$cb] -cmatch '^;\s*cbuffer\s+TileControl\s*$') 'tile listing buffer definitions'
    $defAt=[Collections.Generic.List[int]]::new()
    for($i=0;$i -lt $lines.Count;$i++){
        if($lines[$i] -cmatch '^;\s*Resource bind info for '){$defAt.Add($i)}
    }
    [string[]]$resources=@($p.srv)+@($p.uav)
    Need ($defAt.Count -eq $resources.Count -and $defAt.Count -gt 0 -and
          $defAt[0] -gt $cb -and $defAt[$defAt.Count-1] -lt $table) 'tile listing buffer definitions'
    $cbRows=Tile-Block $lines $cb $defAt[0]
    Need ($cbRows.Count -eq 13 -and $cbRows[0] -cmatch '^;\s*\{\s*$' -and
          $cbRows[1] -cmatch '^;\s*struct\s+[A-Za-z0-9_.$]{1,80}\s*$' -and
          $cbRows[2] -cmatch '^;\s*\{\s*$' -and $cbRows[11] -cmatch
          '^;\s*\}\s+TileControl;\s*;\s*Offset:\s*0\s+Size:\s*32\s*$' -and
          $cbRows[12] -cmatch '^;\s*\}\s*$') 'tile listing buffer definitions'
    $fields=@('ordinal_count','tile_count','key_offset','digit_shift','table_count','lane_count','reserved0','reserved1')
    for($i=0;$i -lt $fields.Count;$i++){
        $pattern='^;\s*uint\s+{0};\s*;\s*Offset:\s*{1}\s*$' -f $fields[$i],(4*$i)
        Need ($cbRows[$i+3] -cmatch $pattern) 'tile listing buffer definitions'
    }
    for($i=0;$i -lt $resources.Count;$i++){
        $pattern='^;\s*Resource bind info for '+$resources[$i]+'\s*$'
        Need ($lines[$defAt[$i]] -cmatch $pattern) 'tile listing buffer definitions'
        $end=if($i+1 -lt $defAt.Count){$defAt[$i+1]}else{$table}
        $rows=Tile-Block $lines $defAt[$i] $end
        Need ($rows.Count -eq 3 -and $rows[0] -cmatch '^;\s*\{\s*$' -and
              $rows[1] -cmatch '^;\s*uint\s+\$Element;\s*;\s*Offset:\s*0\s+Size:\s*4\s*$' -and
              $rows[2] -cmatch '^;\s*\}\s*$') 'tile listing buffer definitions'
    }
    Need ($lines[$table+1] -cmatch '^;\s*$' -and
          $lines[$table+2] -cmatch '^;\s*Name\s+Type\s+Format\s+Dim\s+ID\s+HLSL\s+Bind\s+Count\s*$' -and
          $lines[$table+3] -cmatch '^;\s*-+\s+-+\s+-+\s+-+\s+-+\s+-+\s+-+\s*$') 'tile listing headers'
    $at=$table+4
    $expected=[Collections.Generic.List[object]]::new()
    $expected.Add(@('TileControl','cbuffer','NA','NA','CB0','cb0','1'))
    for($i=0;$i -lt $p.srv.Count;$i++){
        $expected.Add(@($p.srv[$i],'texture','struct','r/o',('T'+$i),('t'+$i),'1'))
    }
    for($i=0;$i -lt $p.uav.Count;$i++){
        $expected.Add(@($p.uav[$i],'UAV','struct','r/w',('U'+$i),('u'+$i),'1'))
    }
    Need ($at+$expected.Count -lt $lines.Count) 'tile listing bindings'
    foreach($row in $expected){
        Need ($lines[$at].StartsWith(';',[StringComparison]::Ordinal)) 'tile listing bindings'
        $tokens=$lines[$at].Substring(1).Trim() -split '\s+'
        Need ($tokens.Count -eq $row.Count) 'tile listing bindings'
        for($i=0;$i -lt $row.Count;$i++){Need ($tokens[$i] -ceq $row[$i]) 'tile listing bindings'}
        $at++
    }
    Need ($lines[$at] -cmatch '^;\s*$' -and $expected.Count -eq $shape.bindingCount) 'tile listing bindings'
    return ,([ordered]@{group=@($p.width,1,1);cbufferBytes=32;cbufferSlot='cb0';
        fieldCount=8;structuredStride=4;srv=$p.srv.Count;uav=$p.uav.Count;
        bindingCount=$expected.Count;declaredShaderHashMatched=$true;
        rawListing='NOT_EXPORTED';fullReflection='UNASSESSED'})
}
function Tile-BlobHash([byte[]]$b){
    $head=[Text.Encoding]::ASCII.GetBytes(('blob '+$b.Length+[char]0))
    $h=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try{
        $h.AppendData($head);$h.AppendData($b)
        return [Convert]::ToHexString($h.GetHashAndReset()).ToLowerInvariant()
    }finally{$h.Dispose()}
}
# Authored nonexecutable structural controls: synthetic frame bytes include
# only the four-byte bitcode marker, never a valid executable shader.
function Tile-SyntheticListing($p,$shape){
    $lines=[Collections.Generic.List[string]]::new()
    $lines.Add(';');$lines.Add('; shader hash: '+$shape.declaredShaderHash)
    $lines.Add('; Compute Shader');$lines.Add(('; NumThreads=({0},1,1)' -f $p.width))
    $lines.Add('; Buffer Definitions:');$lines.Add(';');$lines.Add('; cbuffer TileControl')
    $lines.Add('; {');$lines.Add(';   struct TileControl');$lines.Add(';   {')
    $names=@('ordinal_count','tile_count','key_offset','digit_shift','table_count','lane_count','reserved0','reserved1')
    for($i=0;$i -lt $names.Count;$i++){
        $lines.Add((';       uint {0}; ; Offset: {1}' -f $names[$i],(4*$i)))
    }
    $lines.Add(';   } TileControl; ; Offset: 0 Size: 32');$lines.Add('; }');$lines.Add(';')
    foreach($name in (@($p.srv)+@($p.uav))){
        $lines.Add('; Resource bind info for '+$name);$lines.Add('; {')
        $lines.Add(';   uint $Element; ; Offset: 0 Size: 4')
        $lines.Add('; }');$lines.Add(';')
    }
    $lines.Add('; Resource Bindings:');$lines.Add(';')
    $lines.Add('; Name Type Format Dim ID HLSL Bind Count')
    $lines.Add('; ---- ---- ---- ---- ---- ---- ----')
    $lines.Add('; TileControl cbuffer NA NA CB0 cb0 1')
    for($i=0;$i -lt $p.srv.Count;$i++){
        $lines.Add(('; {0} texture struct r/o T{1} t{1} 1' -f $p.srv[$i],$i))
    }
    for($i=0;$i -lt $p.uav.Count;$i++){
        $lines.Add(('; {0} UAV struct r/w U{1} u{1} 1' -f $p.uav[$i],$i))
    }
    $lines.Add(';')
    return ([string]::Join([string][char]10,$lines.ToArray())+[char]10)
}
function Tile-ExpectRefusal([string]$kind,[byte[]]$b,$p,$shape,[string]$predicate){
    $saved=$script:result.predicate;$observed=$false
    try{
        if($kind -ceq 'container'){[void](Tile-Container $b $p)}
        elseif($kind -ceq 'listing'){[void](Tile-Listing $b $p $shape)}
        else{Need $false 'tile fixture kind'}
    }catch [InvalidOperationException]{$observed=$script:result.predicate -ceq $predicate}
    $script:result.predicate=$saved
    Need $observed 'tile fixture expected refusal'
}
function Tile-Controls{
    $pins=@(
        @(128,1,464,'a1477da9df6d1602cf6bdafd6dbd810adb560dd77cbb86ea69d9f8b50d78a498',
          '445842430101010101010101010101010101010101000000d0010000070000003c0000004c0000005c0000006c0000006c01000090010000ac01000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630f8000000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000800000000100000001000000010000000700000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c00000000000000080000000000000002000000020000000c00000000000000080000000000000003000000030000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(128,2,440,'b5d4539769f899b78e1652f76a34a10ab261b1f5dde5000b787c3fdb4c1d04d5',
          '445842430101010101010101010101010101010101000000b8010000070000003c0000004c0000005c0000006c00000054010000780100009401000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630e0000000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000800000000100000001000000010000000600000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c00000000000000080000000000000002000000020000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(128,3,416,'c8d016c3a9099080cd61d4f91de97159d3aee9f6c18bba223fa86907cb9e6197',
          '445842430101010101010101010101010101010101000000a0010000070000003c0000004c0000005c0000006c0000003c010000600100007c01000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630c8000000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000800000000100000001000000010000000500000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(128,4,656,'8565cc914e2cba564a7172dbaa5e340c9d3d9ab2743517aa5341712057619ead',
          '44584243010101010101010101010101010101010100000090020000070000003c0000004c0000005c0000006c0000002c020000500200006c02000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630b8010000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000800000000100000001000000010000000f00000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000050000000000000002000000020000000c00000000000000050000000000000003000000030000000c00000000000000050000000000000004000000040000000c00000000000000050000000000000005000000050000000c00000000000000050000000000000006000000060000000c00000000000000050000000000000007000000070000000c00000000000000050000000000000008000000080000000c00000000000000050000000000000009000000090000000c0000000000000005000000000000000a0000000a0000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c00000000000000080000000000000002000000020000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(256,1,464,'09ae5e0a278a31f12b54c44ee8bc238386e9db2e1dc092c0cfdfb03425402e0e',
          '445842430101010101010101010101010101010101000000d0010000070000003c0000004c0000005c0000006c0000006c01000090010000ac01000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630f8000000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000000100000100000001000000010000000700000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c00000000000000080000000000000002000000020000000c00000000000000080000000000000003000000030000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(256,2,440,'6114098741822fd48002277d05d4985fd8a99c35b83a967f948581a1d5bcc136',
          '445842430101010101010101010101010101010101000000b8010000070000003c0000004c0000005c0000006c00000054010000780100009401000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630e0000000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000000100000100000001000000010000000600000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c00000000000000080000000000000002000000020000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(256,3,416,'fb9fb2d33aa2a16578a7145e4dac057c8d35cdf3f05450a3c57557f94a28e46d',
          '445842430101010101010101010101010101010101000000a0010000070000003c0000004c0000005c0000006c0000003c010000600100007c01000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630c8000000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000000100000100000001000000010000000500000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de'),
        @(256,4,656,'f07a406217ab857016baad4bd6a88fecdf23dadf588797485b156c2d92c83158',
          '44584243010101010101010101010101010101010100000090020000070000003c0000004c0000005c0000006c0000002c020000500200006c02000053464930080000000000000000000000495347310800000000000000080000004f53473108000000000000000800000050535630b8010000340000000000000000000000000000000000000000000000ffffffff050000000000000000000000000100000100000001000000010000000f00000018000000020000000000000000000000000000000d00000000000000050000000000000000000000000000000c00000000000000050000000000000001000000010000000c00000000000000050000000000000002000000020000000c00000000000000050000000000000003000000030000000c00000000000000050000000000000004000000040000000c00000000000000050000000000000005000000050000000c00000000000000050000000000000006000000060000000c00000000000000050000000000000007000000070000000c00000000000000050000000000000008000000080000000c00000000000000050000000000000009000000090000000c0000000000000005000000000000000a0000000a0000000c00000000000000080000000000000000000000000000000c00000000000000080000000000000001000000010000000c00000000000000080000000000000002000000020000000c0000000000000008000000006d61696e00000000000000535441541c00000060000500070000004458494c0001000010000000040000004243c0de484153481400000000000000030405060708090a0b0c0d0e0f1011124458494c1c00000060000500070000004458494c0001000010000000040000004243c0de')
    )
    # Compare authored listing mutations by exact ordinal string values,
    # never linguistic equivalence (notably a final NUL).
    $mutationProbe='tile-fixture-mutation-probe'
    $mutationNul=$mutationProbe+[char]0
    Need ([string]::Equals($mutationProbe,$mutationProbe,[StringComparison]::Ordinal) -and
          ![string]::Equals($mutationNul,$mutationProbe,[StringComparison]::Ordinal) -and
          $mutationNul.Length -eq ($mutationProbe.Length+1) -and $mutationNul[-1] -eq [char]0) 'tile ordinal mutation controls'
    $legacyCultureNulDifferent=($mutationNul -cne $mutationProbe)
    $profileNegative=0;$containerPositive=0;$listingPositive=0
    $containerNegative=0;$listingNegative=0
    foreach($bad in @(@(64,1),@(128,0),@(256,5))){
        $saved=$script:result.predicate;$observed=$false
        try{[void](Tile-Profile $bad[0] $bad[1])}
        catch [InvalidOperationException]{$observed=$script:result.predicate -ceq 'tile fixed profile'}
        $script:result.predicate=$saved
        Need $observed 'tile fixture expected refusal';$profileNegative++
    }
    foreach($pin in $pins){
        $p=Tile-Profile $pin[0] $pin[1]
        $good=[Convert]::FromHexString($pin[4])
        Need ($good.Length -eq $pin[2] -and (Byte-Receipt $good).sha256 -ceq $pin[3]) 'tile fixture body pin'
        $shape=Tile-Container $good $p;$containerPositive++
        Need ($shape.width -eq $p.width -and $shape.stage -eq $p.stage -and $shape.parts.Count -eq 7 -and
              $shape.psvBytes -eq (80+24*(1+$p.srv.Count+$p.uav.Count)) -and
              $shape.statBitcodeBytes -eq 4 -and $shape.shaderBitcodeBytes -eq 4) 'tile fixture positive shape'
        $listing=Tile-SyntheticListing $p $shape
        $listBytes=[Text.Encoding]::ASCII.GetBytes($listing)
        $proof=Tile-Listing $listBytes $p $shape;$listingPositive++
        Need ($proof.cbufferBytes -eq 32 -and $proof.structuredStride -eq 4 -and
              $proof.bindingCount -eq $shape.bindingCount -and $proof.declaredShaderHashMatched) 'tile fixture positive listing'
        $mutations=@(
            @(0,'tile container header'),@(28,'tile container header'),@(32,'tile part table'),
            @(68,'tile feature/signature shape'),
            @(($shape.parts[3].offset+8+40),'tile PSV runtime/group'),
            @(($shape.parts[3].offset+8+64),'tile PSV bindings'),
            @(($shape.parts[5].offset+8),'tile shader hash shape'),
            @(($shape.parts[6].offset+8+24),'tile program frame')
        )
        foreach($m in $mutations){
            [byte[]]$bad=$good.Clone();$at=[int]$m[0];$bad[$at]=[byte]($bad[$at] -bxor 1)
            Tile-ExpectRefusal 'container' $bad $p $shape $m[1];$containerNegative++
        }
        [byte[]]$short=$good[0..($good.Length-2)]
        Tile-ExpectRefusal 'container' $short $p $shape 'tile container header';$containerNegative++
        $lf=[string][char]10
        $listingMutations=@(
            @($listing.Replace(('NumThreads=({0},1,1)' -f $p.width),'NumThreads=(64,1,1)'),'tile listing group/hash'),
            @($listing.Replace($shape.declaredShaderHash,('f'*32)),'tile listing group/hash'),
            @($listing.Replace('; Resource Bindings:',('; Resource Bindings:'+$lf+'; Resource Bindings:')),'tile listing headers'),
            @($listing.Replace('ordinal_count; ; Offset: 0','ordinal_count; ; Offset: 4'),'tile listing buffer definitions'),
            @($listing.Replace('Size: 32','Size: 36'),'tile listing buffer definitions'),
            @($listing.Replace('Size: 4','Size: 8'),'tile listing buffer definitions'),
            @($listing.Replace(' T0 t0 1',' T0 t1 1'),'tile listing bindings'),
            @($listing.Replace('cb0 1',('cb0 1'+$lf+'; unexpected sampler NA NA S0 s0 1')),'tile listing bindings'),
            @(($listing+[char]0),'tile listing encoding'),
            @($listing.Substring(0,$listing.Length-1),'tile listing encoding')
        )
        foreach($m in $listingMutations){
            Need (![string]::Equals([string]($m[0]),$listing,[StringComparison]::Ordinal)) 'tile fixture mutation applied'
            Tile-ExpectRefusal 'listing' ([Text.Encoding]::ASCII.GetBytes($m[0])) $p $shape $m[1]
            $listingNegative++
        }
    }
    Need ($profileNegative -eq 3 -and $containerPositive -eq 8 -and $listingPositive -eq 8 -and
          $containerNegative -eq 72 -and $listingNegative -eq 80) 'tile fixture census'
    return ,([ordered]@{profiles=8;profileRefusals=3;containerPositive=8;listingPositive=8;
        containerRefusals=72;listingRefusals=80;ordinalMutationControls=2;
        legacyCultureNulDifferent=$legacyCultureNulDifferent;syntheticOnly=$true;fileIo='NO';child='NO';device='NO'})
}
function Tile-PollOutputExtent($p){
    # Parent metadata check only: does not enforce a continuous disk quota
    # or authorize cancelling an unknown direct. A failed poll is sticky.
    foreach($spec in @(@($p.dxil,1MB),@($p.listing,4MB))){
        $path=[IO.Path]::Combine($script:work,$spec[0])
        $f=[IO.FileInfo]::new($path);$f.Refresh()
        if($f.Exists){
            Need (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
                  $f.Length -ge 0 -and $f.Length -le $spec[1]) 'tile prospective output extent HOLD'
        }else{Need (![IO.Directory]::Exists($path)) 'tile prospective output extent HOLD'}
    }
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
    $row=[ordered]@{sdkMidlPresent=$sdkMidl;systemMidlPresent=$systemMidl;selectedRole=$null;shadowChecks=0;directChildPath='LINK_NOT_EXECUTED_IN_TILE_ROUTE';implicitlyStartedHelpers='UNASSESSED'}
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
$stockByPath=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
$currentStock=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$knownSystem=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$novelNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$linkPriorPins=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$peSpecs=[Collections.Generic.List[object]]::new()
$headerCount=0;$archives=[Collections.Generic.List[object]]::new()
$directRows=[Collections.Generic.List[object]]::new()
$outputs=[Collections.Generic.List[object]]::new()
$outputByRole=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$psRoot='C:\Program Files\PowerShell\7'
$ti='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$systemFileACL='7d38fd81335c6ae20e1366a5127456d9b66e3eb34d7385cf9d730508af5a5c9f'
$oldModulePath=$env:PSModulePath;$PSModuleAutoLoadingPreference='None';$modulePathChanged=$false
$doc=$null;$work=$null;$owner=$null;$stageIdentity=$null;$tokenOwner=$null;$shader=$null
$outputOwners=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$result=[ordered]@{schema='FLITZ_RAM_STOCK_TILE_DXC_COMPILE_LISTING_R7_R1';status='HOLD';phase='host';source=$env:GITHUB_SHA;image=$env:ImageVersion;predicate=$null;accessRole=$null;deniedAccess=$null;postFailure=$null;sourceRoles=@();stockRoles=@();directories=@();nonEffectiveCreatorOwner=@();nonEffectiveCreatorOwnerRepeated=0;signatures=@();novelSystem32=@();novelSdkLinker=@();linkAuxiliary=$null;nominalImports=@();nominalEdge=$null;nominalEdgeCount=0;apiContracts=@();archives=@();tileControls=$null;childEnvironmentControls=$null;direct=@();shaders=@();outputRoles=@();outputOwners=@();outputOwnerObservation=$null;stageIdentity=$null;tokenOwner=$null;ownerControls=$null;runtime='NO';device='NO';hardware='NO';shaderCOM='NO';CL='NO';LINK='NO';FXC='NO';timing='NO';physical='NO';otherStockTools='METADATA_ONLY';outputFileCap='POLL_AND_POST_RETIREMENT_NOT_CONTINUOUS_QUOTA';trustScope='ORDINARY_STOCK_PROVIDER_AND_CURRENT_ONLINE_CHAIN';SDKAndCompilerDistributionRights='UNASSESSED';completeLoaderGraph='UNASSESSED';processTreeRetirement='UNASSESSED';artifactUpload='NO';SACOn='UNASSESSED'}
try{
    Need ($IsWindows -and [Environment]::Is64BitProcess -and $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and [Environment]::OSVersion.Version.Build -eq 26100 -and $env:ImageOS -ceq 'win25-vs2026' -and $env:ImageVersion -ceq '20261213.340.1') 'exact prior genuine standard hosted image'
    if($env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch'){
        Need ($env:GITHUB_REPOSITORY -ceq 'strmt7/FlitzRAM' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:GITHUB_ACTOR -ceq 'strmt7' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:REPOSITORY_PRIVATE -ceq 'false' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64' -and $env:GITHUB_SHA -cmatch '^[0-9a-f]{64}$' -and $env:GITHUB_WORKFLOW_SHA -ceq $env:GITHUB_SHA -and $env:EXPECTED_MAIN -ceq $env:GITHUB_SHA) 'exact owner manual public stock main'
    }else{
        Pulse-Admission
    }
    Need ($env:FLITZ_TILE_DXC_COMPILE -ceq 'true' -and [string]::IsNullOrEmpty($env:FLITZ_SOFTWARE_WARP)) 'explicit fixed compile-only authorization'
    foreach($n in @('CL','_CL_','LINK','_LINK_','DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','CORECLR_ENABLE_PROFILING','CORECLR_PROFILER','CORECLR_PROFILER_PATH','CORECLR_PROFILER_PATH_32','CORECLR_PROFILER_PATH_64','COR_ENABLE_PROFILING','COR_PROFILER','COR_PROFILER_PATH','COR_PROFILER_PATH_32','COR_PROFILER_PATH_64','DEVPATH','__COMPAT_LAYER')){Need ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($n,'Process'))) 'no named ambient options or startup injection selectors'}
    Need ([string]::Equals($env:SystemRoot,'C:\Windows',[StringComparison]::OrdinalIgnoreCase) -and [string]::Equals($env:windir,'C:\Windows',[StringComparison]::OrdinalIgnoreCase)) 'exact current Windows roots'
    Need ([IO.DriveInfo]::new('C:\').AvailableFreeSpace -ge 8GB) 'fresh ordinary hosted disk floor'
    $result.phase='source'
    $repo=[IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\')
    $source=[IO.Path]::Combine($repo,'research\tile_rank')
    $publicSourceNames=@('tile_rank_shader.hlsl')
    $specs=@(
        @('research\tile_rank\tile_rank_shader.hlsl',16628,'54cff934f27854e41280f410a03df72f8eb6c986c5492c0c76e62c0f212c6b99'),
        @('research\tile_rank\tile_dxil_shape.hpp',9586,'a0625bf57a8837594749e00499dc0b14997e4e399567a247af1a25519c63fc38'),
        @('research\tile_rank\tile_dispatch_ledger.hpp',11433,'734f9ed05146621f1cbffc482e6425c4959ba97a4dfc7489b539768fbe4fe842'),
        @('tools\native_qualification\warp_stock_role_pins.json',129701,'0b04c0733048e87afe3f824c9bef458e4e9779dac4b1ba1dc4ab8f12e00ccf2e')
    )
    foreach($spec in $specs){
        $path=[IO.Path]::Combine($repo,$spec[0])
        $row=Hold $path $spec[1] $spec[2] ($spec[0].Replace('\','/'))
        $rows.Add($row)
    }
    Need ($rows.Count -eq 4) 'closed exact tile source, inert reference and manifest roster'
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
    $result.phase='tile-child-environment-controls';$result.childEnvironmentControls=Tile-EnvironmentControls
    $result.phase='tile-authored-controls';$result.tileControls=Tile-Controls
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
        if($phase -ceq 'build'){$build++}else{$software++;continue}
        Known-Stock $p
        $knownSelectedBytes+=(JLong $p 'bytes')
    }
    $knownCount=65;$knownBytes=180097666L;$peCount=27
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
        if($phase -ceq 'build'){Novel-Stock $role (JText $p 'name') $getSig}
    }
    $result.phase='fixed-linker-auxiliary-placement'
    $selectedMidl=Link-AuxiliaryPlacement
    Need ($selectedMidl -ceq 'sdk-bin/midlrtmd.dll') 'exact prior SDK midlrtmd selection'
    foreach($role in @($selectedMidl,'sdk-bin/servicingcommon.dll')){
        [void]$novelNames.Add($role)
        Novel-SdkLink $role $getSig
    }
    $novelCount=7
    Need ($nindex -eq 11 -and $novelReceipts.Count -eq $novelCount) 'complete selected novel batch count'
    foreach($row in $novelReceipts){Need ($row.status -ceq 'OBSERVED' -and $null -ne $row.signature -and $row.signature.chain.valid) 'every fixed novel current signature and protected role admitted before tools'}
    Need ($currentStock.Count -eq 72 -and $stock.Count -eq 72 -and $stockBytes -eq $reservedBytes -and $stockBytes -eq 193201138L) 'complete exact held current compile metadata aggregate'
    $result.predicate=$null;$result.accessRole=$null;$result.deniedAccess=$null
    $result.phase='finite-nominal-closure'
    Check-SelectedNominal
    $env:PSModulePath=$oldModulePath;$modulePathChanged=$false
    $result.phase='private-output'
    $temp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
    Parents ([IO.Path]::Combine($temp,'boundary'))
    Need ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($temp)).AvailableFreeSpace -ge 8GB) 'actual selected private output volume free-space floor'
    $work=[IO.Path]::Combine($temp,'flitzram-tile-dxc-compile-listing-'+[guid]::NewGuid().ToString('N'))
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
    $shader=[IO.Path]::Combine($source,'tile_rank_shader.hlsl')
    $shaderRows=[Collections.Generic.List[object]]::new()
    $finalNames=[Collections.Generic.List[string]]::new()
    foreach($p in (Tile-Profiles)){
        Stage-Census $work $owner ($finalNames.ToArray())
        $arguments=Tile-Arguments $p $work $shader
        [void](Run-Direct $p.role ($currentStock['sdk-bin/dxc.exe'].file.FullName) $arguments 120000 32768)
        $result.phase='tile-output-admission-'+$p.role
        $finalNames.Add($p.dxil);$finalNames.Add($p.listing)
        Stage-Census $work $owner ($finalNames.ToArray())
        $d=Hold-Output $work $p.dxil $owner 1MB
        $l=Hold-Output $work $p.listing $owner 4MB
        $d.identity['nativeGitSHA256']=Tile-BlobHash $d.body
        $l.identity['nativeGitSHA256']=Tile-BlobHash $l.body
        $result.phase='tile-container-'+$p.role
        $shape=Tile-Container $d.body $p
        $result.phase='tile-listing-'+$p.role
        $listing=Tile-Listing $l.body $p $shape
        $shaderRows.Add([ordered]@{role=$p.role;width=$p.width;stage=$p.stage;body=$d.identity;
            listing=$l.identity;geometry=$shape;declaredListing=$listing})
        $result.shaders=$shaderRows.ToArray()
        Repeat-Admission
        Stage-Census $work $owner ($finalNames.ToArray())
    }
    Need ($shaderRows.Count -eq 8 -and $directRows.Count -eq 8 -and $outputs.Count -eq 16 -and
          $outputOwners.Count -eq 16) 'all eight exact compile/listing roles complete'
    $result.status='OBSERVED_STOCK_TILE_DXC_COMPILE_LISTING_ONLY'
    $result.phase='complete'
    Repeat-Admission
    Stage-Census $work $owner ($finalNames.ToArray())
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
    $result.direct=$directRows.ToArray();$result.outputRoles=@(foreach($h in $outputs){$h.row})
    $result.outputOwners=@(foreach($row in $outputOwners.Values){$row})
    $result.reservedBytes=$reservedBytes;$result.observedBytes=$stockBytes
}
[Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
if($result.status -cne 'OBSERVED_STOCK_TILE_DXC_COMPILE_LISTING_ONLY'){throw [InvalidOperationException]::new('fixed staged stock tile compile/listing HOLD')}
