# Original R7c fixed two held PowerShell JSON selected-target declaration metadata only.
# Separate declaration observation; no binary roles, target load, trust, module invocation, writes or rights grant.
# AppContext path equality is host declaration metadata, not loaded module or runtime closure proof.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$PSModuleAutoLoadingPreference='None'
$script:authority='ADMITTED_METADATA_ONLY'
$script:expectedParent='1a843c7310019c4283d5c4fda865d74301d7727455129d3d038cbd2f0c1f1c3c'
$script:stockCap=5242880L
$script:result=[ordered]@{
 state='HOLD';phase='admission';predicate='NONE';rows=@();knownClose=$false;postClose=$false
 acquireUnknown=$false;closeUnknown=$false;accessRole='NONE';deniedAccess=$null
 reservedBytes=0L;hashBytes=0L;hashCalls=0;stockRoles=0;knownAuxClose=$false;auxSlotEmpty=$false
 jsonReads=0;jsonReadBytes=0L;jsonBodyHashes=0;peReads=0;peReadBytes=0L
 contextSnapshots=0;contextGetDataCalls=0;selectedDeclarationReads=0
 hostContext=$null;fileId='UNASSESSED';hardLinks='UNASSESSED';rights='UNASSESSED'
 signatureInternals='UNASSESSED';dependencyClosure='UNASSESSED';moduleInternals='UNASSESSED'
 trustNetwork='UNASSESSED';internalRuntimeActivity='UNASSESSED'
 compiler=$false;link=$false;fxc=$false;targetLoader=$false;moduleImport=$false;signatureCmdlet=$false
 device=$false;actorFileWrites=$false;directNetwork=$false
}
$script:nonEffectiveCreatorOwner=[Collections.Generic.List[object]]::new()
$script:held=[Collections.Generic.List[object]]::new()
$script:paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:aux=[pscustomobject]@{kind='NONE';value=$null;context=$null;sequence=$null;related=$null;reserved=$false;known=$false;closeAttempted=$false;relatedReserved=$false;relatedKnown=$false;relatedCloseAttempted=$false;relatedRetired=$false}
$script:psRoot='C:\Program Files\PowerShell\7'
$roots=@{'engine'=$script:psRoot}
$script:unknownDirect=$false
$script:earlyCloseUnknown=$false;$script:acquireUnknown=$false
$script:rootProof=$null
$known=@(
 @('engine/pwsh.deps.json','pwsh.deps.json',4194304L,'DEPS'),
 @('engine/pwsh.runtimeconfig.json','pwsh.runtimeconfig.json',1048576L,'CONFIG')
)
function Need([bool]$ok,[string]$reason){if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('fixed R7c signature JSON declaration predicate')}}
# One script-owned auxiliary slot, allocated before all acquisitions. Unknown
# acquisition/retirement retains the entire graph and blocks every later close.
function Aux-Prepare([string]$kind,[object]$context){
    $a=$script:aux
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $a.kind-cne'NONE' -or $null-ne$a.value -or $null-ne$a.context -or $null-ne$a.sequence -or $null-ne$a.related -or
       $a.reserved -or $a.known -or $a.closeAttempted -or $a.relatedReserved -or $a.relatedKnown -or $a.relatedCloseAttempted -or $a.relatedRetired -or
       $kind -cnotin @('STOCK_HASH','SOURCE_HASH','CURRENT_IDENTITY','CURRENT_PROCESS','DIRECTORY_ENUM','JSON_DOC')){
        $script:earlyCloseUnknown=$true;Need $false 'AUX_EMPTY_SLOT'
    }
    $a.kind=$kind;$a.context=$context
}
function Aux-Reserve([string]$kind){
    $a=$script:aux
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $a.kind-cne$kind -or $a.reserved -or $a.known -or $null-ne$a.value -or $a.closeAttempted){
        $script:earlyCloseUnknown=$true;Need $false 'AUX_RESERVE'
    }
    $a.reserved=$true;$script:acquireUnknown=$true
}
function Aux-Admit([string]$kind){
    $a=$script:aux
    Need ($script:acquireUnknown -and !$script:earlyCloseUnknown -and $a.reserved -and !$a.known -and $a.kind-ceq$kind -and
          $null-ne$a.value -and $a.value -is [IDisposable]) 'AUX_ACQUIRE_KNOWN'
    $typed=if($kind-cin@('STOCK_HASH','SOURCE_HASH')){$a.value -is [Security.Cryptography.IncrementalHash]}
          elseif($kind-ceq'CURRENT_IDENTITY'){$a.value -is [Security.Principal.WindowsIdentity]}
          elseif($kind-ceq'CURRENT_PROCESS'){$a.value -is [Diagnostics.Process]}
          elseif($kind-ceq'DIRECTORY_ENUM'){$a.value -is [Collections.IEnumerator]}
          elseif($kind-ceq'JSON_DOC'){$a.value -is [System.Text.Json.JsonDocument]}
          else{$false}
    Need $typed 'AUX_TYPE'
    $a.known=$true;$a.reserved=$false;$script:acquireUnknown=$false
}
function Aux-Finish([string]$kind){
    $a=$script:aux
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect){return $false}
    if($a.kind-cne$kind -or $a.reserved -or $a.closeAttempted -or $a.relatedReserved -or $a.relatedCloseAttempted -or $a.relatedRetired -or
       ($a.known -and $null-eq$a.value) -or (!$a.known -and $null-ne$a.value) -or
       ($a.relatedKnown -and $null-eq$a.related) -or (!$a.relatedKnown -and $null-ne$a.related)){
        $script:earlyCloseUnknown=$true;Need $false 'AUX_FINISH_SHAPE'
    }
    # Clear private byte storage before retiring the associated digest. If
    # clearing fails, retain both; no later Dispose or ordinary cleanup.
    if($a.context -is [byte[]]){
        try{[Array]::Clear($a.context,0,$a.context.Length)}catch{$script:earlyCloseUnknown=$true;throw}
    }
    if($a.relatedKnown){
        $a.relatedCloseAttempted=$true
        try{$a.related.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
        $a.relatedRetired=$true
    }
    $hadOwner=$a.known
    if($hadOwner){
        $a.closeAttempted=$true
        try{$a.value.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
    }
    $a.kind='NONE';$a.value=$null;$a.context=$null;$a.sequence=$null;$a.related=$null
    $a.reserved=$false;$a.known=$false;$a.closeAttempted=$false
    $a.relatedReserved=$false;$a.relatedKnown=$false;$a.relatedCloseAttempted=$false;$a.relatedRetired=$false
    return $hadOwner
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
                Aux-Prepare 'CURRENT_IDENTITY' $null
                $currentClosed=$false
                try{
                    Aux-Reserve 'CURRENT_IDENTITY'
                    $script:aux.value=[Security.Principal.WindowsIdentity]::GetCurrent()
                    Need ($null-ne$script:aux.value) 'CURRENT_PRINCIPAL_OWNER'
                    Aux-Admit 'CURRENT_IDENTITY'
                    $isCurrent=$null-ne$script:aux.value.User -and $sid-ceq$script:aux.value.User.Value
                }finally{$currentClosed=Aux-Finish 'CURRENT_IDENTITY'}
                Need $currentClosed 'CURRENT_PRINCIPAL_CLOSE'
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
        Need ($d.Exists -and ([long]$d.Attributes-band 0x455640L)-eq0 -and $null-eq$d.LinkTarget -and
              [string]::Equals($d.FullName,$ancestors[$i],[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_ANCESTOR'
    }
}
function Mark([string]$path){
    Chain $path
    $f=[IO.FileInfo]::new($path);$f.Refresh()
    Need ($f.Exists -and ([long]$f.Attributes-band 0x455640L)-eq0 -and $null-eq$f.LinkTarget -and
          [string]::Equals($f.FullName,$path,[StringComparison]::OrdinalIgnoreCase)) 'ORDINARY_LEAF'
    return ,@($f.Length,$f.CreationTimeUtc.Ticks,$f.LastWriteTimeUtc.Ticks,[long]$f.Attributes)
}
function Same($left,$right){
    $left.Count-eq4 -and $right.Count-eq4 -and ($left -join ':')-ceq($right -join ':')
}
function Hash([IO.FileStream]$s,[long]$bytes){
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $null-eq$s -or $s.SafeFileHandle.IsClosed -or $s.SafeFileHandle.IsInvalid){
        $script:earlyCloseUnknown=$true;Need $false 'KNOWN_HASH_STREAM'
    }
    Need ($bytes-gt0 -and $bytes-le4194304 -and $s.Length-eq$bytes -and
          $script:result.hashCalls-lt4 -and $script:result.hashBytes-le(10485760L-$bytes)) 'EXACT_HELD_EXTENT'
    $script:result.hashCalls++;$script:result.hashBytes+=$bytes
    $s.Position=0
    $buffer=[byte[]]::new(65536)
    $script:result.knownAuxClose=$false
    Aux-Prepare 'STOCK_HASH' $buffer
    try{
        Aux-Reserve 'STOCK_HASH'
        $script:aux.value=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        Aux-Admit 'STOCK_HASH'
        $left=$bytes
        while($left-gt0){
            $take=[int][Math]::Min($left,$buffer.Length)
            $s.ReadExactly($buffer,0,$take);$script:aux.value.AppendData($buffer,0,$take);$left-=$take
        }
        Need ($s.Position-eq$bytes -and $s.ReadByte()-eq -1 -and $s.Length-eq$bytes) 'EXACT_HELD_EOF'
        $digest=[Convert]::ToHexString($script:aux.value.GetHashAndReset()).ToLowerInvariant()
    }finally{$script:result.knownAuxClose=Aux-Finish 'STOCK_HASH'}
    Need $script:result.knownAuxClose 'EXACT_HASH_AUX_RETIRE'
    return $digest
}
function Open-Reserved($h){
    if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect -or
       $h.known -or $h.reserved -or $null-ne$h.stream -or $h.closeAttempted){
        $script:earlyCloseUnknown=$true;Need $false 'OWNER_SLOT_EMPTY'
    }
    $h.reserved=$true;$script:acquireUnknown=$true
    $h.stream=[IO.File]::Open($h.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    Need ($h.stream-is[IO.FileStream] -and $h.stream.CanRead -and $h.stream.CanSeek -and
          !$h.stream.SafeFileHandle.IsClosed -and !$h.stream.SafeFileHandle.IsInvalid) 'KNOWN_STREAM'
    foreach($other in $script:held){
        if(![object]::ReferenceEquals($other,$h)){Need (![object]::ReferenceEquals($other.stream,$h.stream)) 'STREAM_ALIAS'}
    }
    $h.known=$true;$h.reserved=$false;$script:acquireUnknown=$false
}
function Owner-Class([string]$sid){
 if($sid-ceq'S-1-5-18'){return 'SYSTEM'}
 if($sid-ceq'S-1-5-32-544'){return 'ADMINISTRATORS'}
 if($sid-ceq'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'){return 'TRUSTED_INSTALLER'}
 Need $false 'OWNER_CLASS'
}
function Protected-Access([string]$path,[string]$role){
 Chain $path
 $f=[IO.FileInfo]::new($path)
 $a=Stock-Access $f $role
 return ,([ordered]@{ownerClass=(Owner-Class $a.owner);aclSha256=$a.sha256})
}
function Same-Access($left,$right){
 $left.ownerClass-ceq$right.ownerClass -and $left.aclSha256-ceq$right.aclSha256
}
function Observe-Root{
 Chain ([IO.Path]::Combine($script:psRoot,'closed-role'))
 $d=[IO.DirectoryInfo]::new($script:psRoot)
 $a=Stock-Access $d 'engine-root'
 $d.Refresh()
 $v=@($d.CreationTimeUtc.Ticks,[long]$d.Attributes,$a.owner,$a.sha256)-join ':'
 if($null-eq$script:rootProof){$script:rootProof=$v}
 else{Need ($script:rootProof-ceq$v) 'STOCK_ROOT_REPEAT'}
}
function Json-Tree([System.Text.Json.JsonElement]$node,$budget,[int]$depth){
 Need ($depth-ge0 -and $depth-le20 -and $budget.nodes-lt65536) 'JSON_TREE_CAP'
 $budget.nodes=[long]$budget.nodes+1L
 switch($node.ValueKind.ToString()){
  'Object'{
   $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
   foreach($p in $node.EnumerateObject()){
    Need ($p.Name.Length-ge1 -and $p.Name.Length-le512 -and $names.Add($p.Name)) 'JSON_DUPLICATE_OR_NAME'
    Json-Tree $p.Value $budget ($depth+1)
   }
  }
  'Array'{foreach($x in $node.EnumerateArray()){Json-Tree $x $budget ($depth+1)}}
  'String'{Need ($node.GetString().Length-le8192) 'JSON_STRING_CAP'}
  'Number'{Need ($node.GetRawText().Length-le128) 'JSON_NUMBER_CAP'}
  'True'{}
  'False'{}
  'Null'{}
  default{Need $false 'JSON_KIND'}
 }
}
function Json-Field([System.Text.Json.JsonElement]$obj,[string]$name){
 Need ($obj.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'JSON_OBJECT'
 foreach($p in $obj.EnumerateObject()){
  if([string]::Equals($p.Name,$name,[StringComparison]::Ordinal)){return [pscustomobject]@{present=$true;value=$p.Value}}
 }
 return [pscustomobject]@{present=$false;value=$null}
}
function Json-Required([System.Text.Json.JsonElement]$obj,[string]$name){
 $field=Json-Field $obj $name;Need $field.present 'JSON_REQUIRED_FIELD'
 return ,($field.value)
}
function Json-String([System.Text.Json.JsonElement]$obj){
 Need ($obj.ValueKind-eq[System.Text.Json.JsonValueKind]::String) 'JSON_STRING_FIELD'
 return $obj.GetString()
}
# Closed declaration coordinates only; no name-derived paths, opens or resolver calls.
function Ordinal-Index([string]$value,[string[]]$labels){
 for($i=0;$i-lt$labels.Length;$i++){
  if([string]::Equals($value,$labels[$i],[StringComparison]::Ordinal)){return $i}
 }
 return $labels.Length
}
function Object-Count([System.Text.Json.JsonElement]$node,[int]$cap,[string]$reason){
 Need ($node.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'JSON_OBJECT'
 $count=0
 foreach($entry in $node.EnumerateObject()){
  $count++;Need ($count-le$cap) $reason
 }
 return $count
}
function Package-Class([string]$name){
 if([string]::Equals($name,'Microsoft.Security.Extensions/1.4.0',[StringComparison]::Ordinal)){return 0}
 if($name.StartsWith('Microsoft.Security.Extensions/',[StringComparison]::Ordinal)){return 1}
 if([string]::Equals($name,'System.Security.Cryptography.Pkcs/10.0.16',[StringComparison]::Ordinal)){return 2}
 if($name.StartsWith('System.Security.Cryptography.Pkcs/',[StringComparison]::Ordinal)){return 3}
 if([string]::Equals($name,'Microsoft.NETCore.App.Runtime.win-x64/10.0.16',[StringComparison]::Ordinal)){return 4}
 if([string]::Equals($name,'Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.16',[StringComparison]::Ordinal)){return 5}
 return 6
}
function Ascii-Text([string]$text){
 foreach($unit in $text.ToCharArray()){if([int]$unit-gt127){return $false}}
 return $true
}
function Fixed-Leaf([string]$name){
 $leaves=@('Microsoft.Security.Extensions.dll','System.Security.Cryptography.Pkcs.dll')
 for($i=0;$i-lt2;$i++){
  $leaf=$leaves[$i]
  if([string]::Equals($name,$leaf,[StringComparison]::Ordinal)){return [pscustomobject]@{leaf=$i;relation=0}}
  if($name.EndsWith('/'+$leaf,[StringComparison]::Ordinal)){return [pscustomobject]@{leaf=$i;relation=1}}
  if($name.EndsWith('\'+$leaf,[StringComparison]::Ordinal)){return [pscustomobject]@{leaf=$i;relation=2}}
  if($name.Length-ge$leaf.Length){
   $start=$name.Length-$leaf.Length
   if($start-eq0 -or $name[$start-1]-eq[char]'/' -or $name[$start-1]-eq[char]'\'){
    $tail=$name.Substring($start)
    if((Ascii-Text $tail) -and [string]::Equals($tail,$leaf,[StringComparison]::OrdinalIgnoreCase)){
     return [pscustomobject]@{leaf=$i;relation=3}
    }
   }
  }
 }
 return $null
}
function Selected-Declaration([System.Text.Json.JsonDocument]$document){
 Need ($null-ne$document) 'JSON_DOCUMENT'
 $root=$document.RootElement;$budget=[pscustomobject]@{nodes=0L}
 Json-Tree $root $budget 0
 $name=Json-String (Json-Required (Json-Required $root 'runtimeTarget') 'name')
 Need ($name.Length-ge1 -and $name.Length-le512) 'TARGET_NAME'
 $targets=Json-Required $root 'targets';$libraries=Json-Required $root 'libraries'
 Need ($targets.ValueKind-eq[System.Text.Json.JsonValueKind]::Object -and
       $libraries.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'JSON_DEPS_OBJECTS'
 $targetCount=Object-Count $targets 64 'TARGET_COUNT'
 $libraryCount=Object-Count $libraries 4096 'LIBRARY_COUNT'
 # Only this same immutable JSON object's ordinal property lookup may use the name.
 $selected=Json-Field $targets $name
 $targetStatus='SELECTED_TARGET_ABSENT';$selectedCount=0
 if($selected.present){
  Need ($selected.value.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'TARGET_OBJECT'
  $targetStatus='SELECTED_TARGET_PRESENT'
  $selectedCount=Object-Count $selected.value 4096 'SELECTED_COUNT'
 }
 $libraryNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $libraryCounts=[int[]]::new(28);$targetCounts=[int[]]::new(14);$assetKinds=[int[]]::new(6)
 $counts=[int[]]::new(4032);$assets=0;$matched=0
 foreach($library in $libraries.EnumerateObject()){
  Need ($library.Value.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'LIBRARY_OBJECT'
  $type=Json-String (Json-Required $library.Value 'type')
  $c=Package-Class $library.Name
  $t=Ordinal-Index $type @('package','project','runtimepack')
  Need ($libraryNames.Add($library.Name)) 'JSON_DUPLICATE_OR_NAME'
  $libraryCounts[4*$c+$t]++
 }
 if($selected.present){
  foreach($package in $selected.value.EnumerateObject()){
   Need ($package.Value.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'TARGET_PACKAGE_OBJECT'
   $c=Package-Class $package.Name
   $joined=[int]($libraryNames.Contains($package.Name))
   $targetCounts[2*$c+$joined]++
   for($field=0;$field-lt3;$field++){
    $fieldName=@('runtime','native','runtimeTargets')[$field]
    $assetList=Json-Field $package.Value $fieldName
    if(!$assetList.present){continue}
    Need ($assetList.value.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'ASSET_LIST_OBJECT'
    $count=Object-Count $assetList.value 512 'ASSET_COUNT'
    $seen=0
    foreach($asset in $assetList.value.EnumerateObject()){
     Need ($asset.Value.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'ASSET_OBJECT'
     $kind=$field;$rid=0
     if($field-eq2){
      $type=Json-String (Json-Required $asset.Value 'assetType')
      $ridName=Json-String (Json-Required $asset.Value 'rid')
      $kind=2+(Ordinal-Index $type @('runtime','native','resources'))
      $rid=1+(Ordinal-Index $ridName @('win-x64','win-x86','win-arm64','win'))
     }
     $assets++;$assetKinds[$kind]++;$seen++
     Need ($assets-le$budget.nodes) 'ASSET_WORK_CAP'
     $fixed=Fixed-Leaf $asset.Name
     if($null-eq$fixed){continue}
     $matched++
     $slot=((((($c*2+$joined)*2+$fixed.leaf)*6+$kind)*6+$rid)*4+$fixed.relation)
     Need ($slot-ge0 -and $slot-lt$counts.Length -and $matched-le$assets) 'ASSET_COUNTER'
     $counts[$slot]++
    }
    Need ($seen-eq$count) 'ASSET_WORK_CAP'
   }
  }
 }
 # Scan all fixed counters, emit only finite typed coordinates in canonical order.
 $rows=[Collections.Generic.List[object]]::new(128)
 for($c=0;$c-lt7;$c++){
  for($joined=0;$joined-lt2;$joined++){
   for($leaf=0;$leaf-lt2;$leaf++){
    for($kind=0;$kind-lt6;$kind++){
     for($rid=0;$rid-lt6;$rid++){
      for($relation=0;$relation-lt4;$relation++){
       $slot=((((($c*2+$joined)*2+$leaf)*6+$kind)*6+$rid)*4+$relation)
       $count=$counts[$slot]
       if($count-eq0){continue}
       Need ($rows.Count-lt128) 'ROW_CAP'
       $rows.Add([int[]]@($c,$joined,$leaf,$kind,$rid,$relation,$count))
      }
     }
    }
   }
  }
 }
 return ,([ordered]@{
  nodes=$budget.nodes
  nameClass=(Ordinal-Index $name @('.NETCoreApp,Version=v10.0/win-x64','.NETCoreApp,Version=v10.0'))
  nameAscii=(Ascii-Text $name)
  nameLength=$name.Length
  namePrefix=$name.StartsWith('.NETCoreApp,Version=v10.0',[StringComparison]::Ordinal)
  targetCount=$targetCount
  targetStatus=$targetStatus
  libraryCount=$libraryCount
  selectedCount=$selectedCount
  libraryCounts=$libraryCounts
  targetCounts=$targetCounts
  assets=$assets
  assetKinds=$assetKinds
  matched=$matched
  rows=$rows.ToArray()
 })
}

# Previous independently observed exact two fixed JSON declaration identities.
# This is a closed role lookup only, not a path discovery or alternate stock role.
function Measured-JsonRole([string]$role,[string]$leaf,[string]$kind){
 if([string]::Equals($role,'engine/pwsh.deps.json',[StringComparison]::Ordinal) -and
    [string]::Equals($leaf,'pwsh.deps.json',[StringComparison]::Ordinal) -and
    [string]::Equals($kind,'DEPS',[StringComparison]::Ordinal)){
  return ,([ordered]@{bytes=99694L;sha256='2e796c86aab95bbc4f9d6f53c68daf04a9e1c75d02f5beafbb84fc64958e9e9d'})
 }
 if([string]::Equals($role,'engine/pwsh.runtimeconfig.json',[StringComparison]::Ordinal) -and
    [string]::Equals($leaf,'pwsh.runtimeconfig.json',[StringComparison]::Ordinal) -and
    [string]::Equals($kind,'CONFIG',[StringComparison]::Ordinal)){
  return ,([ordered]@{bytes=790L;sha256='681e3d197b32300cb4d2eb9e6bbfa44ade4cea1097856bfa6a09c4a9c986eec3'})
 }
 Need $false 'MEASURED_JSON_ROLE'
}

function Package-Declaration([System.Text.Json.JsonElement]$libs,$target,[string]$key,[string[]]$paths){
 $lib=Json-Field $libs $key
 $libPackage=$false
 if($lib.present){
  $t=Json-Field $lib.value 'type'
  if($t.present){$libPackage=[string]::Equals((Json-String $t.value),'package',[StringComparison]::Ordinal)}
 }
 $targetPresent=$false;$runtimeEntries=0;$exactAsset=0
 if($null-ne$target){
  $row=Json-Field $target $key;$targetPresent=$row.present
  if($row.present){
   $runtime=Json-Field $row.value 'runtime'
   if($runtime.present){
    Need ($runtime.value.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'JSON_RUNTIME_OBJECT'
    foreach($asset in $runtime.value.EnumerateObject()){
     Need ($runtimeEntries-lt512) 'JSON_ASSET_COUNT'
     $runtimeEntries++
     foreach($fixedPath in $paths){
      if([string]::Equals($asset.Name,$fixedPath,[StringComparison]::Ordinal)){$exactAsset++;break}
     }
    }
   }
  }
 }
 return ,([ordered]@{libraryPresent=$lib.present;libraryPackage=$libPackage;targetPresent=$targetPresent;runtimeEntries=$runtimeEntries;exactKnownAssetNames=$exactAsset})
}
function Deps-Declaration([System.Text.Json.JsonElement]$root,[long]$nodes){
 $rt=Json-Required $root 'runtimeTarget'
 $name=Json-String (Json-Required $rt 'name')
 $targets=Json-Required $root 'targets';$libs=Json-Required $root 'libraries'
 Need ($targets.ValueKind-eq[System.Text.Json.JsonValueKind]::Object -and
       $libs.ValueKind-eq[System.Text.Json.JsonValueKind]::Object) 'JSON_DEPS_OBJECTS'
 $target=$null;$targetClass='OTHER';$targetPresent=$false
 if([string]::Equals($name,'.NETCoreApp,Version=v10.0/win-x64',[StringComparison]::Ordinal)){
  $targetClass='NET10_WIN_X64';$f=Json-Field $targets '.NETCoreApp,Version=v10.0/win-x64'
  $targetPresent=$f.present;if($f.present){$target=$f.value}
 }elseif([string]::Equals($name,'.NETCoreApp,Version=v10.0',[StringComparison]::Ordinal)){
  $targetClass='NET10_FRAMEWORK_DEPENDENT';$f=Json-Field $targets '.NETCoreApp,Version=v10.0'
  $targetPresent=$f.present;if($f.present){$target=$f.value}
 }
 $security=Package-Declaration $libs $target 'Microsoft.Security.Extensions/1.4.0' @('Microsoft.Security.Extensions.dll','lib/net5.0/Microsoft.Security.Extensions.dll','lib/netstandard2.0/Microsoft.Security.Extensions.dll')
 $pkcs=Package-Declaration $libs $target 'System.Security.Cryptography.Pkcs/10.0.16' @('System.Security.Cryptography.Pkcs.dll','lib/net10.0/System.Security.Cryptography.Pkcs.dll','runtimes/win/lib/net10.0/System.Security.Cryptography.Pkcs.dll')
 return ,([ordered]@{nodes=$nodes;runtimeTarget=$targetClass;targetPresent=$targetPresent;security=$security;pkcs=$pkcs})
}
function Framework-Declaration([System.Text.Json.JsonElement]$v,$out){
 Need ($out.entries-lt16) 'JSON_FRAMEWORK_COUNT'
 $out.entries++
 $name=Json-String (Json-Required $v 'name')
 $version=Json-String (Json-Required $v 'version')
 if([string]::Equals($name,'Microsoft.NETCore.App',[StringComparison]::Ordinal)){$out.netCore++;if([string]::Equals($version,'10.0.16',[StringComparison]::Ordinal)){$out.netCoreExact++}}
 elseif([string]::Equals($name,'Microsoft.WindowsDesktop.App',[StringComparison]::Ordinal)){$out.desktop++;if([string]::Equals($version,'10.0.16',[StringComparison]::Ordinal)){$out.desktopExact++}}
 else{$out.other++}
}
function Config-Declaration([System.Text.Json.JsonElement]$root,[long]$nodes){
 $runtime=Json-Required $root 'runtimeOptions'
 $tfm=Json-Field $runtime 'tfm';$net10=$false
 if($tfm.present){$net10=[string]::Equals((Json-String $tfm.value),'net10.0',[StringComparison]::Ordinal)}
 $out=[ordered]@{nodes=$nodes;net10Tfm=$net10;entries=0;netCore=0;netCoreExact=0;desktop=0;desktopExact=0;other=0}
 $f=Json-Field $runtime 'framework'
 if($f.present){Framework-Declaration $f.value $out}
 foreach($n in @('frameworks','includedFrameworks')){
  $f=Json-Field $runtime $n
  if($f.present){
   Need ($f.value.ValueKind-eq[System.Text.Json.JsonValueKind]::Array) 'JSON_FRAMEWORK_ARRAY'
   foreach($v in $f.value.EnumerateArray()){Framework-Declaration $v $out}
  }
 }
 return ,$out
}
function Json-Preflight([byte[]]$raw){
 Need ($raw.Length-ge1 -and $raw.Length-le4194304) 'JSON_PREFLIGHT_EXTENT'
 # Each JSON value is the root or follows a structural separator/opening token.
 # Count all such bytes, including inside strings, as a conservative pre-parse bound.
 $preflight=1L
 foreach($byte in $raw){
  if($byte-eq123 -or $byte-eq91 -or $byte-eq58 -or $byte-eq44){
   $preflight++;Need ($preflight-le65536L) 'JSON_PREFLIGHT_CAP'
  }
 }
}
function Json-Declaration([System.Text.Json.JsonDocument]$document,[string]$kind){
 Need ($null-ne$document -and $kind-cin@('DEPS','CONFIG')) 'JSON_FIXED_KIND'
 $root=$document.RootElement;$budget=[pscustomobject]@{nodes=0L}
 Json-Tree $root $budget 0
 if($kind-ceq'DEPS'){
  Need ($script:result.selectedDeclarationReads-lt2) 'SELECTED_DECLARATION_CAP'
  $legacy=Deps-Declaration $root $budget.nodes
  $script:result.selectedDeclarationReads++
  $selected=Selected-Declaration $document
  Need ($selected.nodes-eq$budget.nodes) 'SELECTED_DECLARATION_TREE_MATCH'
  return ,([ordered]@{legacy=$legacy;selected=$selected})
 }
 return ,(Config-Declaration $root $budget.nodes)
}
function Observe-Json($h){
 if($script:acquireUnknown -or $script:earlyCloseUnknown -or !$h.known -or $h.reserved -or
    $h.closeAttempted -or $null-eq$h.stream -or $h.stream.SafeFileHandle.IsClosed -or $h.stream.SafeFileHandle.IsInvalid){
  $script:earlyCloseUnknown=$true;Need $false 'KNOWN_JSON_STREAM'
 }
 $n=$h.mark[0]
 Need ($n-ge1 -and $n-le4194304 -and $h.stream.Length-eq$n -and $script:result.jsonReads-lt4 -and
       $script:result.jsonReadBytes-le(10485760L-$n)) 'JSON_READ_EXTENT'
 $script:result.jsonReads++;$script:result.jsonReadBytes+=$n
 $raw=[byte[]]::new([int]$n);$h.stream.Position=0;$h.stream.ReadExactly($raw,0,$raw.Length)
 Need ($h.stream.Position-eq$n -and $h.stream.ReadByte()-eq -1 -and $h.stream.Length-eq$n) 'JSON_EOF'
 Need ($script:result.jsonBodyHashes-lt4) 'JSON_HASH_CAP'
 $script:result.jsonBodyHashes++
 Need ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()-ceq$h.row.sha256) 'JSON_BODY_HASH'
 Json-Preflight $raw
 $opt=[System.Text.Json.JsonDocumentOptions]::new()
 $opt.MaxDepth=20;$opt.AllowTrailingCommas=$false;$opt.CommentHandling=[System.Text.Json.JsonCommentHandling]::Disallow
 # Keep the byte array in a non-byte auxiliary context until JsonDocument known retirement.
 # Aux-Finish must not clear borrowed JSON memory before Dispose.
 Aux-Prepare 'JSON_DOC' ([pscustomobject]@{bytes=$raw})
 $retired=$false
 try{
  Aux-Reserve 'JSON_DOC'
  $script:aux.value=[System.Text.Json.JsonDocument]::Parse([System.ReadOnlyMemory[byte]]::new($raw),$opt)
  Aux-Admit 'JSON_DOC'
  $observation=Json-Declaration $script:aux.value $h.spec[3]
 }finally{$retired=Aux-Finish 'JSON_DOC'}
 Need $retired 'JSON_OWNER_CLOSE'
 return ,$observation
}
function Path-Declaration($value,[string]$leaf){
 Need ([string]::Equals($leaf,'pwsh.deps.json',[StringComparison]::Ordinal) -or
       [string]::Equals($leaf,'Microsoft.Security.Extensions.dll',[StringComparison]::Ordinal) -or
       [string]::Equals($leaf,'System.Security.Cryptography.Pkcs.dll',[StringComparison]::Ordinal)) 'CONTEXT_FIXED_LEAF'
 if($null-eq$value){return ,([ordered]@{type='ABSENT';entries=0;exact=0;sameBasenameOther=0})}
 Need ($value-is[string] -and $value.Length-le2097152) 'CONTEXT_STRING_BOUND'
 $entries=1
 for($i=0;$i-lt$value.Length;$i++){
  if($value[$i]-eq[char]';'){$entries++;Need ($entries-le4096) 'CONTEXT_ENTRY_COUNT'}
 }
 $parts=$value.Split([char]';',[StringSplitOptions]::None)
 Need ($parts.Count-eq$entries) 'CONTEXT_ENTRY_COUNT'
 $expected=[IO.Path]::Combine($script:psRoot,$leaf);$exact=0;$other=0
 foreach($x in $parts){
  Need ($x.Length-le4096) 'CONTEXT_ENTRY_BOUND'
  if([string]::Equals($x,$expected,[StringComparison]::OrdinalIgnoreCase)){$exact++}
  elseif([string]::Equals($x,$leaf,[StringComparison]::OrdinalIgnoreCase) -or
         $x.EndsWith(('\'+$leaf),[StringComparison]::OrdinalIgnoreCase) -or
         $x.EndsWith(('/'+$leaf),[StringComparison]::OrdinalIgnoreCase)){$other++}
 }
 return ,([ordered]@{type='STRING';entries=$parts.Count;exact=$exact;sameBasenameOther=$other})
}
function Context-Role([string]$key,[string]$leaf,$value){
 Need (([string]::Equals($key,'APP_CONTEXT_DEPS_FILES',[StringComparison]::Ordinal) -and
        [string]::Equals($leaf,'pwsh.deps.json',[StringComparison]::Ordinal)) -or
       ([string]::Equals($key,'TRUSTED_PLATFORM_ASSEMBLIES',[StringComparison]::Ordinal) -and
        ([string]::Equals($leaf,'Microsoft.Security.Extensions.dll',[StringComparison]::Ordinal) -or
         [string]::Equals($leaf,'System.Security.Cryptography.Pkcs.dll',[StringComparison]::Ordinal)))) 'CONTEXT_FIXED_ROLE'
 return ,(Path-Declaration $value $leaf)
}
function Context-Shape($depsValue,$tpaValue){
 return ,([ordered]@{
  deps=(Context-Role 'APP_CONTEXT_DEPS_FILES' 'pwsh.deps.json' $depsValue)
  security=(Context-Role 'TRUSTED_PLATFORM_ASSEMBLIES' 'Microsoft.Security.Extensions.dll' $tpaValue)
  pkcs=(Context-Role 'TRUSTED_PLATFORM_ASSEMBLIES' 'System.Security.Cryptography.Pkcs.dll' $tpaValue)
 })
}
function Context-Begin($state){
 Need ($state.contextSnapshots-ge0 -and $state.contextSnapshots-lt2 -and
       $state.contextGetDataCalls-eq(2*$state.contextSnapshots)) 'CONTEXT_SNAPSHOT_CAP'
 $state.contextSnapshots++
}
function Context-Read-Step($state,[string]$key){
 $first=2*($state.contextSnapshots-1)
 Need ($state.contextSnapshots-ge1 -and $state.contextSnapshots-le2 -and
       (($state.contextGetDataCalls-eq$first -and [string]::Equals($key,'APP_CONTEXT_DEPS_FILES',[StringComparison]::Ordinal)) -or
        ($state.contextGetDataCalls-eq($first+1) -and [string]::Equals($key,'TRUSTED_PLATFORM_ASSEMBLIES',[StringComparison]::Ordinal)))) 'CONTEXT_FIXED_CALL'
 $state.contextGetDataCalls++
}
function Context-Observation{
 Context-Begin $script:result
 Context-Read-Step $script:result 'APP_CONTEXT_DEPS_FILES'
 $depsValue=[AppContext]::GetData('APP_CONTEXT_DEPS_FILES')
 Context-Read-Step $script:result 'TRUSTED_PLATFORM_ASSEMBLIES'
 $tpaValue=[AppContext]::GetData('TRUSTED_PLATFORM_ASSEMBLIES')
 return ,(Context-Shape $depsValue $tpaValue)
}
function Same-Typed($a,$b){
 $opt=[System.Text.Json.JsonSerializerOptions]::new()
 $left=[System.Text.Json.JsonSerializer]::Serialize([object]$a,[Collections.Specialized.OrderedDictionary],$opt)
 $right=[System.Text.Json.JsonSerializer]::Serialize([object]$b,[Collections.Specialized.OrderedDictionary],$opt)
 return [string]::Equals($left,$right,[StringComparison]::Ordinal)
}
function Hold($spec){
 Need (!$script:acquireUnknown -and !$script:earlyCloseUnknown -and !$script:unknownDirect -and
       $known.Count-eq2 -and $script:held.Count-lt2 -and [object]::ReferenceEquals($spec,$known[$script:held.Count]) -and
       $spec-is[object[]] -and $spec.Count-eq4 -and $spec[0]-is[string] -and
       $spec[1]-is[string] -and $spec[2]-is[long] -and $spec[3]-is[string]) 'FIXED_ROLE_ORDER'
 $role=[string]$spec[0];$leaf=[string]$spec[1];$cap=[long]$spec[2];$kind=[string]$spec[3]
 Need ($role-ceq('engine/'+$leaf) -and (($leaf-ceq'pwsh.deps.json' -and $kind-ceq'DEPS' -and $cap-eq4194304L) -or
       ($leaf-ceq'pwsh.runtimeconfig.json' -and $kind-ceq'CONFIG' -and $cap-eq1048576L))) 'FIXED_ROLE_SHAPE'
 $measured=Measured-JsonRole $role $leaf $kind
 $path=[IO.Path]::Combine($script:psRoot,$leaf)
 Need ($script:paths.Add($path)) 'FIXED_DISTINCT_ROLE_CAP'
 $script:result.accessRole=$role
 $mark=Mark $path
 Need ($mark[0]-eq$measured.bytes) 'MEASURED_JSON_EXTENT'
 Need ($mark[0]-ge1 -and $mark[0]-le$cap -and $script:result.reservedBytes-le($script:stockCap-$mark[0])) 'FIXED_ROLE_EXTENT'
 $script:result.reservedBytes+=$mark[0]
 $access=Protected-Access $path $role
 $row=[ordered]@{role=$role;bytes=$mark[0];sha256='';ownerClass=$access.ownerClass;aclSha256=$access.aclSha256;kind=$kind;declaration=$null;repeat=$false;retired=$false}
 $h=[pscustomobject]@{path=$path;mark=$mark;row=$row;spec=$spec;stream=$null;known=$false;reserved=$false;closeAttempted=$false;retired=$false}
 $script:held.Add($h);Open-Reserved $h
 $h.row.sha256=Hash $h.stream $mark[0]
 Need ([string]::Equals($h.row.sha256,$measured.sha256,[StringComparison]::Ordinal)) 'MEASURED_JSON_SHA'
 Need ((Same $mark (Mark $path)) -and (Same-Access $access (Protected-Access $path $role))) 'FIRST_HELD_MARK'
 $h.row.declaration=Observe-Json $h
}
function Close-One($h,[bool]$stock){
 if($script:unknownDirect -or $script:acquireUnknown -or $script:earlyCloseUnknown -or
    !$h.known -or $h.reserved -or $h.closeAttempted -or $null-eq$h.stream){
  $script:earlyCloseUnknown=$true;Need $false 'CLOSE_ONCE_KNOWN'
 }
 $h.closeAttempted=$true
 try{$h.stream.Dispose()}catch{$script:earlyCloseUnknown=$true;throw}
 $h.retired=$true
 if($stock){$h.row.retired=$true}
}
function After-Close($h){
 Need ($h.retired -and $h.row.retired -and (Same $h.mark (Mark $h.path))) 'POST_CLOSE_REPEAT'
 Need (Same-Access $h.row (Protected-Access $h.path $h.row.role)) 'POST_CLOSE_ACCESS'
}
try{
 Need ($script:authority-ceq'ADMITTED_METADATA_ONLY' -and $script:expectedParent-cmatch '\A[a-f0-9]{64}\z' -and
       $script:expectedParent-cne('0'*64) -and $known.Count-eq2 -and $script:stockCap-eq5242880L) 'AUTHORITY_UNADMITTED'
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
          $env:GITHUB_WORKFLOW_SHA-ceq$env:GITHUB_SHA -and $env:GITHUB_JOB-ceq'selected-target-declaration-metadata' -and
          $env:GITHUB_WORKFLOW_REF-ceq'strmt7/FlitzRAM/.github/workflows/flitz-ram-r7c-selected-target-declaration-metadata.yml@refs/heads/main') 'EXACT_EVENT_GATE'
    $script:result.phase='image'
    Need ($env:ImageOS-ceq'win25-vs2026' -and $env:ImageVersion-ceq'20261213.340.1' -and
          [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
          [Environment]::OSVersion.Version.Build-eq26100 -and [Environment]::Is64BitProcess -and
          [Environment]::Version.Major-eq10 -and [Environment]::Version.Minor-eq0 -and [Environment]::Version.Build-eq16 -and [Environment]::Version.Revision-eq -1 -and
          $PSVersionTable.PSVersion.ToString()-ceq'7.6.11' -and
          $ExecutionContext.SessionState.LanguageMode.ToString()-ceq'FullLanguage' -and
          [string]::Equals($PSHOME,$roots['engine'],[StringComparison]::OrdinalIgnoreCase)) 'EXACT_IMAGE_GATE'
 Observe-Root
 $script:result.phase='stock-engine'
    Aux-Prepare 'CURRENT_PROCESS' $null
    $procClosed=$false
    try{
        Aux-Reserve 'CURRENT_PROCESS'
        $script:aux.value=[Diagnostics.Process]::GetCurrentProcess()
        Need ($null-ne$script:aux.value) 'KNOWN_CURRENT_PROCESS_OWNER'
        Aux-Admit 'CURRENT_PROCESS'
        # MainModule is a returned disposable Component. Reserve and retain
        # it before acquisition, retire module then process on known outcome.
        $script:aux.relatedReserved=$true;$script:acquireUnknown=$true
        $script:aux.related=$script:aux.value.MainModule
        Need ($script:aux.related -is [Diagnostics.ProcessModule] -and $script:aux.related -is [IDisposable]) 'KNOWN_CURRENT_MODULE_OWNER'
        $script:aux.relatedKnown=$true;$script:aux.relatedReserved=$false;$script:acquireUnknown=$false
        Need ($script:aux.value.Id-eq$PID -and [string]::Equals($script:aux.related.FileName,[IO.Path]::Combine($script:psRoot,'pwsh.exe'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_ENGINE_PATH'
    }finally{$procClosed=Aux-Finish 'CURRENT_PROCESS'}
    Need $procClosed 'CURRENT_PROCESS_CLOSE'
    Need ([string]::Equals([System.Management.Automation.Language.Parser].Assembly.Location,[IO.Path]::Combine($script:psRoot,'System.Management.Automation.dll'),[StringComparison]::OrdinalIgnoreCase)) 'EXACT_LOADED_SMA_PATH'

 foreach($spec in $known){Hold $spec}
 Need ($script:held.Count-eq2 -and $script:paths.Count-eq2 -and $script:result.hashCalls-eq2 -and
       $script:result.hashBytes-eq$script:result.reservedBytes -and $script:result.jsonReads-eq2 -and
       $script:result.jsonBodyHashes-eq2 -and $script:result.peReads-eq0 -and $script:result.peReadBytes-eq0L -and
       $script:result.jsonReadBytes-eq$script:result.reservedBytes -and
       $script:result.selectedDeclarationReads-eq1 -and $script:result.reservedBytes-eq100484L -and
       $script:result.reservedBytes-eq($script:held[0].row.bytes+$script:held[1].row.bytes)) 'FIRST_ROSTER'
 $script:result.stockRoles=2;$script:result.phase='context-declaration'
 $context=Context-Observation
 $script:result.phase='stock-repeat'
 Observe-Root
 foreach($h in $script:held){
  Need ((Same $h.mark (Mark $h.path)) -and (Hash $h.stream $h.row.bytes)-ceq$h.row.sha256 -and
        (Same-Access $h.row (Protected-Access $h.path $h.row.role))) 'STOCK_HELD_REPEAT'
  Need (Same-Typed $h.row.declaration (Observe-Json $h)) 'JSON_HELD_REPEAT'
  $h.row.repeat=$true
 }
 Need ($script:result.hashCalls-eq4 -and $script:result.hashBytes-eq(2L*$script:result.reservedBytes) -and
       $script:result.jsonReads-eq4 -and $script:result.jsonBodyHashes-eq4 -and $script:result.peReads-eq0 -and
       $script:result.peReadBytes-eq0L -and $script:result.jsonReadBytes-eq(2L*$script:result.reservedBytes) -and
       $script:result.selectedDeclarationReads-eq2 -and
       $script:result.knownAuxClose -and $script:result.contextSnapshots-eq1 -and $script:result.contextGetDataCalls-eq2) 'COMPLETE_ROSTER'
 $contextRepeat=Context-Observation
 Need ($script:result.contextSnapshots-eq2 -and $script:result.contextGetDataCalls-eq4 -and
       (Same-Typed $context $contextRepeat)) 'COMPLETE_CONTEXT_REPEAT'
 $script:result.phase='known-close'
 for($i=$script:held.Count-1;$i-ge0;$i--){Close-One $script:held[$i] $true}
 Need (!$script:acquireUnknown -and !$script:earlyCloseUnknown -and !$script:unknownDirect) 'EARLY_CLOSE_KNOWN'
 $script:result.knownClose=$true
 foreach($h in $script:held){After-Close $h}
 Observe-Root
 $script:result.postClose=$true
 $rows=[Collections.Generic.List[object]]::new()
 foreach($h in $script:held){$rows.Add($h.row)}
 $script:result.rows=$rows.ToArray();$script:result.hostContext=$context
 $script:result.phase='complete';$script:result.state='SELECTED_TARGET_DECLARATION_METADATA_OBSERVATION_PASS'
}catch{
 if($script:result.predicate-ceq'NONE'){$script:result.predicate='UNEXPECTED_SELECTED_TARGET_JSON_DECLARATION_METADATA'}
 $script:result.state='HOLD'
}finally{
 $script:result.auxSlotEmpty=($script:aux.kind-ceq'NONE' -and !$script:aux.reserved -and !$script:aux.known -and
  !$script:aux.closeAttempted -and !$script:aux.relatedReserved -and !$script:aux.relatedKnown -and
  !$script:aux.relatedCloseAttempted -and !$script:aux.relatedRetired -and
  $null-eq$script:aux.value -and $null-eq$script:aux.context -and $null-eq$script:aux.sequence -and $null-eq$script:aux.related)
 if(!$script:result.auxSlotEmpty -and !$script:acquireUnknown){$script:earlyCloseUnknown=$true}
 if(!$script:unknownDirect -and !$script:acquireUnknown -and !$script:earlyCloseUnknown){
  try{for($i=$script:held.Count-1;$i-ge0;$i--){if(!$script:held[$i].closeAttempted){Close-One $script:held[$i] $true}}}catch{$script:earlyCloseUnknown=$true}
 }
 $script:result.acquireUnknown=$script:acquireUnknown;$script:result.closeUnknown=$script:earlyCloseUnknown
 if($script:acquireUnknown -or $script:earlyCloseUnknown -or $script:unknownDirect){$script:result.state='HOLD'}
 if($script:result.state-cne'SELECTED_TARGET_DECLARATION_METADATA_OBSERVATION_PASS'){$script:result.rows=@();$script:result.hostContext=$null}
 [Console]::WriteLine([System.Text.Json.JsonSerializer]::Serialize([object]$script:result,[Collections.Specialized.OrderedDictionary],[System.Text.Json.JsonSerializerOptions]::new()))
}
if($script:result.state-ceq'SELECTED_TARGET_DECLARATION_METADATA_OBSERVATION_PASS' -and $script:result.knownClose -and $script:result.postClose -and
 $script:result.auxSlotEmpty -and !$script:unknownDirect -and !$script:acquireUnknown -and !$script:earlyCloseUnknown){return 0}
return 78
