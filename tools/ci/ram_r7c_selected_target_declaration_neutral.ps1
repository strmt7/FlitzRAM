# Pure synthetic harness only. All fixture data is internally invented and frozen.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:result=@{predicate='NONE'}
$script:checks=0
$script:parseState=[pscustomobject]@{document=$null;reserved=$false;known=$false;closeAttempted=$false;unknown=$false;terminalSyntax=$false}
function Need([bool]$ok,[string]$reason){
 if(!$ok){$script:result.predicate=$reason;throw [InvalidOperationException]::new('selected declaration predicate')}
}
function Check([bool]$ok){
 if(!$ok){throw [InvalidOperationException]::new('R7C_SELECTED_TARGET_NEUTRAL_HOLD')}
 $script:checks++
}
function Hash-Hex([byte[]]$bytes,[bool]$sha1){
 if($sha1){$raw=[Security.Cryptography.SHA1]::HashData($bytes)}
 else{$raw=[Security.Cryptography.SHA256]::HashData($bytes)}
 return [Convert]::ToHexString($raw).ToLowerInvariant()
}
function Fixture-Pin([byte[]]$raw,$want){
 $prefix=[Text.Encoding]::ASCII.GetBytes('blob '+$raw.Length.ToString([Globalization.CultureInfo]::InvariantCulture)+[char]0)
 $wrapped=[byte[]]::new($prefix.Length+$raw.Length)
 [Array]::Copy($prefix,0,$wrapped,0,$prefix.Length)
 [Array]::Copy($raw,0,$wrapped,$prefix.Length,$raw.Length)
 return ($raw.Length-eq$want.extent -and
   [string]::Equals((Hash-Hex $raw $false),$want.sha,[StringComparison]::Ordinal) -and
   [string]::Equals((Hash-Hex $wrapped $true),$want.git1,[StringComparison]::Ordinal) -and
   [string]::Equals((Hash-Hex $wrapped $false),$want.git256,[StringComparison]::Ordinal))
}
function Same-Vector($actual,[int[]]$want){
 if($actual.Length-ne$want.Length){return $false}
 for($i=0;$i-lt$want.Length;$i++){if($actual[$i]-ne$want[$i]){return $false}}
 return $true
}
function Same-Projection($actual,$want){
 if($null-eq$actual -or $null-eq$want -or $actual.Count-ne15){return $false}
 foreach($key in @('nodes','nameClass','nameLength','targetCount','libraryCount','selectedCount','assets','matched')){
  if($actual[$key]-ne$want[$key]){return $false}
 }
 foreach($key in @('nameAscii','namePrefix')){
  if($actual[$key]-isnot[bool] -or $actual[$key]-ne$want[$key]){return $false}
 }
 if(![string]::Equals($actual.targetStatus,$want.targetStatus,[StringComparison]::Ordinal)){return $false}
 foreach($key in @('libraryCounts','targetCounts','assetKinds')){
  if(!(Same-Vector $actual[$key] $want[$key])){return $false}
 }
 if($actual.rows.Length-ne$want.rowCount -or $want.rowFlat.Length-ne7*$want.rowCount){return $false}
 for($i=0;$i-lt$actual.rows.Length;$i++){
  if($actual.rows[$i].Length-ne7){return $false}
  for($j=0;$j-lt7;$j++){
   if($actual.rows[$i][$j]-ne$want.rowFlat[7*$i+$j]){return $false}
  }
 }
 return $true
}
function Fixture-Projection([byte[]]$raw,[bool]$syntaxOnly){
 $state=$script:parseState
 Check (!$state.reserved -and !$state.known -and !$state.closeAttempted -and !$state.unknown -and !$state.terminalSyntax -and $null-eq$state.document)
 $script:result.predicate='NONE';$projection=$null;$reason='OK'
 try{
  Json-Preflight $raw
  $options=[System.Text.Json.JsonDocumentOptions]::new()
  # Pure fixture-only parser cap allows the separate depth-20 declaration walk
  # to reject its directed depth case. This is not a stock actor parser change.
  $options.MaxDepth=64;$options.AllowTrailingCommas=$false
  $options.CommentHandling=[System.Text.Json.JsonCommentHandling]::Disallow
  $state.reserved=$true
  try{
   $state.document=[System.Text.Json.JsonDocument]::Parse([System.ReadOnlyMemory[byte]]::new($raw),$options)
   if($null-eq$state.document -or $state.document-isnot[System.Text.Json.JsonDocument]){
    $state.unknown=$true;throw [InvalidOperationException]::new('fixture parse acquisition unknown')
   }
   $state.known=$true;$state.reserved=$false
  }catch{
   # The final invented malformed fixture has no returned document. This
   # typed syntax failure is terminal; no follow-on acquisition/cleanup, and
   # no claim concerning internal parser owners or cleanup.
   $errorObject=$_.Exception
   $syntax=($errorObject-is[System.Text.Json.JsonException] -or
       ($errorObject-is[System.Management.Automation.MethodInvocationException] -and
        $null-ne$errorObject.InnerException -and $errorObject.InnerException-is[System.Text.Json.JsonException]))
   if($syntaxOnly -and $syntax -and $null-eq$state.document -and $state.reserved -and !$state.known -and !$state.unknown){
    $state.terminalSyntax=$true
    return [pscustomobject]@{reason='JSON_PARSE';projection=$null}
   }
   $state.unknown=$true;throw
  }
  try{
   $projection=Selected-Declaration $state.document
  }finally{
   if(!$state.known -or $state.closeAttempted -or $null-eq$state.document){
    $state.unknown=$true;throw [InvalidOperationException]::new('fixture parser retirement unknown')
   }
   $state.closeAttempted=$true
   try{$state.document.Dispose()}catch{$state.unknown=$true;throw}
   $state.document=$null;$state.known=$false;$state.closeAttempted=$false
  }
 }catch{
  if($state.unknown -or $state.reserved -or $state.known -or $state.closeAttempted -or $null-ne$state.document -or
     [string]::Equals($script:result.predicate,'NONE',[StringComparison]::Ordinal)){throw}
  $reason=$script:result.predicate
 }
 return [pscustomobject]@{reason=$reason;projection=$projection}
}

# Original bounded selected-target asset declaration helpers. No actual actor, file, host, tool or resolver.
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

function Series-Json([int]$count,[string]$left,[string]$prefix,[string]$suffix,[string]$right){
 $entries=[string[]]::new($count)
 for($i=0;$i-lt$count;$i++){
  $entries[$i]=$prefix+$i.ToString([Globalization.CultureInfo]::InvariantCulture)+$suffix
 }
 return ($left+[string]::Join(',',$entries)+$right)
}
function Sparse-Rows([int]$cap){
 $keys=@('Microsoft.Security.Extensions/1.4.0','System.Security.Cryptography.Pkcs/10.0.16',
         'Microsoft.NETCore.App.Runtime.win-x64/10.0.16','Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.16')
 $leaves=@('Microsoft.Security.Extensions.dll','System.Security.Cryptography.Pkcs.dll')
 $types=@('runtime','native','resources','unknown')
 $rids=@('win-x64','win-x86','win-arm64','win','unknown-rid')
 $count=0;$packages=[Collections.Generic.List[string]]::new(4);$libraries=[Collections.Generic.List[string]]::new(4)
 foreach($key in $keys){
  $items=[Collections.Generic.List[string]]::new(40)
  foreach($leaf in $leaves){
   foreach($type in $types){
    foreach($rid in $rids){
     if($count-ge$cap){continue}
     $ordinal=$count.ToString([Globalization.CultureInfo]::InvariantCulture)
     $items.Add(('"'+$ordinal+'/'+$leaf+'":{"assetType":"'+$type+'","rid":"'+$rid+'"}'))
     $count++
    }
   }
  }
  $packages.Add(('"'+$key+'":{"runtimeTargets":{'+[string]::Join(',',$items.ToArray())+'}}'))
  $libraries.Add(('"'+$key+'":{"type":"package"}'))
 }
 return ('{"runtimeTarget":{"name":"other"},"targets":{"other":{'+[string]::Join(',',$packages.ToArray())+'}},"libraries":{'+[string]::Join(',',$libraries.ToArray())+'}}')
}
function Invented-Json([string]$id){
 switch -CaseSensitive ($id){
  'empty_other' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{}}' }
  'known_x64' { return '{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0/win-x64"},"targets":{".NETCoreApp,Version=v10.0/win-x64":{}},"libraries":{}}' }
  'known_fd' { return '{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0"},"targets":{".NETCoreApp,Version=v10.0":{}},"libraries":{}}' }
  'absent_other' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"other":{}},"libraries":{}}' }
  'absent_case' { return '{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0/win-x64"},"targets":{".netcoreapp,version=v10.0/win-x64":{}},"libraries":{}}' }
  'nul_lookup' { return '{"runtimeTarget":{"name":"invented\u0000target"},"targets":{"invented\u0000target":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{"Microsoft.Security.Extensions.dll":{}}}}},"libraries":{"Microsoft.Security.Extensions/1.4.0":{"type":"package"}}}' }
  'other_target_ignored' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{},"hidden":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{"Microsoft.Security.Extensions.dll":{}}}}},"libraries":{}}' }
  'library_no_assets' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{}}},"libraries":{"Microsoft.Security.Extensions/1.4.0":{"type":"package"}}}' }
  'desktop_pack_pkcs' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.16":{"runtime":{"lib/System.Security.Cryptography.Pkcs.dll":{}}}}},"libraries":{"Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.16":{"type":"runtimepack"}}}' }
  'netcore_pack_security' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.NETCore.App.Runtime.win-x64/10.0.16":{"native":{"bin\\Microsoft.Security.Extensions.dll":{}}}}},"libraries":{"Microsoft.NETCore.App.Runtime.win-x64/10.0.16":{"type":"runtimepack"}}}' }
  'case_other_package' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"microsoft.security.extensions/1.4.0":{"runtime":{"Microsoft.Security.Extensions.dll":{}}}}},"libraries":{"microsoft.security.extensions/1.4.0":{"type":"project"}}}' }
  'other_versions' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/9.0.0":{"runtime":{"Microsoft.Security.Extensions.dll":{}}},"System.Security.Cryptography.Pkcs/9.0.0":{"native":{"System.Security.Cryptography.Pkcs.dll":{}}}}},"libraries":{"Microsoft.Security.Extensions/9.0.0":{"type":"package"},"System.Security.Cryptography.Pkcs/9.0.0":{"type":"package"}}}' }
  'nul_versions' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0\u0000":{"runtime":{"Microsoft.Security.Extensions.dll":{}}},"System.Security.Cryptography.Pkcs/10.0.16­":{"runtime":{"System.Security.Cryptography.Pkcs.dll":{}}}}},"libraries":{"Microsoft.Security.Extensions/1.4.0\u0000":{"type":"package"},"System.Security.Cryptography.Pkcs/10.0.16­":{"type":"package"}}}' }
  'unjoined_assets' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{"Microsoft.Security.Extensions.dll":{}}}}},"libraries":{"Microsoft.Security.Extensions/9.0":{"type":"package"}}}' }
  'typed_library_classes' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{}},"libraries":{"Microsoft.Security.Extensions/1.4.0":{"type":"package"},"Microsoft.Security.Extensions/9":{"type":"project"},"System.Security.Cryptography.Pkcs/10.0.16":{"type":"runtimepack"},"System.Security.Cryptography.Pkcs/9":{"type":"Package"},"Microsoft.NETCore.App.Runtime.win-x64/10.0.16":{"type":"package\u0000"},"Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.16":{"type":"runtimepack"},"invented-other/1.0":{"type":"invented"}}}' }
  'leaf_relations' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"invented-other/1.0":{"runtime":{"Microsoft.Security.Extensions.dll":{},"a/Microsoft.Security.Extensions.dll":{},"b\\Microsoft.Security.Extensions.dll":{},"microsoft.security.extensions.dll":{},"a/SYSTEM.SECURITY.CRYPTOGRAPHY.PKCS.DLL":{},"b\\System.Security.Cryptography.Pkcs.dll":{},"prefixSystem.Security.Cryptography.Pkcs.dll":{},"Microsoft.Security.Extensions.dll\u0000":{},"Microsoft.Security.Exte­nsions.dll":{},"System.Security.Cryptography.Pkcs.dlĺ":{},"a/System.Security.Cryptography.Pkcs.dll/tail":{}}}}},"libraries":{"invented-other/1.0":{"type":"package"}}}' }
  'regular_native_rid' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{"Microsoft.Security.Extensions.dll":{}},"native":{"native/Microsoft.Security.Extensions.dll":{}},"runtimeTargets":{"0/0/Microsoft.Security.Extensions.dll":{"assetType":"runtime","rid":"win-x64"},"0/1/Microsoft.Security.Extensions.dll":{"assetType":"native","rid":"win-x64"},"0/2/Microsoft.Security.Extensions.dll":{"assetType":"resources","rid":"win-x64"},"1/0/Microsoft.Security.Extensions.dll":{"assetType":"runtime","rid":"win-x86"},"1/1/Microsoft.Security.Extensions.dll":{"assetType":"native","rid":"win-x86"},"1/2/Microsoft.Security.Extensions.dll":{"assetType":"resources","rid":"win-x86"},"2/0/Microsoft.Security.Extensions.dll":{"assetType":"runtime","rid":"win-arm64"},"2/1/Microsoft.Security.Extensions.dll":{"assetType":"native","rid":"win-arm64"},"2/2/Microsoft.Security.Extensions.dll":{"assetType":"resources","rid":"win-arm64"},"3/0/Microsoft.Security.Extensions.dll":{"assetType":"runtime","rid":"win"},"3/1/Microsoft.Security.Extensions.dll":{"assetType":"native","rid":"win"},"3/2/Microsoft.Security.Extensions.dll":{"assetType":"resources","rid":"win"},"other/Microsoft.Security.Extensions.dll":{"assetType":"Runtime","rid":"Win-X64"},"odd/System.Security.Cryptography.Pkcs.dll":{"assetType":"runtime\u0000","rid":"win-x64\u0000"}}}}},"libraries":{"Microsoft.Security.Extensions/1.4.0":{"type":"package"}}}' }
  'near_field_ignored' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"Runtime":{"Microsoft.Security.Extensions.dll":{}},"native\u0000":{"System.Security.Cryptography.Pkcs.dll":{}},"runtimeTarg­ets":{"Microsoft.Security.Extensions.dll":{}}}}},"libraries":{"Microsoft.Security.Extensions/1.4.0":{"type":"package"}}}' }
  'runtime_leaf_other_vendor' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"invented-other/1.0":{"runtime":{"a/System.Security.Cryptography.Pkcs.dll":{}}}}},"libraries":{"invented-other/1.0":{"type":"package"}}}' }
  'name512' { return '{"runtimeTarget":{"name":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},"targets":{"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx":{}},"libraries":{}}' }
  'name513' { return '{"runtimeTarget":{"name":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},"targets":{"invented/target":{}},"libraries":{}}' }
  'name_empty' { return '{"runtimeTarget":{"name":""},"targets":{"invented/target":{}},"libraries":{}}' }
  'name_number' { return '{"runtimeTarget":{"name":42},"targets":{"invented/target":{}},"libraries":{}}' }
  'missing_runtimeTarget' { return '{"targets":{"invented/target":{}},"libraries":{}}' }
  'targets_array' { return '{"runtimeTarget":{"name":"invented/target"},"targets":[],"libraries":{}}' }
  'libraries_array' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":[]}' }
  'selected_null' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":null},"libraries":{}}' }
  'selected_entry_null' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{"invented/1":null}},"libraries":{}}' }
  'library_null' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{"x":null}}' }
  'library_missing_type' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{"x":{}}}' }
  'library_type_number' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{"x":{"type":8}}}' }
  'runtime_array' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtime":[]}}},"libraries":{}}' }
  'runtime_asset_null' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{"Microsoft.Security.Extensions.dll":null}}}},"libraries":{}}' }
  'native_asset_number' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"native":{"Microsoft.Security.Extensions.dll":3}}}},"libraries":{}}' }
  'rid_missing_type' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{"Microsoft.Security.Extensions.dll":{"rid":"win-x64"}}}}},"libraries":{}}' }
  'rid_missing_rid' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{"Microsoft.Security.Extensions.dll":{"assetType":"runtime"}}}}},"libraries":{}}' }
  'rid_numeric_type' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{"Microsoft.Security.Extensions.dll":{"assetType":1,"rid":"win-x64"}}}}},"libraries":{}}' }
  'rid_numeric_rid' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{"Microsoft.Security.Extensions.dll":{"assetType":"runtime","rid":1}}}}},"libraries":{}}' }
  'rid_other_missing' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{"unknown.dll":{"rid":"win-x64"}}}}},"libraries":{}}' }
  'targets64' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{},"t0":{},"t1":{},"t2":{},"t3":{},"t4":{},"t5":{},"t6":{},"t7":{},"t8":{},"t9":{},"t10":{},"t11":{},"t12":{},"t13":{},"t14":{},"t15":{},"t16":{},"t17":{},"t18":{},"t19":{},"t20":{},"t21":{},"t22":{},"t23":{},"t24":{},"t25":{},"t26":{},"t27":{},"t28":{},"t29":{},"t30":{},"t31":{},"t32":{},"t33":{},"t34":{},"t35":{},"t36":{},"t37":{},"t38":{},"t39":{},"t40":{},"t41":{},"t42":{},"t43":{},"t44":{},"t45":{},"t46":{},"t47":{},"t48":{},"t49":{},"t50":{},"t51":{},"t52":{},"t53":{},"t54":{},"t55":{},"t56":{},"t57":{},"t58":{},"t59":{},"t60":{},"t61":{},"t62":{}},"libraries":{}}' }
  'targets65' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{},"t0":{},"t1":{},"t2":{},"t3":{},"t4":{},"t5":{},"t6":{},"t7":{},"t8":{},"t9":{},"t10":{},"t11":{},"t12":{},"t13":{},"t14":{},"t15":{},"t16":{},"t17":{},"t18":{},"t19":{},"t20":{},"t21":{},"t22":{},"t23":{},"t24":{},"t25":{},"t26":{},"t27":{},"t28":{},"t29":{},"t30":{},"t31":{},"t32":{},"t33":{},"t34":{},"t35":{},"t36":{},"t37":{},"t38":{},"t39":{},"t40":{},"t41":{},"t42":{},"t43":{},"t44":{},"t45":{},"t46":{},"t47":{},"t48":{},"t49":{},"t50":{},"t51":{},"t52":{},"t53":{},"t54":{},"t55":{},"t56":{},"t57":{},"t58":{},"t59":{},"t60":{},"t61":{},"t62":{},"EXTRA":{}},"libraries":{}}' }
  'libraries4096' { return (Series-Json 4096 '{"runtimeTarget":{"name":"other"},"targets":{"other":{}},"libraries":{' '"p' '":{"type":"package"}' '}}') }
  'libraries4097' { return (Series-Json 4097 '{"runtimeTarget":{"name":"other"},"targets":{"other":{}},"libraries":{' '"p' '":{"type":"package"}' '}}') }
  'selected4096' { return (Series-Json 4096 '{"runtimeTarget":{"name":"other"},"targets":{"other":{' '"p' '":{}' '}},"libraries":{}}') }
  'selected4097' { return (Series-Json 4097 '{"runtimeTarget":{"name":"other"},"targets":{"other":{' '"p' '":{}' '}},"libraries":{}}') }
  'runtime512' { return (Series-Json 512 '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{' '"a' '":{}' '}}}},"libraries":{}}') }
  'runtime513' { return (Series-Json 513 '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtime":{' '"a' '":{}' '}}}},"libraries":{}}') }
  'native512' { return (Series-Json 512 '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"native":{' '"a' '":{}' '}}}},"libraries":{}}') }
  'native513' { return (Series-Json 513 '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"native":{' '"a' '":{}' '}}}},"libraries":{}}') }
  'runtimeTargets512' { return (Series-Json 512 '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{' '"a' '":{"assetType":"runtime","rid":"win-x64"}' '}}}},"libraries":{}}') }
  'runtimeTargets513' { return (Series-Json 513 '{"runtimeTarget":{"name":"other"},"targets":{"other":{"Microsoft.Security.Extensions/1.4.0":{"runtimeTargets":{' '"a' '":{"assetType":"runtime","rid":"win-x64"}' '}}}},"libraries":{}}') }
  'rows128' { return (Sparse-Rows 128) }
  'rows129' { return (Sparse-Rows 129) }
  'preflight65536plus' { return ('{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{},"extra":['+([string]::Join(',',([string[]]@('0')*65536)))+']}') }
  'tree_depth21' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{},"extra":[[[[[[[[[[[[[[[[[[[[[null]]]]]]]]]]]]]]]]]]]]]}' }
  'string8193' { return ('{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{},"extra":"'+('x'*8193)+'"}') }
  'key513' { return '{"runtimeTarget":{"name":"invented/target"},"targets":{"invented/target":{}},"libraries":{},"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx":0}' }
  'duplicate_exact' { return '{"runtimeTarget":{"name":"x"},"targets":{"x":{}},"libraries":{},"libraries":{}}' }
  'duplicate_escaped' { return '{"runtimeTarget":{"name":"x"},"targets":{"x":{}},"libraries":{},"libra\u0072ies":{}}' }
  'case_distinct' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{}},"libraries":{"Name":{"type":"package"},"name":{"type":"project"}}}' }
  'composed_distinct' { return '{"runtimeTarget":{"name":"other"},"targets":{"other":{}},"libraries":{"café":{"type":"package"},"café":{"type":"project"}}}' }
  'malformed_json' { return '{"runtimeTarget":' }
  default{throw [InvalidOperationException]::new('invented fixture identifier')}
 }
}

$expected=@(
 [ordered]@{id='empty_other';reason='OK';extent=92;sha='5aab95a92635c7b2fa94d30636f3fe3bdc454099c38cd38973301b7d63234827';git1='656f4b6748eda82963c334d404a6de63f14e2304';git256='95acb162511f50b8905036f8dcd406e32f278ce6c4ddaee26db9aa56b090152e';preflight=13;result=[ordered]@{nodes=6;nameClass=2;nameAscii=$true;nameLength=15;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='known_x64';reason='OK';extent=128;sha='163fe2e46437a2b04f9598db30bfaacda9c12342a86a3ef6421790d1fa9da7d0';git1='5ec7ec757a195080101268029049daf81c6809f1';git256='b7069af037473bf195058f3a0338471d126fbdaf157a9d0a8f88fb9f8f1ef229';preflight=15;result=[ordered]@{nodes=6;nameClass=0;nameAscii=$true;nameLength=33;namePrefix=$true;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='known_fd';reason='OK';extent=112;sha='c4ca29187e61f45ea41ac98cb180e1355a36ef494d47d4b0fb4845cb52fad4e4';git1='a7227476c44146420fb0ff13ab4622689bba1434';git256='5f5fa6aba7e8a596097e96d924856c85ddf6c23c92601ee9606f6f2b6d5c27ff';preflight=15;result=[ordered]@{nodes=6;nameClass=1;nameAscii=$true;nameLength=25;namePrefix=$true;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='absent_other';reason='OK';extent=82;sha='34b04d1fe03a0efb960c52b30646e0a395641b45d0bebf7f20e8621ac736acd3';git1='e136aa0e5d67cbe11df8a58936d62297ebaae622';git256='1fc921b3514859e2f503b713d5061fdf4359ff514189db0ed01509e252818a2e';preflight=13;result=[ordered]@{nodes=6;nameClass=2;nameAscii=$true;nameLength=15;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_ABSENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='absent_case';reason='OK';extent=128;sha='8865d4fc40072c50fd18861ee1d9432908b5c77ef1838adc222fdb85f720341b';git1='517763c611ae7897549e15a75c921aa6b0c5da0b';git256='bee95e512ea7f9f79553d6ab8d7ccc1ac537946ad096b69b7a2cc541558531ff';preflight=15;result=[ordered]@{nodes=6;nameClass=0;nameAscii=$true;nameLength=33;namePrefix=$true;targetCount=1;targetStatus='SELECTED_TARGET_ABSENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='nul_lookup';reason='OK';extent=248;sha='73255d9091ad3175a9c3b06d11128a29b39b45cd6143968218d32b882e576b40';git1='4e25991a35b187bf47c148133ed8fb3e55817729';git256='37850c732cc4f46c5e6f008e88828cbaaf6a81d286d81acb14b97a63dd014002';preflight=22;result=[ordered]@{nodes=11;nameClass=2;nameAscii=$true;nameLength=15;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,1,0,0,0,0,0,0,0,0,0,0,0,0);assets=1;assetKinds=[int[]]@(1,0,0,0,0,0);matched=1;rowCount=1;rowFlat=[int[]]@(0,1,0,0,0,0,1)}}
 [ordered]@{id='other_target_ignored';reason='OK';extent=174;sha='7cac47454851ce4978aa89fe814b13bce6545c0a7425398d80d0c8cf959486ea';git1='e22c98f907f296ef95e68424478b964c90f5004c';git256='1c1792d5f5f227f94028a49c796b3e5cb0551a23dedf6ac11b4367ccdef4b0fc';preflight=22;result=[ordered]@{nodes=10;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=2;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='library_no_assets';reason='OK';extent=168;sha='d9c207660bbdae1ec81d1fb3b495433293eba75fea58eebfebc1a4560ab4510f';git1='4fce61460a4fe9d35cb1ce88d47293482e9ea4e7';git256='59cda297474201000a60b2081a9d76308c17c8cc5a95fdba6ca5d38907cd631e';preflight=18;result=[ordered]@{nodes=9;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,1,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='desktop_pack_pkcs';reason='OK';extent=264;sha='ccb39300960ff537ee49b4cd1b669b9e74500994c687bafa71fb681e1e949f08';git1='9422cb4da221fe4d3178ab96609a8e218b56eed3';git256='c85cc8df8d4788c518883f5b82287b2d75e563d68b2d107b70836088992e859f';preflight=22;result=[ordered]@{nodes=11;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,1,0,0);assets=1;assetKinds=[int[]]@(1,0,0,0,0,0);matched=1;rowCount=1;rowFlat=[int[]]@(5,1,1,0,0,1,1)}}
 [ordered]@{id='netcore_pack_security';reason='OK';extent=246;sha='976f1dbae33e0db705a8a5c9734b5577611d05feab4311baefc8cca1776f4b68';git1='0ddf7c3686d84858037be9da7d950d1ae648046b';git256='6ed4a536ed971bd15e96a92ed21aea243a2ed6044b9bcd8514a587b6d28a0207';preflight=22;result=[ordered]@{nodes=11;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,1,0,0,0,0);assets=1;assetKinds=[int[]]@(0,1,0,0,0,0);matched=1;rowCount=1;rowFlat=[int[]]@(4,1,0,1,0,2,1)}}
 [ordered]@{id='case_other_package';reason='OK';extent=218;sha='cb20cac31bc6351d548aab5aa9c55986722e0e68ff68674c2840d61e2a66ce07';git1='b30d0e4167af719ea325de214507892be76a7d18';git256='35f9d8907ac5906116cb23ef7b55fd81da8bc04a0b0039173178c74bba192115';preflight=22;result=[ordered]@{nodes=11;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,1);assets=1;assetKinds=[int[]]@(1,0,0,0,0,0);matched=1;rowCount=1;rowFlat=[int[]]@(6,1,0,0,0,0,1)}}
 [ordered]@{id='other_versions';reason='OK';extent=377;sha='6b4c13bd466d2d7bedc6ae96f3543e5af329d738e39b9083f823fe449f4388f9';git1='d66eb34da0fabc7e7ba315fd5996625edf0ef23a';git256='ff3d4ff5bcbbc0be9d48ec52add2904ec3def2dd875741da0d34a99f0138f1b7';preflight=33;result=[ordered]@{nodes=16;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=2;selectedCount=2;libraryCounts=[int[]]@(0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,1,0,0,0,1,0,0,0,0,0,0);assets=2;assetKinds=[int[]]@(1,1,0,0,0,0);matched=2;rowCount=2;rowFlat=[int[]]@(1,1,0,0,0,0,1,3,1,1,1,0,0,1)}}
 [ordered]@{id='nul_versions';reason='OK';extent=398;sha='2c4f84c0f61659aaa9ec4ca619edd6713d1c5d36f4981dd86c6260743d9bf9e6';git1='1c46e75f71fd07596177ec6e525bacd04971b4b0';git256='237aa86763031c6d013dfc6cfc17acd38f106f5405981f2ffa944e7452aa1ad7';preflight=33;result=[ordered]@{nodes=16;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=2;selectedCount=2;libraryCounts=[int[]]@(0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,1,0,0,0,1,0,0,0,0,0,0);assets=2;assetKinds=[int[]]@(2,0,0,0,0,0);matched=2;rowCount=2;rowFlat=[int[]]@(1,1,0,0,0,0,1,3,1,1,0,0,0,1)}}
 [ordered]@{id='unjoined_assets';reason='OK';extent=216;sha='c8b8710c00ae0d1617c4405ea326ef78ff778a74cc18fca9526d7fd5eefb598a';git1='0063b8a848235f7da12c84641dd2d81fc87d577c';git256='15522f4f93765414071c6199c71b39b9956d33f9d2796f57974f9603470f147a';preflight=22;result=[ordered]@{nodes=11;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=1;assetKinds=[int[]]@(1,0,0,0,0,0);matched=1;rowCount=1;rowFlat=[int[]]@(0,0,0,0,0,0,1)}}
 [ordered]@{id='typed_library_classes';reason='OK';extent=497;sha='2fd3edcffaac6a6184cd4e5979604ebd74d831fb367b2e277e78931321182b60';git1='9a9c3b4a0e53b55a4d91aa8ac92ed2f58b9e4880';git256='a2af06e6b8c10453f4fb8d7372501d48e01c0515f32fc9ae527da6aa187a764e';preflight=40;result=[ordered]@{nodes=20;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=7;selectedCount=0;libraryCounts=[int[]]@(1,0,0,0,0,1,0,0,0,0,1,0,0,0,0,1,0,0,0,1,0,0,1,0,0,0,0,1);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='leaf_relations';reason='OK';extent=627;sha='9db30d782926a9510b843c07d13d101013df70d701e132ec238d1ee376281b2c';git1='d69e7b82bc7da4d2f64ccb3119ae70e2027fa7be';git256='ec3d32b4ff644bbf63c0e4eb6cb65b94d05610d2d253248da2306bf9731aec33';preflight=52;result=[ordered]@{nodes=21;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,1);assets=11;assetKinds=[int[]]@(11,0,0,0,0,0);matched=6;rowCount=6;rowFlat=[int[]]@(6,1,0,0,0,0,1,6,1,0,0,0,1,1,6,1,0,0,0,2,1,6,1,0,0,0,3,1,6,1,1,0,0,2,1,6,1,1,0,0,3,1)}}
 [ordered]@{id='regular_native_rid';reason='OK';extent=1430;sha='c55d7b291ff56e62581a54bf58a0a076bc9365f2f36f5721301003d0adedbc0b';git1='1bd443b01f895bc99c1a685b57b971e1dbd9f560';git256='4c49bf8e7faab67bedbd48bc8ee12419789ce82f8430b0140285035e0fc3247a';preflight=113;result=[ordered]@{nodes=56;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,1,0,0,0,0,0,0,0,0,0,0,0,0);assets=16;assetKinds=[int[]]@(1,1,4,4,4,2);matched=16;rowCount=16;rowFlat=[int[]]@(0,1,0,0,0,0,1,0,1,0,1,0,1,1,0,1,0,2,1,1,1,0,1,0,2,2,1,1,0,1,0,2,3,1,1,0,1,0,2,4,1,1,0,1,0,3,1,1,1,0,1,0,3,2,1,1,0,1,0,3,3,1,1,0,1,0,3,4,1,1,0,1,0,4,1,1,1,0,1,0,4,2,1,1,0,1,0,4,3,1,1,0,1,0,4,4,1,1,0,1,0,5,5,1,1,0,1,1,5,5,1,1)}}
 [ordered]@{id='near_field_ignored';reason='OK';extent=338;sha='6723c02e154e399b0f1728ba72ad804bcebc3bc7d10b8f3b9e4afa8cafa3b947';git1='5d15b5505a256ffa1fbb52dbd723167387ea0c49';git256='744b64e0f8cc31adf56828b5dcf6a13032262e7174f4e84b07c6be1b0bb608a5';preflight=32;result=[ordered]@{nodes=15;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,1,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='runtime_leaf_other_vendor';reason='OK';extent=190;sha='29590f499a2ddf1e13f7dd46f3b94a0385106bd6a88f126754d7eb6193a19399';git1='197cf182019b2ee7169f3ddc120c7145d414bf14';git256='40ec23c97c21508236f0a6b82abaa6d5a74fad14f43d9a3e76d32072424ecf77';preflight=22;result=[ordered]@{nodes=11;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=1;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,1);assets=1;assetKinds=[int[]]@(1,0,0,0,0,0);matched=1;rowCount=1;rowFlat=[int[]]@(6,1,1,0,0,1,1)}}
 [ordered]@{id='name512';reason='OK';extent=1086;sha='1253cc587edfaec205d483e693194c7038107dbd5ef6e3de9659da479768c516';git1='2eaf70e158421cc2a4c419cbca080a41206fbfc3';git256='30332936b8565b9b2efb1af239ed544000ff9b35d67ffbb60689c17d60df58ca';preflight=13;result=[ordered]@{nodes=6;nameClass=2;nameAscii=$true;nameLength=512;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='name513';reason='TARGET_NAME';extent=590;sha='a1db8614f5991074e4d545517a44f727d9935f924512756e0a58311c6e655311';git1='0ce502d170c5195629dfa2979ef48bdf510016a0';git256='3b944dc83b348e93e80678d1dadf0b7af8ecf8dcef6e8647c4eb492c36fb7db5';preflight=13;result=$null}
 [ordered]@{id='name_empty';reason='TARGET_NAME';extent=77;sha='06a37533b3b3c033c7806513335d4ac085e0b54002a96ab054c3584f376f3021';git1='5d857b7c0b15b7ff95194ea0dd328770201b33d6';git256='a3e496908dd903f5882ba09f3e77b296dd0056369757acd1e6719f14b9a39a7d';preflight=13;result=$null}
 [ordered]@{id='name_number';reason='JSON_STRING_FIELD';extent=77;sha='6dd92d7ac6826d94a3afd997e80705e933fdd8a9db6c1198d6fd5eadcf02cecb';git1='c00713e2448cf466a5c2853a37bb35685b4de946';git256='a968b809ad3febe03c6ffb17b0f7c5e5895d55700c25fa7d8be12d81d0feae94';preflight=13;result=$null}
 [ordered]@{id='missing_runtimeTarget';reason='JSON_REQUIRED_FIELD';extent=49;sha='55d1993ad6dba5b1dc0e82e666403bf2177bdf996ac6ef964b24a8e149dd1d88';git1='71083e84d0e75b914c4fb8eec6ac629e1cb9e668';git256='4e6c439285d6b83e5f2da4ad6cadb33533f9b976b5482bc3719d1b5051ea31c8';preflight=9;result=$null}
 [ordered]@{id='targets_array';reason='JSON_DEPS_OBJECTS';extent=72;sha='53decc2927d7b6e8c60cd7534edce4f4ea0b7350ee495870cdc900e586c87980';git1='ca3a5537dca2b61deab3e4e92a246dc776cf5301';git256='e09e479151f7e55f52c8fcf004deba899a42a12d55880e67608c6bd7e87a91c5';preflight=11;result=$null}
 [ordered]@{id='libraries_array';reason='JSON_DEPS_OBJECTS';extent=92;sha='07fd40988d49583998a3d7a9501d12e172a078a95fff300e7c7c98bdd7343f86';git1='7a704e97d3a8388fbbe9e86576c0a4492bd94b6b';git256='08b0a122ff288384e92f11cc738198b9dacc7dba5c1996a059da78cd579e4bee';preflight=13;result=$null}
 [ordered]@{id='selected_null';reason='TARGET_OBJECT';extent=94;sha='d969bbad4c5ecf64b4545d90a04f3e5108788644cde65cb32f8a1052d00311e7';git1='5e18daa9c283b92791e456ff9424fec0c974602b';git256='0f4eb5ff685f8641f6cc8e0f53830a9e889701c95a04e0c4f80c15a36ffc5b30';preflight=12;result=$null}
 [ordered]@{id='selected_entry_null';reason='TARGET_PACKAGE_OBJECT';extent=109;sha='e5481b38ef99771f04eca8612dea0e87575e5ac2da8b14f73f7bb7a2d2d19986';git1='b848358282c2f112e2b63d4cfb2c69c5e1ebbe95';git256='606f382f62fbff6471042e51716391f5b6db215b7825996be9a72c94bcb8ac09';preflight=14;result=$null}
 [ordered]@{id='library_null';reason='LIBRARY_OBJECT';extent=100;sha='0e5cbcd3a46ea2aa85c6aed74f580b7d2fb904a5cdf68dbe5c4f4c7933c1415e';git1='86902d70f9eebca385c0d9ab6b85106990c4dd6d';git256='57047f56b79acffe137bff95d0a03d3520fe535d50bfbfc2ce7a7ff8fbd8ba07';preflight=14;result=$null}
 [ordered]@{id='library_missing_type';reason='JSON_REQUIRED_FIELD';extent=98;sha='f70b51292c53f8a1fddac9c8416a18842f5ee0fb91f2dcd2c05b5dd45c48cafb';git1='77346640a6d856d04f6b04e9994b4be6a4e1dadf';git256='07def05fe1ede1e5309131ba3292ab719a97c343891c142b477df3c60711e9ad';preflight=15;result=$null}
 [ordered]@{id='library_type_number';reason='JSON_STRING_FIELD';extent=106;sha='3e9ceedde74f8c0278eea762d014d9e0f11fadeacf7e20b2134912365b285007';git1='6c74cea24f27591f8534244daa54052ca91df627';git256='f3114f509748e60d67a54340dffe0efc152cd96ae3f8aef83faf1e52913d086d';preflight=16;result=$null}
 [ordered]@{id='runtime_array';reason='ASSET_LIST_OBJECT';extent=124;sha='1c8b2d8096d6dab272749abe93fcda98046b94a96668e01a8612130f38c948c4';git1='f59612d1404c38eaf983b4357e0e6dbff5ebb38d';git256='39a8f9ead27d586c8fe5ac5954738871ca8c6033910c5a2dadcf92d2163955df';preflight=17;result=$null}
 [ordered]@{id='runtime_asset_null';reason='ASSET_OBJECT';extent=164;sha='7f4cd720e112fbc1a1fb77a51131a9a765277bc5597251de29efb359bed0b98d';git1='bd3c373678fd2a5568a90c2e0f457fed3adda1de';git256='43eb77f4c671ed368ba725c09c6a3496d1b0dd6cf076d01bbe6e012f47fa6ede';preflight=18;result=$null}
 [ordered]@{id='native_asset_number';reason='ASSET_OBJECT';extent=160;sha='23622d775f6556bc6d32e9f4381c1ba67a38b28f684f932ecde9734c22a2899a';git1='56641ca97828169a8f2c52b25747379c604d698e';git256='8e247ae489ad6e33048269767e95f77d8546270dc102bb4c1c4b5fc55418dc44';preflight=18;result=$null}
 [ordered]@{id='rid_missing_type';reason='JSON_REQUIRED_FIELD';extent=184;sha='07f5aded774c73fef749319635be40656e7b5775843c8cf84a1808ff6b0795f8';git1='d91c0f3af359fa421d72a4b62c957b204f453dab';git256='c9f8b6f372e71c29dad9910d69430c76bc5fd487d078f1edc692ade65bd42ac5';preflight=20;result=$null}
 [ordered]@{id='rid_missing_rid';reason='JSON_REQUIRED_FIELD';extent=190;sha='7ef79dd1413cb81e9e77fd40b5cd84b09e95d53bb8bcb1fa2b921c445b223d8a';git1='af01db4cdb7b0694a732f3b99db6937d61ccf697';git256='85268727e1d2fd3f49f437fb3c14bc6d13d960f5a3d787084cc8c88ee24e39e9';preflight=20;result=$null}
 [ordered]@{id='rid_numeric_type';reason='JSON_STRING_FIELD';extent=198;sha='153e2ff2236e5ccf710d29c679472243576a964d588e623a21d1b10e57fa2991';git1='b5c46498fb3d700742768810ada409c8026e1e0a';git256='853efb035595676b754d9b3c5004871776482cf9c23da3aa24b70309a74b990d';preflight=22;result=$null}
 [ordered]@{id='rid_numeric_rid';reason='JSON_STRING_FIELD';extent=198;sha='54fb1e2b4d6d4841b90e7bf8d86738874b855f619d9671cd9491bf195ed8d400';git1='49e974a5eba41a16b1d2d9d9a5d3ba4b03ff461d';git256='84105446c82338e9ebcd2a4a55ddd5125b8aae62180c16740a2145ddbd0498d6';preflight=22;result=$null}
 [ordered]@{id='rid_other_missing';reason='JSON_REQUIRED_FIELD';extent=162;sha='d20f4d8bc96f40dedfa319e8be4c00e63b3300fc9398dbaeee0c2f45dd7d8811';git1='a6faba94b6f6910e3824fd48b30f7b48c08db9e7';git256='6a27e71ec0dbb743a42604eb0a8094f09d538d5d7d4094bd33119fe1b4f3938e';preflight=20;result=$null}
 [ordered]@{id='targets64';reason='OK';extent=629;sha='85a2f3652e2f652bbf3a473f4f67e35a1958f29de5cad23dacca2ceaf911b71e';git1='5b624ed6448b10beb2e7bd50d400b2c8313e867a';git256='69faf21aea0c2ce9b9f6b28d50bc1f92f4773a5aa4df797ab7eeaac5fe78cc59';preflight=202;result=[ordered]@{nodes=69;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=64;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='targets65';reason='TARGET_COUNT';extent=640;sha='d3a568e7554fe4ece729529b33077125c292f029b2b5da787a10313099f12b45';git1='95ca09d65325944867f9e13419f27e35908038a8';git256='4f68ae3fc71fc5b3c3f2ad990bbf184a8fc7856357305ef0ea73c2c0a53ba89d';preflight=205;result=$null}
 [ordered]@{id='libraries4096';reason='OK';extent=109553;sha='4043300a0c85c2cef5fedff7b8a1825b14efb3c20de3c40852714c2d5c5626dc';git1='dbbec4bcfde77f17b93a0f481fd9a331d80361e2';git256='8f07589a63311811e4e4ae76f79ae4919c682b8d3c33390f47c88af1b5a4a746';preflight=16396;result=[ordered]@{nodes=8198;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=4096;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4096,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='libraries4097';reason='LIBRARY_COUNT';extent=109580;sha='af2f979493202718fa3719b6fab36111870ac4849944a7a583d9f19b7c6fd266';git1='ae180ae7f6c6d0bdf21046260766c9e6598c6122';git256='8d39a6bed8702b1f64e24a028c4ac2d2fdaebd5872b01e5884d7246899950162';preflight=16400;result=$null}
 [ordered]@{id='selected4096';reason='OK';extent=44017;sha='36c2411a89fa4f27879bb82049f72e4b4c7b0627eeff514a14a5a70f4c34a4e7';git1='26cf5bd83f20d7d3392fe0c204502faf7f471f15';git256='74f34073a32c4af3b03d23e52e1b88ebb64805b26cd8871f83578b4ab157bdf5';preflight=12300;result=[ordered]@{nodes=4102;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=4096;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,4096,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='selected4097';reason='SELECTED_COUNT';extent=44028;sha='4e078e140fe069537a65aa74fdc6f23e80884c79dc7d5f8309df9aff90777a79';git1='6ffde8d5c8be09e8f12c6ad366e598e80432aa1b';git256='c0fd640528b7ae2ac2e08e2796f0f1b50e492b86bf1d2f32fc91edddd5c224b1';preflight=12303;result=$null}
 [ordered]@{id='runtime512';reason='OK';extent=5133;sha='5871c90998e3efee37fcc6c8d368920532c652a5e2eae926ce1acae17af1cfaf';git1='4b9fde24409740a1a591e423a7f4f9d474f3e2f4';git256='c84e45ca63425f32b010b52ad601328b235661cf44157431cb91f4bbd809efd0';preflight=1552;result=[ordered]@{nodes=520;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=512;assetKinds=[int[]]@(512,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='runtime513';reason='ASSET_COUNT';extent=5143;sha='409b74d451695a3835b5de2500e11dd282937a47efcd3a86adcc4c1cab930c38';git1='69a7e465867b35644345b6187aaa2768f72a2df5';git256='39ba3b49ff802d0b6aa37ad5d1ba4cca55635a679e7151222ba7236b2f16832b';preflight=1555;result=$null}
 [ordered]@{id='native512';reason='OK';extent=5132;sha='92bc03d369d914c164f09cb9aacd93e515705f300c924cec208fe32557584928';git1='1dfd1dd7aeb58bc6856dd4c2394f691469a47194';git256='2c4593c405381811fe7ce573e297be2c23ee3a94b3697f29c7b3aeb6ffcfc256';preflight=1552;result=[ordered]@{nodes=520;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=512;assetKinds=[int[]]@(0,512,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='native513';reason='ASSET_COUNT';extent=5142;sha='dc0010180b1afc2e72e78a236e2d204ed7722d26ea00ef37424472b64bafd19a';git1='3d8bb376afe590cbe13226fd78d9cd3a7828f8fa';git256='f7ee671d84ab75122a507a3f074ceee71c26d9a978709aef14272e66fa40eccb';preflight=1555;result=$null}
 [ordered]@{id='runtimeTargets512';reason='OK';extent=24084;sha='3d62720a970da8aeeea37d7fe613f489d06ce8230f13db5ee9521844f5420ea4';git1='8a7d3522f62cf54dba99970b48c750eb2f5bb0aa';git256='b78f82171f2ba1f41f5acbe8612b969073c7e629c7ba7cf7d6aaef98122f8969';preflight=3088;result=[ordered]@{nodes=1544;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=0;selectedCount=1;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0);targetCounts=[int[]]@(1,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=512;assetKinds=[int[]]@(0,0,512,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='runtimeTargets513';reason='ASSET_COUNT';extent=24131;sha='1a1f31f54b3a1f9237c43d6915763f22ec7349d80636e08e6dc517d0bd4cef31';git1='f26cf54b9ce7c1777120a76ff5b1412581c0e889';git256='9d29c29e7f0964e2c9bc63865bd25e5310360efe4d039f3d6c5b0ca19d670bda';preflight=3094;result=$null}
 [ordered]@{id='rows128';reason='OK';extent=11049;sha='33a81fa42cb15c6b5bb9541c4b3fbea4d11dc8295e1bf347bad637ef860aa1c0';git1='d5eedc71bc58045192215de1f5cdaa847a9ff86a';git256='8f9f1e3807c8fd29ee4ec8c07615123be7a3096f32a8a144216ed2b57a3714aa';preflight=811;result=[ordered]@{nodes=406;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=4;selectedCount=4;libraryCounts=[int[]]@(1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0);targetCounts=[int[]]@(0,1,0,0,0,1,0,0,0,1,0,1,0,0);assets=128;assetKinds=[int[]]@(0,0,35,33,30,30);matched=128;rowCount=128;rowFlat=[int[]]@(0,1,0,2,1,1,1,0,1,0,2,2,1,1,0,1,0,2,3,1,1,0,1,0,2,4,1,1,0,1,0,2,5,1,1,0,1,0,3,1,1,1,0,1,0,3,2,1,1,0,1,0,3,3,1,1,0,1,0,3,4,1,1,0,1,0,3,5,1,1,0,1,0,4,1,1,1,0,1,0,4,2,1,1,0,1,0,4,3,1,1,0,1,0,4,4,1,1,0,1,0,4,5,1,1,0,1,0,5,1,1,1,0,1,0,5,2,1,1,0,1,0,5,3,1,1,0,1,0,5,4,1,1,0,1,0,5,5,1,1,0,1,1,2,1,1,1,0,1,1,2,2,1,1,0,1,1,2,3,1,1,0,1,1,2,4,1,1,0,1,1,2,5,1,1,0,1,1,3,1,1,1,0,1,1,3,2,1,1,0,1,1,3,3,1,1,0,1,1,3,4,1,1,0,1,1,3,5,1,1,0,1,1,4,1,1,1,0,1,1,4,2,1,1,0,1,1,4,3,1,1,0,1,1,4,4,1,1,0,1,1,4,5,1,1,0,1,1,5,1,1,1,0,1,1,5,2,1,1,0,1,1,5,3,1,1,0,1,1,5,4,1,1,0,1,1,5,5,1,1,2,1,0,2,1,1,1,2,1,0,2,2,1,1,2,1,0,2,3,1,1,2,1,0,2,4,1,1,2,1,0,2,5,1,1,2,1,0,3,1,1,1,2,1,0,3,2,1,1,2,1,0,3,3,1,1,2,1,0,3,4,1,1,2,1,0,3,5,1,1,2,1,0,4,1,1,1,2,1,0,4,2,1,1,2,1,0,4,3,1,1,2,1,0,4,4,1,1,2,1,0,4,5,1,1,2,1,0,5,1,1,1,2,1,0,5,2,1,1,2,1,0,5,3,1,1,2,1,0,5,4,1,1,2,1,0,5,5,1,1,2,1,1,2,1,1,1,2,1,1,2,2,1,1,2,1,1,2,3,1,1,2,1,1,2,4,1,1,2,1,1,2,5,1,1,2,1,1,3,1,1,1,2,1,1,3,2,1,1,2,1,1,3,3,1,1,2,1,1,3,4,1,1,2,1,1,3,5,1,1,2,1,1,4,1,1,1,2,1,1,4,2,1,1,2,1,1,4,3,1,1,2,1,1,4,4,1,1,2,1,1,4,5,1,1,2,1,1,5,1,1,1,2,1,1,5,2,1,1,2,1,1,5,3,1,1,2,1,1,5,4,1,1,2,1,1,5,5,1,1,4,1,0,2,1,1,1,4,1,0,2,2,1,1,4,1,0,2,3,1,1,4,1,0,2,4,1,1,4,1,0,2,5,1,1,4,1,0,3,1,1,1,4,1,0,3,2,1,1,4,1,0,3,3,1,1,4,1,0,3,4,1,1,4,1,0,3,5,1,1,4,1,0,4,1,1,1,4,1,0,4,2,1,1,4,1,0,4,3,1,1,4,1,0,4,4,1,1,4,1,0,4,5,1,1,4,1,0,5,1,1,1,4,1,0,5,2,1,1,4,1,0,5,3,1,1,4,1,0,5,4,1,1,4,1,0,5,5,1,1,4,1,1,2,1,1,1,4,1,1,2,2,1,1,4,1,1,2,3,1,1,4,1,1,2,4,1,1,4,1,1,2,5,1,1,4,1,1,3,1,1,1,4,1,1,3,2,1,1,4,1,1,3,3,1,1,4,1,1,3,4,1,1,4,1,1,3,5,1,1,4,1,1,4,1,1,1,4,1,1,4,2,1,1,4,1,1,4,3,1,1,4,1,1,4,4,1,1,4,1,1,4,5,1,1,4,1,1,5,1,1,1,4,1,1,5,2,1,1,4,1,1,5,3,1,1,4,1,1,5,4,1,1,4,1,1,5,5,1,1,5,1,0,2,1,1,1,5,1,0,2,2,1,1,5,1,0,2,3,1,1,5,1,0,2,4,1,1,5,1,0,2,5,1,1,5,1,0,3,1,1,1,5,1,0,3,2,1,1,5,1,0,3,3,1,1)}}
 [ordered]@{id='rows129';reason='ROW_CAP';extent=11124;sha='00ff7578b58ea528695264bc2603bf28a12279611f130ad4775a99414857cd52';git1='5d920be1b66af0bb7759393b5a84405a35b4c733';git256='c8b990250292f7eaef98d79aca2910cff67948076da7d66b75c0c7361ff03efa';preflight=817;result=$null}
 [ordered]@{id='preflight65536plus';reason='JSON_PREFLIGHT_CAP';extent=131174;sha='80bb7ddd462eb8f483f5c94fbb2d6a52d45e938d1a45973a218edba7d7699af8';git1='56feab0bb7d5009022ea2a82925e1b62ff014702';git256='0a9ce1bcc9ae2079dc03bc8d0aabb2242d760d103e528ce2181404f994864539';preflight=65551;result=$null}
 [ordered]@{id='tree_depth21';reason='JSON_TREE_CAP';extent=147;sha='6e91c594530cc220223d8f81cce6efb364e45e96794593944fb4340be81ff1e5';git1='0d193a5671d447993a5b25fe11c54984e564bf1b';git256='62b7ddd5a6a76dd3401b8e1c555f3b08a08decabde22a5efdaa9f29ea170e875';preflight=36;result=$null}
 [ordered]@{id='string8193';reason='JSON_STRING_CAP';extent=8296;sha='f91b28c40ef35e408b644971d2f9d41e5fa32ff80d1a4ea008eaf2850b35fbca';git1='b2e55672621efec78e755e2d0f92f7181edee333';git256='82d6c271ac1c76d26157037f35219956208d68dfb1e29fb6b57d57b2217a1225';preflight=15;result=$null}
 [ordered]@{id='key513';reason='JSON_DUPLICATE_OR_NAME';extent=610;sha='bd5eb0ebdec7f8bfd4b3e48ea26becb41b559eae32d0bf2e0a9ee911ef8f2c78';git1='83c4e2640dc1a75596b62f59ca7a7313cce82fe9';git256='717f9cfac09bcc68e6bef3f74ebbd61f093d695bcffe81fbc4df5194ee05a478';preflight=15;result=$null}
 [ordered]@{id='duplicate_exact';reason='JSON_DUPLICATE_OR_NAME';extent=79;sha='195ebbdb6e06d0f34e0e46efa8cae17c2d497cccd8e3d32100447aac152ea7c1';git1='66579f340e09c24a2a976379fc53c18f0d7bfb49';git256='0b8663455d30cf587570d660647da2b7e407411b8ec3bdc208142bd1cacfe796';preflight=16;result=$null}
 [ordered]@{id='duplicate_escaped';reason='JSON_DUPLICATE_OR_NAME';extent=84;sha='02fbd5d21ee25c74831abe497957e9f3527ccdea08887185b453b33c93c030aa';git1='95e12b79c1ded60cc505a30377f6e55fe1f0169a';git256='8877a99dbb260191a47c90d9f8c155c1c4195aa35583ed7361f8147732254fcf';preflight=16;result=$null}
 [ordered]@{id='case_distinct';reason='OK';extent=123;sha='d3bcc21c00caa53d331959f78b0ac57e9a2e0c6a51af9cb96227931b56d6badb';git1='e3a889a82a34da63d9c8f5431345db030b675a6b';git256='1ac751317edc1558876cdb15f0d6b4aa73618eb7d53479610e85e8aa31efe70d';preflight=20;result=[ordered]@{nodes=10;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=2;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='composed_distinct';reason='OK';extent=126;sha='77963076e7d9b9a73ad7533c3b27da50431a8f483c381dc362015c070e76c3a6';git1='2489f9e3fb730cb13e9dda0a71abd1ed22f25908';git256='e910a8505a61649f1b6a7823f98927bed4a5535fc60adc0085174631eafc7d7c';preflight=20;result=[ordered]@{nodes=10;nameClass=2;nameAscii=$true;nameLength=5;namePrefix=$false;targetCount=1;targetStatus='SELECTED_TARGET_PRESENT';libraryCount=2;selectedCount=0;libraryCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,0,0);targetCounts=[int[]]@(0,0,0,0,0,0,0,0,0,0,0,0,0,0);assets=0;assetKinds=[int[]]@(0,0,0,0,0,0);matched=0;rowCount=0;rowFlat=[int[]]@()}}
 [ordered]@{id='malformed_json';reason='JSON_PARSE';extent=17;sha='612bb265a61636e419a22bde9429984629d12e20fc569b387caeee6f1edf8cc4';git1='9dea82aec4ceca21dbae5147249e1070ad3af62a';git256='94073d79564e5f26bbdfa373eb42fd4f69aa982f176ddcedfd0672023590ebc1';preflight=3;result=$null}
)


$accepted=0;$refused=0;$total=0L;$matched=0;$preflightChecks=0
Check ($expected.Length-eq62)
for($ordinal=0;$ordinal-lt$expected.Length;$ordinal++){
 $want=$expected[$ordinal]
 $raw=[Text.Encoding]::UTF8.GetBytes((Invented-Json $want.id))
 Check (Fixture-Pin $raw $want)
 $preflight=1L
 foreach($b in $raw){if($b-eq123 -or $b-eq91 -or $b-eq58 -or $b-eq44){$preflight++}}
 Check ($preflight-eq$want.preflight)
 $preflightChecks++;$total+=$raw.Length
 $syntaxOnly=[string]::Equals($want.reason,'JSON_PARSE',[StringComparison]::Ordinal)
 if($syntaxOnly){
  Check ($ordinal-eq61 -and [string]::Equals($want.id,'malformed_json',[StringComparison]::Ordinal))
 }
 $caseResult=Fixture-Projection $raw $syntaxOnly
 Check ([string]::Equals($caseResult.reason,$want.reason,[StringComparison]::Ordinal))
 if([string]::Equals($want.reason,'OK',[StringComparison]::Ordinal)){
  Check (Same-Projection $caseResult.projection $want.result)
  $accepted++;$matched+=$caseResult.projection.matched
 }else{
  Check ($null-eq$caseResult.projection);$refused++
 }
 if(!$syntaxOnly){
  Check (!$script:parseState.unknown -and !$script:parseState.reserved -and !$script:parseState.known -and
         !$script:parseState.closeAttempted -and !$script:parseState.terminalSyntax -and $null-eq$script:parseState.document)
 }else{
  Check ($script:parseState.terminalSyntax -and $script:parseState.reserved -and !$script:parseState.known -and
         !$script:parseState.closeAttempted -and !$script:parseState.unknown -and $null-eq$script:parseState.document)
 }
}
Check ($accepted-eq29 -and $refused-eq33 -and $total-eq549904 -and $matched-eq160 -and
       $preflightChecks-eq62 -and $script:checks-eq374)
[Console]::WriteLine(('R7C_SELECTED_TARGET_DECLARATION_PS_PASS cases=62 accepted={0} refused={1} bytes={2} matches={3} checks={4} terminalSyntax=YES parserInternals=UNASSESSED host=NO stock=NO loader=NO trust=NO tool=NO gpu=NO' -f $accepted,$refused,$total,$matched,$script:checks))
return 0
