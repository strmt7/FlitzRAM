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
