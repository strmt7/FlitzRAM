# Original fixed typed phase classifier shared by the separate native-shaped
# owner. Invented receipt classification is not a native owner observation.
function P0-Keys($E,[string[]]$Names) {
    if($E-isnot[Collections.IDictionary] -or $E.Count-ne$Names.Length){return $false}
    $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($k in $E.Keys){if($k-isnot[string] -or !$keys.Add($k)){return $false}}
    foreach($k in $Names){if(!$keys.Contains($k)){return $false}}
    return $true
}
function P0-Ints($E,[string[]]$Names) {
    foreach($k in $Names){
        $v=$E[$k]
        if(($v-isnot[uint64] -and $v-isnot[int64] -and $v-isnot[int32] -and $v-isnot[uint32]) -or $v-lt0){return $false}
    }
    return $true
}
function P0-Bools($E,[string[]]$Names) {
    foreach($k in $Names){if($E[$k]-isnot[bool]){return $false}}
    return $true
}
function P0-Strings($E,[string[]]$Names) {
    foreach($k in $Names){if($E[$k]-isnot[string]){return $false}}
    return $true
}
function P0-PhaseDecision($E) {
    if($E-isnot[Collections.IDictionary] -or $E['kind']-isnot[string]){return 'HOLD_UNKNOWN'}
    switch -CaseSensitive ($E.kind) {
        'host' {
            if(!(P0-Keys $E @('kind','image','version','architecture','build','runtime','authority')) -or
               !(P0-Strings $E @('image','version','architecture')) -or !(P0-Ints $E @('build')) -or
               !(P0-Bools $E @('runtime','authority'))){return 'REFUSE_KNOWN'}
            if((P0-Exact $E.image 'win25-vs2026') -and (P0-Exact $E.version '20261213.340.1') -and
               (P0-Exact $E.architecture 'X64') -and $E.build-eq26100 -and $E.runtime -and $E.authority){
                return 'CONTINUE'
            }
            return 'REFUSE_KNOWN'
        }
        'fixed' {
            if(!(P0-Keys $E @('kind','path','expected','extent','expectedExtent','sha','expectedSha','distinct','identityDistinct')) -or
               !(P0-Strings $E @('path','expected','sha','expectedSha')) -or
               !(P0-Ints $E @('extent','expectedExtent')) -or !(P0-Bools $E @('distinct','identityDistinct'))){
                return 'REFUSE_KNOWN'
            }
            if($E.distinct -and $E.identityDistinct -and (P0-Exact $E.path $E.expected) -and
               $E.extent-eq$E.expectedExtent -and $E.extent-gt0 -and
               $E.sha-cmatch'^[0-9a-f]{64}$' -and (P0-Exact $E.sha $E.expectedSha)){return 'CONTINUE'}
            return 'REFUSE_KNOWN'
        }
        'open' {
            if(!(P0-Keys $E @('kind','reserved','returned','raw','alias')) -or
               !(P0-Bools $E @('reserved','returned','alias')) -or !(P0-Strings $E @('raw')) -or
               !$E.reserved -or !$E.returned -or $E.alias){return 'HOLD_UNKNOWN'}
            if(P0-Exact $E.raw 'VALID'){return 'CONTINUE'}
            if(P0-Exact $E.raw 'INVALID'){return 'REFUSE_KNOWN'}
            return 'HOLD_UNKNOWN'
        }
        'identity' {
            if(!(P0-Keys $E @('kind','returned','sameHeld','equal')) -or
               !(P0-Bools $E @('returned','sameHeld','equal')) -or !$E.returned){return 'HOLD_UNKNOWN'}
            if($E.equal){return 'CONTINUE'}
            if($E.sameHeld){return 'HOLD_UNKNOWN'}
            return 'REFUSE_KNOWN'
        }
        'metadata' {
            if(!(P0-Keys $E @('kind','known','directory','links','deletePending','attributes','tag','ntfs','extentValid')) -or
               !(P0-Bools $E @('known','directory','deletePending','ntfs','extentValid')) -or
               !(P0-Ints $E @('links','attributes','tag')) -or !$E.known -or
               $E.links-gt4294967295UL -or $E.attributes-gt4294967295UL -or $E.tag-gt4294967295UL){
                return 'HOLD_UNKNOWN'
            }
            if($E.links-eq0 -or (!$E.directory -and $E.links-ne1) -or $E.deletePending -or !$E.ntfs -or
               !$E.extentValid -or $E.tag-ne0 -or !(P0-AttrAllowed ([uint32]$E.attributes) $E.directory)){
                return 'REFUSE_KNOWN'
            }
            return 'CONTINUE'
        }
        'descriptor' {
            if(!(P0-Keys $E @('kind','returned','status','pointer','qualified')) -or
               !(P0-Bools $E @('returned','qualified')) -or !(P0-Ints $E @('status')) -or
               !(P0-Strings $E @('pointer')) -or !$E.returned -or $E.status-gt4294967295UL){return 'HOLD_UNKNOWN'}
            if($E.status-ne0 -and (P0-Exact $E.pointer 'NULL')){return 'REFUSE_KNOWN'}
            if($E.status-eq0 -and (P0-Exact $E.pointer 'DISTINCT')){
                if($E.qualified){return 'CONTINUE'}
                return 'REFUSE_KNOWN'
            }
            return 'HOLD_UNKNOWN'
        }
        'free' {
            if(!(P0-Keys $E @('kind','owner','returned','zero')) -or !(P0-Strings $E @('owner')) -or
               !(P0-Bools $E @('returned','zero')) -or !(P0-Exact $E.owner 'OWNED') -or
               !$E.returned -or !$E.zero){return 'HOLD_UNKNOWN'}
            return 'CONTINUE'
        }
        'stock' {
            if(!(P0-Keys $E @('kind','returned','identityKnown','bodyMatch','eofMatch')) -or
               !(P0-Bools $E @('returned','identityKnown','bodyMatch','eofMatch')) -or
               !$E.returned -or !$E.identityKnown){return 'HOLD_UNKNOWN'}
            if($E.bodyMatch -and $E.eofMatch){return 'CONTINUE'}
            return 'REFUSE_KNOWN'
        }
        'enumeration' {
            if(!(P0-Keys $E @('kind','expectedClass','actualClass','returned','value','error','errorKnown')) -or
               !(P0-Bools $E @('returned','errorKnown')) -or !(P0-Ints $E @('expectedClass','actualClass','value','error')) -or
               !$E.returned -or !$E.errorKnown -or $E.value-gt1 -or $E.error-gt4294967295UL){return 'HOLD_UNKNOWN'}
            if($E.value-eq0 -and ($E.error-eq997 -or $E.error-eq996)){return 'HOLD_UNKNOWN'}
            if(!(P0-EnumerationClassAllowed $E.expectedClass $E.actualClass)){return 'REFUSE_KNOWN'}
            if($E.value-eq1 -or $E.error-eq18){return 'CONTINUE'}
            return 'REFUSE_KNOWN'
        }
        'page' {
            if(!(P0-Keys $E @('kind','known','complete','distinct','charge')) -or
               !(P0-Bools $E @('known','complete','distinct','charge')) -or !$E.known){return 'HOLD_UNKNOWN'}
            if($E.complete -and $E.distinct -and $E.charge){return 'CONTINUE'}
            return 'REFUSE_KNOWN'
        }
        'repeat' {
            if(!(P0-Keys $E @('kind','known','equal')) -or !(P0-Bools $E @('known','equal')) -or
               !$E.known){return 'HOLD_UNKNOWN'}
            if($E.equal){return 'CONTINUE'}
            return 'REFUSE_KNOWN'
        }
        'close' {
            if(!(P0-Keys $E @('kind','owner','reverse','returned','value')) -or !(P0-Strings $E @('owner')) -or
               !(P0-Bools $E @('reverse','returned')) -or !(P0-Ints $E @('value')) -or
               !(P0-Exact $E.owner 'OWNED') -or !$E.reverse -or !$E.returned -or $E.value-ne1){return 'HOLD_UNKNOWN'}
            return 'CONTINUE'
        }
        'final' {
            if(!(P0-Keys $E @('kind','unknown','inFlight','allRetired','deadline','repeat','caps')) -or
               !(P0-Bools $E @('unknown','inFlight','allRetired','deadline','repeat','caps')) -or
               $E.unknown -or $E.inFlight -or !$E.allRetired){return 'HOLD_UNKNOWN'}
            if(!$E.deadline -or !$E.repeat -or !$E.caps){return 'REFUSE_KNOWN'}
            return 'OBSERVE_METADATA_ONLY'
        }
        default {return 'HOLD_UNKNOWN'}
    }
}
function P0-ReadDecision($E) {
    if(!(P0-Keys $E @('returned','value','error','errorKnown')) -or
       !(P0-Bools $E @('returned','errorKnown')) -or !(P0-Ints $E @('value','error')) -or
       !$E.returned -or !$E.errorKnown -or $E.value-gt1 -or $E.error-gt4294967295UL){return 'HOLD_UNKNOWN'}
    if($E.value-eq0 -and ($E.error-eq997 -or $E.error-eq996)){return 'HOLD_UNKNOWN'}
    if($E.value-eq1){return 'CONTINUE'}
    return 'REFUSE_KNOWN'
}
function P0-EnumerationClassAllowed($Expected,$Actual) {
    $k=@{expected=$Expected;actual=$Actual}
    if(!(P0-Ints $k @('expected','actual'))){return $false}
    return (($Expected-eq19 -or $Expected-eq20) -and $Actual-eq$Expected)
}
