# Original fixed P0 Windows declaration metadata. No P/Invoke or actor
# invocation at import. This source is not current stock/compiler authority.
function P0-NativeSpecs {
    return ,@(
        @{name='CreateFileW';dll='kernel32.dll';ret=[IntPtr];args=[type[]]@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr]);last=$true;ref=$false},
        @{name='GetFileInformationByHandleEx';dll='kernel32.dll';ret=[int32];args=[type[]]@([IntPtr],[int32],[IntPtr],[uint32]);last=$true;ref=$false},
        @{name='CloseHandle';dll='kernel32.dll';ret=[int32];args=[type[]]@([IntPtr]);last=$true;ref=$false},
        @{name='GetSecurityInfo';dll='advapi32.dll';ret=[uint32];args=[type[]]@([IntPtr],[int32],[uint32],[IntPtr],[IntPtr],[IntPtr],[IntPtr],([IntPtr].MakeByRefType()));last=$false;ref=$true},
        @{name='IsValidSecurityDescriptor';dll='advapi32.dll';ret=[int32];args=[type[]]@([IntPtr]);last=$false;ref=$false},
        @{name='GetSecurityDescriptorLength';dll='advapi32.dll';ret=[uint32];args=[type[]]@([IntPtr]);last=$false;ref=$false},
        @{name='LocalFree';dll='kernel32.dll';ret=[IntPtr];args=[type[]]@([IntPtr]);last=$true;ref=$false},
        @{name='ReadFile';dll='kernel32.dll';ret=[int32];args=[type[]]@([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr]);last=$true;ref=$false},
        @{name='SetFilePointerEx';dll='kernel32.dll';ret=[int32];args=[type[]]@([IntPtr],[int64],[IntPtr],[uint32]);last=$true;ref=$false},
        @{name='GetFileType';dll='kernel32.dll';ret=[uint32];args=[type[]]@([IntPtr]);last=$true;ref=$false},
        @{name='GetFinalPathNameByHandleW';dll='kernel32.dll';ret=[uint32];args=[type[]]@([IntPtr],[IntPtr],[uint32],[uint32]);last=$true;ref=$false},
        @{name='GetVolumeInformationByHandleW';dll='kernel32.dll';ret=[int32];args=[type[]]@([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr],[IntPtr],[IntPtr],[uint32]);last=$true;ref=$false},
        @{name='GetDriveTypeW';dll='kernel32.dll';ret=[uint32];args=[type[]]@([string]);last=$false;ref=$false}
    )
}
function P0-NativeRuntime {
    return ([OperatingSystem]::IsWindows() -and [BitConverter]::IsLittleEndian -and [IntPtr]::Size-eq8 -and
        [Environment]::Is64BitProcess -and
        [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
        [Runtime.InteropServices.RuntimeInformation]::OSArchitecture-eq[Runtime.InteropServices.Architecture]::X64 -and
        (P0-Exact $PSVersionTable.PSEdition 'Core') -and (P0-Exact $PSVersionTable.PSVersion.ToString() '7.6.11') -and
        $ExecutionContext.SessionState.LanguageMode-eq'FullLanguage' -and
        [Runtime.CompilerServices.RuntimeFeature]::IsDynamicCodeSupported)
}
function P0-NativeImportShape([type]$Declared) {
    if($null-eq$Declared){return $false}
    $fl=[Reflection.BindingFlags]::Public-bor[Reflection.BindingFlags]::Static-bor[Reflection.BindingFlags]::DeclaredOnly
    $methods=@($Declared.GetMethods([Reflection.BindingFlags]$fl));$specs=P0-NativeSpecs
    if($methods.Count-ne13 -or $specs.Count-ne13){return $false}
    foreach($spec in $specs){
        $found=@($methods | Where-Object {P0-Exact $_.Name $spec.name})
        if($found.Count-ne1){return $false}
        $m=$found[0]
        if(!$m.IsPublic -or !$m.IsStatic -or ($m.Attributes-band[Reflection.MethodAttributes]::PinvokeImpl)-eq0 -or
           $m.ReturnType-ne$spec.ret -or
           ($m.GetMethodImplementationFlags()-band[Reflection.MethodImplAttributes]::PreserveSig)-eq0){return $false}
        $parameters=@($m.GetParameters())
        if($parameters.Count-ne$spec.args.Count){return $false}
        for($i=0;$i-lt$parameters.Count;$i++){
            $q=$parameters[$i]
            if($q.ParameterType-ne$spec.args[$i]){return $false}
            $inout=$spec.ref -and $i-eq($parameters.Count-1)
            if($q.IsIn-ne$inout -or $q.IsOut-ne$inout){return $false}
        }
        $import=@($m.GetCustomAttributes([Runtime.InteropServices.DllImportAttribute],$false))
        $search=@($m.GetCustomAttributes([Runtime.InteropServices.DefaultDllImportSearchPathsAttribute],$false))
        if($import.Count-ne1 -or $search.Count-ne1){return $false}
        $a=$import[0]
        if(!(P0-Exact $a.Value $spec.dll) -or !(P0-Exact $a.EntryPoint $spec.name) -or
           !$a.ExactSpelling -or !$a.PreserveSig -or $a.SetLastError-ne$spec.last -or
           $a.CharSet-ne[Runtime.InteropServices.CharSet]::Unicode -or
           $a.CallingConvention-ne[Runtime.InteropServices.CallingConvention]::Winapi -or
           $search[0].Paths-ne[Runtime.InteropServices.DllImportSearchPath]::System32){return $false}
    }
    return $true
}
function P0-ImmediateDelegate([type]$Declared,[string]$Name,[type[]]$Parameters,[type]$DelegateType) {
    # Two fixed signatures only. The generated managed IL captures
    # GetLastPInvokeError immediately after the known P/Invoke return, not
    # after another PowerShell/native operation. No call is executed here.
    $tuple=[System.ValueTuple[int32,int32]]
    if(P0-Exact $Name 'GetFileInformationByHandleEx'){
        $expected=[type[]]@([IntPtr],[int32],[IntPtr],[uint32])
        $expectedDelegate=[Func[IntPtr,int32,IntPtr,uint32,System.ValueTuple[int32,int32]]]
    }elseif(P0-Exact $Name 'ReadFile'){
        $expected=[type[]]@([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr])
        $expectedDelegate=[Func[IntPtr,IntPtr,uint32,IntPtr,IntPtr,System.ValueTuple[int32,int32]]]
    }else{throw [InvalidOperationException]::new('P0_IMMEDIATE_NAME')}
    P0-Need ($Parameters.Count-eq$expected.Count -and $DelegateType-eq$expectedDelegate) 'P0_IMMEDIATE_PROFILE'
    for($i=0;$i-lt$expected.Count;$i++){P0-Need ($Parameters[$i]-eq$expected[$i]) 'P0_IMMEDIATE_PARAMETER'}
    $method=$Declared.GetMethod($Name,$Parameters)
    $getter=[Runtime.InteropServices.Marshal].GetMethod('GetLastPInvokeError',[type[]]@())
    $ctor=$tuple.GetConstructor([type[]]@([int32],[int32]))
    P0-Need ($null-ne$method -and $method.ReturnType-eq[int32] -and $null-ne$getter -and
        $getter.IsStatic -and $getter.ReturnType-eq[int32] -and $null-ne$ctor) 'P0_IMMEDIATE_DECL'
    $dm=[Reflection.Emit.DynamicMethod]::new('FlitzP0Immediate'+$Name,$tuple,$Parameters,[object].Module,$false)
    $il=$dm.GetILGenerator()
    for($i=0;$i-lt$Parameters.Count;$i++){$il.Emit([Reflection.Emit.OpCodes]::Ldarg,[int16]$i)}
    $il.Emit([Reflection.Emit.OpCodes]::Call,$method)
    $il.Emit([Reflection.Emit.OpCodes]::Call,$getter)
    $il.Emit([Reflection.Emit.OpCodes]::Newobj,$ctor)
    $il.Emit([Reflection.Emit.OpCodes]::Ret)
    $call=$dm.CreateDelegate($DelegateType)
    P0-Need ($null-ne$call -and $call.GetType()-eq$DelegateType) 'P0_IMMEDIATE_SHAPE'
    return @{method=$dm;call=$call}
}
function P0-NewDeclarations {
    P0-Need (P0-NativeRuntime) 'P0_NATIVE_RUNTIME'
    $assembly=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
        [Reflection.AssemblyName]::new('FlitzRam.MsvcP0.StockAbi.R0'),[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module=$assembly.DefineDynamicModule('StockAbi')
    $tf=[Reflection.TypeAttributes]::Public-bor[Reflection.TypeAttributes]::Abstract-bor[Reflection.TypeAttributes]::Sealed
    $builder=$module.DefineType('FlitzRam.MsvcP0.StockDeclarations',[Reflection.TypeAttributes]$tf)
    $dt=[Runtime.InteropServices.DllImportAttribute]
    $ctor=$dt.GetConstructor([type[]]@([string]))
    $fields=[Reflection.FieldInfo[]]@($dt.GetField('EntryPoint'),$dt.GetField('ExactSpelling'),
        $dt.GetField('SetLastError'),$dt.GetField('PreserveSig'),$dt.GetField('CallingConvention'),$dt.GetField('CharSet'))
    P0-Need ($null-ne$ctor -and $fields.Count-eq6) 'P0_ABI_FIELDS'
    foreach($f in $fields){P0-Need ($null-ne$f) 'P0_ABI_FIELDS'}
    $st=[Runtime.InteropServices.DefaultDllImportSearchPathsAttribute]
    $sc=$st.GetConstructor([type[]]@([Runtime.InteropServices.DllImportSearchPath]))
    P0-Need ($null-ne$sc) 'P0_ABI_SEARCH'
    $sa=[Reflection.Emit.CustomAttributeBuilder]::new($sc,[object[]]@([Runtime.InteropServices.DllImportSearchPath]::System32))
    $mf=[Reflection.MethodAttributes]::Public-bor[Reflection.MethodAttributes]::Static-bor[Reflection.MethodAttributes]::PinvokeImpl
    foreach($spec in (P0-NativeSpecs)){
        $m=$builder.DefineMethod($spec.name,[Reflection.MethodAttributes]$mf,
            [Reflection.CallingConventions]::Standard,[type]$spec.ret,[type[]]$spec.args)
        $values=[object[]]@($spec.name,$true,[bool]$spec.last,$true,
            [Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode)
        $a=[Reflection.Emit.CustomAttributeBuilder]::new($ctor,[object[]]@([string]$spec.dll),$fields,$values)
        $m.SetCustomAttribute($a);$m.SetCustomAttribute($sa)
        if($spec.ref){
            $direction=[Reflection.ParameterAttributes]::In-bor[Reflection.ParameterAttributes]::Out
            $null=$m.DefineParameter($spec.args.Count,[Reflection.ParameterAttributes]$direction,'descriptor')
        }
        $m.SetImplementationFlags($m.GetMethodImplementationFlags()-bor[Reflection.MethodImplAttributes]::PreserveSig)
    }
    $declared=$builder.CreateType()
    P0-Need (P0-NativeImportShape $declared) 'P0_ABI_REFLECTION'
    $query=P0-ImmediateDelegate $declared 'GetFileInformationByHandleEx' ([type[]]@([IntPtr],[int32],[IntPtr],[uint32])) (
        [Func[IntPtr,int32,IntPtr,uint32,System.ValueTuple[int32,int32]]])
    $read=P0-ImmediateDelegate $declared 'ReadFile' ([type[]]@([IntPtr],[IntPtr],[uint32],[IntPtr],[IntPtr])) (
        [Func[IntPtr,IntPtr,uint32,IntPtr,IntPtr,System.ValueTuple[int32,int32]]])
    return @{declared=$declared;assembly=$assembly;module=$module;query=$query;read=$read}
}
