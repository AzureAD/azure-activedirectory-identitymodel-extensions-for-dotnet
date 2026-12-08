# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.
param(
    [Parameter(Mandatory)][string] $Package,
    [Parameter(Mandatory)][string] $OutputDirectory,
    [string] $DependencySource = 'https://api.nuget.org/v3/index.json'
)
$ErrorActionPreference = 'Stop'
if (-not [Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([Runtime.InteropServices.OSPlatform]::Windows) -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -ne 'X64') {
    throw 'This deployment matrix requires Windows x64; it does not qualify ARM64 or Linux execution.'
}
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path $output) { throw 'Use a fresh output directory and package cache.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path $Package).Path)
try {
    $reader = [IO.StreamReader]::new(@($zip.Entries | Where-Object FullName -like '*.nuspec')[0].Open())
    try { [xml]$spec = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($spec.package.metadata.id -ne 'Microsoft.IdentityModel.SymCrypt') { throw 'Unexpected package ID.' }
    $version = [string]$spec.package.metadata.version
} finally { $zip.Dispose() }
New-Item -ItemType Directory "$output\feed", "$output\consumer", "$output\results" | Out-Null
Copy-Item $Package "$output\feed"
Copy-Item "$root\test\Microsoft.IdentityModel.SymCrypt.PackageTests\*" "$output\consumer"
Copy-Item "$root\build\dependencies.props" "$output\consumer"
[xml]$config = '<configuration><packageSources><clear /></packageSources></configuration>'
foreach ($source in @(@('validation', "$output\feed"), @('dependencies', $DependencySource))) {
    $entry = $config.CreateElement('add')
    $entry.SetAttribute('key', $source[0]); $entry.SetAttribute('value', $source[1])
    $null = $config.configuration.packageSources.AppendChild($entry)
}
$config.Save("$output\consumer\NuGet.Config")
$project = "$output\consumer\Microsoft.IdentityModel.SymCrypt.PackageTests.csproj"
$properties = @("-p:SymCryptValidationVersion=$version", "-p:RestorePackagesPath=$output\packages",
    '-p:SymCryptDependenciesProps=dependencies.props', '-p:PlatformTarget=x64')
function Invoke-Checked([string] $Name, [string] $Command, [string[]] $Arguments) {
    & $Command @Arguments 2>&1 | Tee-Object "$output\results\$Name.log" | Write-Host
    if ($LASTEXITCODE) { throw "$Name failed with exit code $LASTEXITCODE." }
}
Invoke-Checked restore dotnet (@('restore', $project, '--configfile', "$output\consumer\NuGet.Config") + $properties)
$restored = "$output\packages\microsoft.identitymodel.symcrypt\$version\microsoft.identitymodel.symcrypt.$version.nupkg"
if ((Get-FileHash $restored).Hash -ne (Get-FileHash $Package).Hash) { throw 'Restored package hash mismatch.' }
Invoke-Checked build dotnet (@('build', $project, '-c', 'Release', '--no-restore', '-v', 'quiet') + $properties)
$app = 'Microsoft.IdentityModel.SymCrypt.PackageTests'
foreach ($tfm in @('net8.0', 'net10.0')) {
    Invoke-Checked $tfm dotnet @("$output\consumer\bin\Release\$tfm\$app.dll")
}
Invoke-Checked framework "$output\consumer\bin\Release\net472\$app.exe" @()
foreach ($mode in @('private-bin', 'shadow-copy')) {
    New-Item -ItemType Directory "$output\$mode\bin" -Force | Out-Null
    Copy-Item "$output\consumer\bin\Release\net472\*" "$output\$mode\bin" -Recurse
    Invoke-Checked $mode "$output\consumer\bin\Release\net472\$app.exe" @('framework-host', "$output\$mode", $mode)
}
New-Item -ItemType Directory "$output\ambient" | Out-Null
Copy-Item "$output\consumer\bin\Release\net10.0\runtimes\win-x64\native\symcrypt.dll" "$output\ambient"
foreach ($mode in @('missing', 'corrupt', 'wrong-architecture', 'abi')) {
    New-Item -ItemType Directory "$output\$mode" | Out-Null
    Copy-Item "$output\consumer\bin\Release\net10.0\*" "$output\$mode" -Recurse
    Get-ChildItem "$output\$mode" -Filter symcrypt.dll -Recurse | Remove-Item
    $expected = 'AssetMissing'
    if ($mode -eq 'corrupt') { [IO.File]::WriteAllBytes("$output\$mode\symcrypt.dll", [byte[]](1,2,3)); $expected = 'NativeLoad' }
    if ($mode -eq 'wrong-architecture') {
        Copy-Item "$output\packages\microsoft.identitymodel.symcrypt\$version\runtimes\win-arm64\native\symcrypt.dll" "$output\$mode"
        $expected = 'NativeLoad'
    }
    if ($mode -eq 'abi') { Copy-Item "$env:SystemRoot\System32\kernel32.dll" "$output\$mode\symcrypt.dll"; $expected = 'Abi' }
    $savedPath = $env:PATH
    Push-Location "$output\ambient"
    try {
        $env:PATH = "$output\ambient;" + $savedPath
        Invoke-Checked "$mode-lazy" dotnet @("$output\$mode\$app.dll", 'lazy')
        Invoke-Checked $mode dotnet @("$output\$mode\$app.dll", $expected)
    } finally { $env:PATH = $savedPath; Pop-Location }
}
Invoke-Checked netstandard-build dotnet (@('build', $project, '-c', 'Release', '-f', 'net8.0', '--no-restore',
    '-p:SymCryptForceNetstandard=true', '-o', "$output\netstandard", '-v', 'quiet') + $properties)
Invoke-Checked netstandard dotnet @("$output\netstandard\$app.dll")
foreach ($single in @('false', 'true')) {
    Invoke-Checked "publish-$single" dotnet (@('publish', $project, '-c', 'Release', '-f', 'net10.0', '-r', 'win-x64',
        '--self-contained', 'false', "-p:PublishSingleFile=$single", '-p:IncludeNativeLibrariesForSelfExtract=true',
        '-o', "$output\publish-$single", '-v', 'quiet') + $properties)
    $saved = $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR
    try {
        $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = "$output\extracted"
        Invoke-Checked "published-$single" "$output\publish-$single\$app.exe" @()
    } finally { $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = $saved }
}
@{
    package = (Split-Path $Package -Leaf); version = $version
    sha256 = (Get-FileHash $Package).Hash; nonshipping = $true
    sourceBaseCommit = (& git -C $root rev-parse HEAD); workingTreeDirty = [bool](& git -C $root status --porcelain)
    platform = [Runtime.InteropServices.RuntimeInformation]::OSDescription
    architecture = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
    framework = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Version
    note = 'Local Windows x64 package fixture only; not approved native NuGet, ARM64 execution, production signing, or live ESTS qualification.'
} | ConvertTo-Json | Set-Content "$output\results\evidence.json"
