#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Binaries,
    [Parameter(Mandatory)][string] $Agent,
    [Parameter(Mandatory)][string] $Endpoint,
    [Parameter(Mandatory)][string] $Tenant,
    [Parameter(Mandatory)][string] $Environment,
    [Parameter(Mandatory)][string] $Pool,
    [Parameter(Mandatory)][string] $Binding,
    [string] $PrivateRegistryUrl,
    [switch] $AllowDb,
    [switch] $CheckOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Major -lt 10) {
    throw 'Run in 64-bit PowerShell on Windows 10 or later.'
}
if ([string]::IsNullOrWhiteSpace($PrivateRegistryUrl)) {
    throw 'A separate -PrivateRegistryUrl is required for the native service.'
}
if ($AllowDb -and -not (Get-OdbcDriver -Platform '64-bit' | Where-Object Name -In @('PostgreSQL Unicode(x64)', 'PostgreSQL Unicode'))) {
    throw 'Install the x64 PostgreSQL Unicode ODBC driver before enabling the database pool.'
}
$source = (Get-Item -LiteralPath $Binaries).FullName
$names = @('pipecraft-agent.exe', 'pipecraft-runner.exe')
foreach ($file in $names) {
    if (-not (Test-Path -LiteralPath (Join-Path $source $file) -PathType Leaf)) {
        throw "Missing $file in $source"
    }
}
$arguments = @('--agent', $Agent, '--endpoint', $Endpoint, '--tenant', $Tenant,
    '--environment', $Environment, '--pool', $Pool, '--binding', $Binding)
$arguments += @('--private-registry-url', $PrivateRegistryUrl)
if ($AllowDb) { $arguments += '--allow-db' }
$exe = Join-Path $source $names[0]

# Exercise the real sandbox in disposable state. No endpoint or service access.
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('pipecraft-' + [Guid]::NewGuid().ToString('N'))
New-Item -Path $scratch -ItemType Directory | Out-Null
try {
    & $exe init --root (Join-Path $scratch 'settings') @arguments | Out-Null
    if ($LASTEXITCODE) { throw 'Invalid agent configuration.' }
    & $exe demo --root (Join-Path $scratch 'demo')
    if ($LASTEXITCODE) { throw 'Offline AppContainer demonstration failed.' }
} finally {
    $resolved = (Get-Item -LiteralPath $scratch -Force).FullName
    $expected = [IO.Path]::GetFullPath($scratch)
    if ($resolved -ne $expected -or (Split-Path -Leaf $resolved) -notmatch '^pipecraft-[a-f0-9]{32}$') {
        throw 'Unexpected preflight directory. Skipping cleanup.'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
if ($CheckOnly) {
    Write-Output 'Preflight passed. Configuration and offline sandbox verified.'
    return
}

$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Installation requires Administrator. Use -CheckOnly for an ordinary account.'
}

$name = 'PipeCraftAgent'
$account = "NT SERVICE\$name"
$bin = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
$state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $bin) -or (Test-Path -LiteralPath $state)) {
    throw 'Existing PipeCraftAgent service, binaries or state. Refusing to overwrite.'
}
foreach ($dir in @($state, $bin)) {
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($dir))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') {
        throw 'Service installation requires local, fixed NTFS volumes.'
    }
}

# Program Files is admin-writable. The agent must never update its binaries.
New-Item -Path $bin -ItemType Directory | Out-Null
foreach ($file in $names) {
    Copy-Item -LiteralPath (Join-Path $source $file) -Destination $bin
}
$exe = Join-Path $bin $names[0]
$config = Join-Path $state 'agent.json'
$command = '"{0}" service --config "{1}"' -f $exe, $config
$creation = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
    Name = $name
    DisplayName = 'PipeCraft enterprise batch agent'
    PathName = $command
    ServiceType = [byte]16
    ErrorControl = [byte]1
    StartMode = 'Manual'
    DesktopInteract = $false
    StartName = $account
}
if ($creation.ReturnValue -ne 0) { throw "Service registration failed with code $($creation.ReturnValue)." }
& sc.exe privs $name SeChangeNotifyPrivilege | Out-Null
if ($LASTEXITCODE) { throw "Failed to restrict service privileges (exit $LASTEXITCODE)." }
# Keep these scoped to the new service, never the machine environment.
New-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -PropertyType MultiString -Value @('PIPECRAFT_PRODUCTION=1', 'RAYON_NUM_THREADS=2') | Out-Null
& sc.exe failure $name reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
if ($LASTEXITCODE) { throw "Failed to configure service recovery actions (exit $LASTEXITCODE)." }
& sc.exe failureflag $name 1 | Out-Null
if ($LASTEXITCODE) { throw "Failed to enable non-crash failure recovery (exit $LASTEXITCODE)." }

function Add-PipeCraftAccess {
    param($Acl, $Identity, $Rights, $Inheritance)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($Identity, $Rights, $Inheritance, 'None', 'Allow')
    $Acl.AddAccessRule($rule)
}

# Set a private ACL before initializing state. No private signing keys belong
# here. Give the virtual service identity write access only to runtime state.
New-Item -Path $state -ItemType Directory | Out-Null
$acl = Get-Acl -LiteralPath $state
$acl.SetAccessRuleProtection($true, $false)
$inherit = 'ContainerInherit, ObjectInherit'
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    Add-PipeCraftAccess $acl ([Security.Principal.SecurityIdentifier]::new($sid)) 'FullControl' $inherit
}
$identity = [Security.Principal.NTAccount]::new($account).Translate([Security.Principal.SecurityIdentifier])
Add-PipeCraftAccess $acl $identity 'ReadAndExecute' $inherit
Set-Acl -LiteralPath $state -AclObject $acl
& $exe init --root $state @arguments
if ($LASTEXITCODE) { throw 'Failed to initialize state. The service remains stopped.' }

$lock = Join-Path $state '.agent.lock'
New-Item -Path $lock -ItemType File | Out-Null
$acl = Get-Acl -LiteralPath $lock
Add-PipeCraftAccess $acl $identity 'Read, Write' 'None'
Set-Acl -LiteralPath $lock -AclObject $acl
# The private registry service only grants reads. This is the local verified cache.
foreach ($leaf in @('work', 'journal', 'sealed', 'output', 'snapshots', 'registry')) {
    $path = Join-Path $state $leaf
    $acl = Get-Acl -LiteralPath $path
    # AppContainer setup must explicitly set DACLs and integrity labels.
    $right = if ($leaf -eq 'work') { 'FullControl' } else { 'Modify' }
    Add-PipeCraftAccess $acl $identity $right $inherit
    Set-Acl -LiteralPath $path -AclObject $acl
}

Write-Output "Installed and stopped. Provision $state\trust and enroll the agent before starting PipeCraftAgent."
