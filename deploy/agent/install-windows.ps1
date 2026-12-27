#requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 0)]
    [Parameter(ParameterSetName = 'Upgrade', Mandatory, Position = 0)]
    [string] $Binaries,
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 1)][string] $Agent,
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 2)][string] $Endpoint,
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 3)][string] $Tenant,
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 4)][string] $Environment,
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 5)][string] $Pool,
    [Parameter(ParameterSetName = 'Install', Mandatory, Position = 6)][string] $Binding,
    [Parameter(ParameterSetName = 'Install')][string] $PrivateRegistryUrl,
    [Parameter(ParameterSetName = 'Install')][switch] $AllowDb,
    [Parameter(ParameterSetName = 'Upgrade', Mandatory)][switch] $Upgrade,
    [Parameter(ParameterSetName = 'Install')]
    [Parameter(ParameterSetName = 'Upgrade')]
    [switch] $CheckOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Major -lt 10) {
    throw 'Run in 64-bit PowerShell on Windows 10 or later.'
}
if (-not $Upgrade) {
    if ([string]::IsNullOrWhiteSpace($PrivateRegistryUrl)) {
        throw 'A separate -PrivateRegistryUrl is required for the native service.'
    }
    if ($AllowDb -and -not (Get-OdbcDriver -Platform '64-bit' | Where-Object Name -In @('PostgreSQL Unicode(x64)', 'PostgreSQL Unicode'))) {
        throw 'Install the x64 PostgreSQL Unicode ODBC driver before enabling the database pool.'
    }
}
$source = (Get-Item -LiteralPath $Binaries).FullName
$names = @('pipecraft-agent.exe', 'pipecraft-runner.exe')
foreach ($file in $names) {
    if (-not (Test-Path -LiteralPath (Join-Path $source $file) -PathType Leaf)) {
        throw "Missing $file in $source"
    }
}
$exe = Join-Path $source $names[0]
$arguments = @()
if (-not $Upgrade) {
    $arguments = @('--agent', $Agent, '--endpoint', $Endpoint, '--tenant', $Tenant,
        '--environment', $Environment, '--pool', $Pool, '--binding', $Binding)
    $arguments += @('--private-registry-url', $PrivateRegistryUrl)
    if ($AllowDb) { $arguments += '--allow-db' }
}

# Exercise the real sandbox in disposable state. No endpoint or service access.
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('pipecraft-' + [Guid]::NewGuid().ToString('N'))
New-Item -Path $scratch -ItemType Directory | Out-Null
try {
    if (-not $Upgrade) {
        & $exe init --root (Join-Path $scratch 'settings') @arguments | Out-Null
        if ($LASTEXITCODE) { throw 'Invalid agent configuration.' }
    }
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
    if ($Upgrade) {
        Write-Output 'Upgrade preflight passed. Offline sandbox verified.'
    } else {
        Write-Output 'Preflight passed. Configuration and offline sandbox verified.'
    }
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
if ($Upgrade) {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $service) {
        throw 'Existing PipeCraftAgent service not found.'
    }
    if ($service.Status -ne 'Stopped') {
        throw "PipeCraftAgent service is $($service.Status). Stop it before upgrading."
    }
    $config = Join-Path $state 'agent.json'
    if (-not (Test-Path -LiteralPath $bin -PathType Container)) {
        throw "Missing existing binary directory at $bin."
    }
    if (-not (Test-Path -LiteralPath $config -PathType Leaf)) {
        throw "Missing existing configuration at $config."
    }
    foreach ($file in $names) {
        if (-not (Test-Path -LiteralPath (Join-Path $bin $file) -PathType Leaf)) {
            throw "Missing existing $file in $bin."
        }
    }
    foreach ($dir in @($state, $bin)) {
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($dir))
        if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') {
            throw 'Service upgrade requires local, fixed NTFS volumes.'
        }
    }
    if ($source.TrimEnd('\') -ieq $bin.TrimEnd('\')) {
        throw "Binaries directory must be separate from $bin for an in-place upgrade."
    }
    $backup = Join-Path ([IO.Path]::GetTempPath()) ('pipecraft-backup-' + [Guid]::NewGuid().ToString('N'))
    New-Item -Path $backup -ItemType Directory | Out-Null
    $modified = $false
    try {
        foreach ($file in $names) {
            Copy-Item -LiteralPath (Join-Path $bin $file) -Destination (Join-Path $backup $file) -Force
        }
        $modified = $true
        foreach ($file in $names) {
            Copy-Item -LiteralPath (Join-Path $source $file) -Destination (Join-Path $bin $file) -Force
        }
        $installedExe = Join-Path $bin $names[0]
        & $installedExe service-check --config $config
        if ($LASTEXITCODE) { throw "Service verification failed (exit $LASTEXITCODE)." }
        $modified = $false
    } catch {
        if ($modified) {
            Write-Warning 'Upgrade failed; restoring previous binaries.'
            foreach ($file in $names) {
                $saved = Join-Path $backup $file
                if (Test-Path -LiteralPath $saved -PathType Leaf) {
                    Copy-Item -LiteralPath $saved -Destination (Join-Path $bin $file) -Force
                }
            }
        }
        throw
    } finally {
        if (Test-Path -LiteralPath $backup -PathType Container) {
            $resolved = (Get-Item -LiteralPath $backup -Force).FullName
            $expected = [IO.Path]::GetFullPath($backup)
            if ($resolved -ne $expected -or (Split-Path -Leaf $resolved) -notmatch '^pipecraft-backup-[a-f0-9]{32}$') {
                throw 'Unexpected backup directory. Skipping cleanup.'
            }
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
    Write-Output 'Upgraded and stopped. Service configuration, trust and offline sandbox verified; start PipeCraftAgent when ready.'
    return
}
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
