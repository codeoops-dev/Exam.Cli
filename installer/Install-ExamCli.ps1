#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and hardens Exam.Cli (Windows Service + CLI) on Windows 11.

.DESCRIPTION
    Creates the Exam.Cli installation, data, and workspace directory structure,
    copies exam-service.exe, exam-cli.exe, and exam-admin.exe (when present in
    -BinSourceDir), writes a default config.json, applies hardened NTFS ACLs
    restricting sensitive data folders and the workspace root to
    NT AUTHORITY\SYSTEM and BUILTIN\Administrators only, registers the
    ExamCliService Windows Service with automatic startup and failure recovery,
    and adds the CLI binary directory to the system PATH idempotently.

.PARAMETER InstallDir
    Target installation root for binaries. Defaults to C:\Program Files\ExamCli.

.PARAMETER DataDir
    Target data root for state, logs, encrypted bundles, and internal workspaces.
    Defaults to C:\ProgramData\ExamCli.

.PARAMETER WorkspaceRoot
    Visible root directory for per-session candidate exam workspaces.
    Defaults to C:\ExamWorkspace.

.PARAMETER ServiceName
    Windows Service name. Defaults to ExamCliService.

.PARAMETER BinSourceDir
    Optional directory containing compiled exam-service.exe, exam-cli.exe, and
    exam-admin.exe.

.PARAMETER ServerUrl
    Central exam server base URL written into config.json.
    Defaults to https://exam-server.local.

.PARAMETER CandidateAccount
    Optional default Windows candidate account (e.g. .\Candidate) recorded in
    config.json.

.PARAMETER Force
    Overwrites an existing config.json if present.

.EXAMPLE
    .\Install-ExamCli.ps1 -BinSourceDir .\target\release -ServerUrl https://exams.university.edu

.EXAMPLE
    .\Install-ExamCli.ps1 -BinSourceDir .\target\release -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$InstallDir = 'C:\Program Files\ExamCli',

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$DataDir = 'C:\ProgramData\ExamCli',

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$WorkspaceRoot = 'C:\ExamWorkspace',

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9_.-]{1,128}$')]
    [string]$ServiceName = 'ExamCliService',

    [Parameter()]
    [string]$BinSourceDir = '',

    [Parameter()]
    [ValidatePattern('^https?://.+')]
    [string]$ServerUrl = 'https://exam-server.local',

    [Parameter()]
    [string]$CandidateAccount = '',

    [Parameter()]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Well-known SIDs (locale-independent across all Windows languages)
$SystemSid = New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null
)
$AdminsSid = New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null
)
$UsersSid = New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null
)

$InheritContainerAndObject = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$PropagationNone = [System.Security.AccessControl.PropagationFlags]::None
$AllowType = [System.Security.AccessControl.AccessControlType]::Allow

function Ensure-Directory {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        if ($PSCmdlet.ShouldProcess($Path, 'Create directory')) {
            New-Item -Path $Path -ItemType Directory -Force | Out-Null
            Write-Verbose "Created directory: $Path"
        }
    }
    else {
        Write-Verbose "Directory already exists: $Path"
    }
}

function Set-HardenedAdminOnlyAcl {
    <#
    .SYNOPSIS
        Disables inheritance and grants FullControl ONLY to SYSTEM and Administrators.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter()]
        [switch]$IsFile
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Verbose "Skipping ACL hardening (path does not exist, likely -WhatIf): $Path"
        return
    }

    if ($PSCmdlet.ShouldProcess($Path, 'Apply hardened SYSTEM+Administrators-only NTFS ACL')) {
        $acl = Get-Acl -LiteralPath $Path

        # Disable inheritance and strip all inherited rules
        $acl.SetAccessRuleProtection($true, $false)

        # Remove every existing explicit rule so no non-admin ACE can remain
        foreach ($existingRule in @($acl.Access)) {
            $acl.RemoveAccessRuleSpecific($existingRule) | Out-Null
        }

        $acl.SetOwner($AdminsSid)

        if ($IsFile) {
            $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $SystemSid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                $AllowType
            )
            $admRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $AdminsSid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                $AllowType
            )
        }
        else {
            $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $SystemSid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                $InheritContainerAndObject,
                $PropagationNone,
                $AllowType
            )
            $admRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $AdminsSid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                $InheritContainerAndObject,
                $PropagationNone,
                $AllowType
            )
        }

        $acl.AddAccessRule($sysRule)
        $acl.AddAccessRule($admRule)

        Set-Acl -LiteralPath $Path -AclObject $acl
        Write-Verbose "Applied SYSTEM+Administrators-only ACL to: $Path"
    }
}

function Set-InstallDirAcl {
    <#
    .SYNOPSIS
        Hardens installation binaries: SYSTEM/Admins FullControl, Users ReadAndExecute.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Verbose "Skipping install dir ACL (path does not exist, likely -WhatIf): $Path"
        return
    }

    if ($PSCmdlet.ShouldProcess($Path, 'Apply Program Files NTFS ACL (SYSTEM/Admins FullControl, Users ReadAndExecute)')) {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)

        foreach ($existingRule in @($acl.Access)) {
            $acl.RemoveAccessRuleSpecific($existingRule) | Out-Null
        }

        $acl.SetOwner($AdminsSid)

        $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $SystemSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $InheritContainerAndObject,
            $PropagationNone,
            $AllowType
        )
        $admRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $AdminsSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $InheritContainerAndObject,
            $PropagationNone,
            $AllowType
        )
        $usersRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $UsersSid,
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
            $InheritContainerAndObject,
            $PropagationNone,
            $AllowType
        )

        $acl.AddAccessRule($sysRule)
        $acl.AddAccessRule($admRule)
        $acl.AddAccessRule($usersRule)

        Set-Acl -LiteralPath $Path -AclObject $acl
        Write-Verbose "Applied install directory ACL to: $Path"
    }
}

function Add-MachinePathEntry {
    <#
    .SYNOPSIS
        Idempotently adds a directory to the system (Machine) PATH without expanding
        existing REG_EXPAND_SZ variables like %SystemRoot%.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Directory
    )

    $envRegPath = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $normalizedTarget = $Directory.TrimEnd('\')

    $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envRegPath, $true)
    if ($null -eq $regKey) {
        throw "Unable to open registry key HKLM\$envRegPath for writing."
    }

    try {
        $rawPath = [string]$regKey.GetValue(
            'Path',
            '',
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )

        $entries = @()
        if (-not [string]::IsNullOrWhiteSpace($rawPath)) {
            $entries = @($rawPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }

        $alreadyPresent = $false
        foreach ($entry in $entries) {
            if ($entry.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyPresent = $true
                break
            }
        }

        if ($alreadyPresent) {
            Write-Verbose "PATH already contains: $Directory"
            return
        }

        $newEntries = $entries + @($normalizedTarget)
        $newPathValue = $newEntries -join ';'

        if ($PSCmdlet.ShouldProcess("HKLM\$envRegPath\Path", "Add '$normalizedTarget' to system PATH")) {
            $regKey.SetValue('Path', $newPathValue, [Microsoft.Win32.RegistryValueKind]::ExpandString)

            # Update current process PATH as well
            $processEntries = @($env:Path -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $inProcess = $false
            foreach ($pe in $processEntries) {
                if ($pe.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $inProcess = $true
                    break
                }
            }
            if (-not $inProcess) {
                $env:Path = ($processEntries + @($normalizedTarget)) -join ';'
            }

            Write-Verbose "Added '$normalizedTarget' to system PATH."
        }
    }
    finally {
        $regKey.Close()
    }
}

function Invoke-ScExe {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $output = & sc.exe @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $joined = ($output | Out-String).Trim()
        throw "sc.exe $($Arguments -join ' ') failed with exit code $exitCode. Output: $joined"
    }
    return $output
}

function Register-ExamWindowsService {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$BinaryPath,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    $displayName = 'Exam.Cli Secure Exam Service'
    $description = 'Manages secure offline exam sessions, timers, workspace isolation, and encrypted submissions.'
    $quotedBinPath = "`"$BinaryPath`" --config `"$ConfigPath`""

    $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue

    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess($Name, "Create Windows Service pointing to $quotedBinPath")) {
            Invoke-ScExe -Arguments @(
                'create', $Name,
                "binPath= $quotedBinPath",
                'start= auto',
                'obj= LocalSystem',
                "DisplayName= $displayName"
            ) | Out-Null

            Invoke-ScExe -Arguments @('description', $Name, $description) | Out-Null
            Write-Verbose "Created Windows Service: $Name"
        }
    }
    else {
        if ($PSCmdlet.ShouldProcess($Name, "Update existing Windows Service configuration")) {
            Invoke-ScExe -Arguments @(
                'config', $Name,
                "binPath= $quotedBinPath",
                'start= auto',
                'obj= LocalSystem',
                "DisplayName= $displayName"
            ) | Out-Null

            Invoke-ScExe -Arguments @('description', $Name, $description) | Out-Null
            Write-Verbose "Updated Windows Service: $Name"
        }
    }

    # Configure failure recovery: reset failure count after 24h; restart after 5s, 15s, 30s
    if ($PSCmdlet.ShouldProcess($Name, 'Configure Windows Service failure recovery actions')) {
        Invoke-ScExe -Arguments @(
            'failure', $Name,
            'reset= 86400',
            'actions= restart/5000/restart/15000/restart/30000'
        ) | Out-Null

        # Trigger recovery actions on non-zero exit codes as well as crashes
        Invoke-ScExe -Arguments @('failureflag', $Name, '1') | Out-Null
        Write-Verbose "Configured failure recovery for service: $Name"
    }
}

# ---------------------------------------------------------------------------
# Main installation flow
# ---------------------------------------------------------------------------

$binDir        = Join-Path -Path $InstallDir -ChildPath 'bin'
$stateDir      = Join-Path -Path $DataDir -ChildPath 'state'
$logsDir       = Join-Path -Path $DataDir -ChildPath 'logs'
$bundlesDir    = Join-Path -Path $DataDir -ChildPath 'bundles'
$workspacesDir = Join-Path -Path $DataDir -ChildPath 'workspaces'
$configPath    = Join-Path -Path $DataDir -ChildPath 'config.json'
$serviceExe    = Join-Path -Path $binDir -ChildPath 'exam-service.exe'
$cliExe        = Join-Path -Path $binDir -ChildPath 'exam-cli.exe'

# Validate CandidateAccount if provided
if (-not [string]::IsNullOrWhiteSpace($CandidateAccount)) {
    try {
        $ntAccount = New-Object System.Security.Principal.NTAccount($CandidateAccount)
        $null = $ntAccount.Translate([System.Security.Principal.SecurityIdentifier])
    }
    catch {
        throw "CandidateAccount '$CandidateAccount' could not be resolved to a valid Windows SID: $_"
    }
}

Write-Host "Installing Exam.Cli..." -ForegroundColor Cyan

# 1. Create directory structure
foreach ($dir in @($InstallDir, $binDir, $DataDir, $stateDir, $logsDir, $bundlesDir, $workspacesDir, $WorkspaceRoot)) {
    Ensure-Directory -Path $dir
}

# 2. Stop running service before replacing binaries (if upgrading)
$existingService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existingService -and $existingService.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop running Windows Service before updating binaries')) {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        $existingService.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
        Write-Verbose "Stopped service: $ServiceName"
    }
}

# 3. Copy binaries when present in -BinSourceDir
$copiedBinaries = @()
if (-not [string]::IsNullOrWhiteSpace($BinSourceDir)) {
    if (-not (Test-Path -LiteralPath $BinSourceDir -PathType Container)) {
        Write-Warning "BinSourceDir '$BinSourceDir' does not exist. Skipping binary copy."
    }
    else {
        foreach ($binaryName in @('exam-service.exe', 'exam-cli.exe', 'exam-admin.exe')) {
            $srcFile = Join-Path -Path $BinSourceDir -ChildPath $binaryName
            $dstFile = Join-Path -Path $binDir -ChildPath $binaryName
            if (Test-Path -LiteralPath $srcFile -PathType Leaf) {
                if ($PSCmdlet.ShouldProcess($dstFile, "Copy binary from $srcFile")) {
                    Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
                    $copiedBinaries += $binaryName
                    Write-Verbose "Copied $binaryName to $dstFile"
                }
            }
            else {
                Write-Warning "Binary '$binaryName' not found in '$BinSourceDir'; skipped."
            }
        }
    }
}
else {
    Write-Verbose 'No -BinSourceDir specified; skipping binary copy.'
}

# 4. Write default config.json (UTF-8 without BOM for Rust serde_json compatibility)
$shouldWriteConfig = $Force.IsPresent -or (-not (Test-Path -LiteralPath $configPath -PathType Leaf))
if ($shouldWriteConfig) {
    $configObject = [ordered]@{
        service_name          = $ServiceName
        pipe_name             = '\\.\pipe\ExamCliService'
        server_url            = $ServerUrl
        data_dir              = $DataDir
        state_dir             = $stateDir
        logs_dir              = $logsDir
        bundles_dir           = $bundlesDir
        workspaces_dir        = $workspacesDir
        workspace_root        = $WorkspaceRoot
        candidate_account     = if ([string]::IsNullOrWhiteSpace($CandidateAccount)) { $null } else { $CandidateAccount }
        offline_mode          = $true
        enforce_lockdown      = $true
        enforce_anti_vm       = $true
        auto_open_source_file = $true
    }
    $configJson = $configObject | ConvertTo-Json -Depth 4

    if ($PSCmdlet.ShouldProcess($configPath, 'Write default config.json')) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($configPath, $configJson + [Environment]::NewLine, $utf8NoBom)
        Write-Verbose "Wrote configuration to: $configPath"
    }
}
else {
    Write-Verbose "Preserving existing config.json at: $configPath (use -Force to overwrite)"
}

# 5. Apply hardened NTFS ACLs
#    - InstallDir / bin: SYSTEM & Admins FullControl, Users ReadAndExecute
#    - DataDir root, state, logs, bundles, workspaces, config.json:
#      Inheritance disabled; ONLY SYSTEM & Admins have FullControl.
#      Note: Windows SeChangeNotifyPrivilege (Bypass Traverse Checking) allows
#      candidates to access their own explicit workspace under workspaces\<SessionId>
#      without granting any browse/list/read permission on DataDir or workspaces.
Set-InstallDirAcl -Path $InstallDir
Set-HardenedAdminOnlyAcl -Path $DataDir
Set-HardenedAdminOnlyAcl -Path $stateDir
Set-HardenedAdminOnlyAcl -Path $logsDir
Set-HardenedAdminOnlyAcl -Path $bundlesDir
Set-HardenedAdminOnlyAcl -Path $workspacesDir
Set-HardenedAdminOnlyAcl -Path $WorkspaceRoot
if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    Set-HardenedAdminOnlyAcl -Path $configPath -IsFile
}

# 6. Register Windows Service (LocalSystem, Automatic, failure recovery)
Register-ExamWindowsService -Name $ServiceName -BinaryPath $serviceExe -ConfigPath $configPath

# 7. Add $InstallDir\bin to system PATH idempotently
Add-MachinePathEntry -Directory $binDir

# 8. Summary output
Write-Host ''
Write-Host 'Exam.Cli installation completed.' -ForegroundColor Green
Write-Host "  Install Dir    : $InstallDir"
Write-Host "  Data Dir       : $DataDir"
Write-Host "  Workspace Root : $WorkspaceRoot"
Write-Host "  Config File    : $configPath"
Write-Host "  Service Name   : $ServiceName (LocalSystem, Automatic)"
Write-Host "  Binaries       : $(if ($copiedBinaries.Count -gt 0) { $copiedBinaries -join ', ' } else { 'None copied' })"
if (-not (Test-Path -LiteralPath $serviceExe -PathType Leaf)) {
    Write-Warning "exam-service.exe is not present at '$serviceExe'. Copy binaries before starting '$ServiceName'."
}
