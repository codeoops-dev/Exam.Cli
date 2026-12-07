#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Uninstalls Exam.Cli (Windows Service, binaries, and system PATH entry).

.DESCRIPTION
    Safely cleans up any leftover ExamCliLockdown Windows Firewall rules and
    restores USBSTOR and Bluetooth (bthserv) startup configuration if left
    disabled by an interrupted lockdown, stops and deletes the Exam.Cli Windows
    Service, removes the binary directory from the system PATH, and removes
    installed binaries. By default, the data directory (exam bundles, audit
    logs, state, and workspaces) is preserved unless -PurgeData is explicitly
    specified.

.PARAMETER InstallDir
    Installation root to remove. Defaults to C:\Program Files\ExamCli.

.PARAMETER DataDir
    Data root containing state, logs, bundles, and workspaces.
    Defaults to C:\ProgramData\ExamCli. Preserved unless -PurgeData is passed.

.PARAMETER ServiceName
    Windows Service name to stop and delete. Defaults to ExamCliService.

.PARAMETER PurgeData
    When specified, permanently deletes $DataDir including all exam bundles,
    state files, logs, and candidate workspaces.

.EXAMPLE
    .\Uninstall-ExamCli.ps1

.EXAMPLE
    .\Uninstall-ExamCli.ps1 -PurgeData -Confirm:$false

.EXAMPLE
    .\Uninstall-ExamCli.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$InstallDir = 'C:\Program Files\ExamCli',

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$DataDir = 'C:\ProgramData\ExamCli',

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9_.-]{1,128}$')]
    [string]$ServiceName = 'ExamCliService',

    [Parameter()]
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Remove-MachinePathEntry {
    <#
    .SYNOPSIS
        Idempotently removes a directory from the system (Machine) PATH without
        expanding existing REG_EXPAND_SZ variables.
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

        if ([string]::IsNullOrWhiteSpace($rawPath)) {
            return
        }

        $entries = @($rawPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $filtered = @()
        $removed = $false

        foreach ($entry in $entries) {
            if ($entry.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
                $removed = $true
            }
            else {
                $filtered += $entry
            }
        }

        if (-not $removed) {
            Write-Verbose "PATH does not contain: $Directory"
            return
        }

        $newPathValue = $filtered -join ';'
        if ($PSCmdlet.ShouldProcess("HKLM\$envRegPath\Path", "Remove '$normalizedTarget' from system PATH")) {
            $regKey.SetValue('Path', $newPathValue, [Microsoft.Win32.RegistryValueKind]::ExpandString)

            # Update current process PATH as well
            $processEntries = @($env:Path -split ';' | Where-Object {
                (-not [string]::IsNullOrWhiteSpace($_)) -and
                (-not $_.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase))
            })
            $env:Path = $processEntries -join ';'

            Write-Verbose "Removed '$normalizedTarget' from system PATH."
        }
    }
    finally {
        $regKey.Close()
    }
}

function Remove-ExamWindowsService {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        Write-Verbose "Windows Service '$Name' is not installed."
        return
    }

    if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        if ($PSCmdlet.ShouldProcess($Name, 'Stop Windows Service')) {
            Write-Host "Stopping service '$Name'..." -ForegroundColor Yellow
            Stop-Service -Name $Name -Force -ErrorAction Stop
            $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
        }
    }

    if ($PSCmdlet.ShouldProcess($Name, 'Delete Windows Service')) {
        $output = & sc.exe delete $Name 2>&1
        $exitCode = $LASTEXITCODE
        # 1060 = service does not exist; 1072 = marked for deletion
        if ($exitCode -ne 0 -and $exitCode -ne 1060 -and $exitCode -ne 1072) {
            $joined = ($output | Out-String).Trim()
            throw "sc.exe delete $Name failed with exit code $exitCode. Output: $joined"
        }

        # Wait briefly for SCM to finish removing the service entry
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while ([DateTime]::UtcNow -lt $deadline) {
            $check = Get-Service -Name $Name -ErrorAction SilentlyContinue
            if ($null -eq $check) {
                break
            }
            Start-Sleep -Milliseconds 250
        }

        Write-Verbose "Deleted Windows Service: $Name"
    }
}

function Clear-LeftoverLockdownState {
    <#
    .SYNOPSIS
        Removes any leftover ExamCliLockdown firewall rules and restores USBSTOR
        and bthserv startup types if left disabled (4) by an interrupted lockdown.
    #>
    $firewallGroup = 'ExamCliLockdown'

    # 1. Clean up Windows Firewall rules in group ExamCliLockdown
    if ($PSCmdlet.ShouldProcess("Windows Firewall group '$firewallGroup'", 'Remove leftover ExamCliLockdown firewall rules')) {
        $removedViaCmdlet = $false
        if ($null -ne (Get-Command -Name 'Remove-NetFirewallRule' -ErrorAction SilentlyContinue)) {
            try {
                $existingRules = @(Get-NetFirewallRule -Group $firewallGroup -ErrorAction SilentlyContinue)
                if ($existingRules.Count -gt 0) {
                    Remove-NetFirewallRule -Group $firewallGroup -ErrorAction Stop
                    Write-Host "Removed $($existingRules.Count) leftover '$firewallGroup' firewall rule(s)." -ForegroundColor Yellow
                }
                else {
                    Write-Verbose "No leftover '$firewallGroup' firewall rules found via NetSecurity."
                }
                $removedViaCmdlet = $true
            }
            catch {
                Write-Warning "Remove-NetFirewallRule failed ($_); falling back to netsh advfirewall."
            }
        }

        if (-not $removedViaCmdlet) {
            $netshOut = & netsh.exe advfirewall firewall delete rule name=all "group=$firewallGroup" 2>&1
            $netshExit = $LASTEXITCODE
            if ($netshExit -eq 0) {
                Write-Host "Removed leftover '$firewallGroup' firewall rules via netsh." -ForegroundColor Yellow
            }
            else {
                # netsh returns exit code 1 when no rules match the group
                Write-Verbose "netsh firewall cleanup returned code ${netshExit}: $(($netshOut | Out-String).Trim())"
            }
        }
    }

    # 2. Restore USBSTOR and bthserv Start=3 (Manual) if left Disabled (4)
    $servicesToRestore = @(
        @{ Name = 'USBSTOR'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR'; DefaultStart = 3 },
        @{ Name = 'bthserv'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\bthserv'; DefaultStart = 3 }
    )

    foreach ($svc in $servicesToRestore) {
        if (Test-Path -LiteralPath $svc.Path) {
            try {
                $props = Get-ItemProperty -LiteralPath $svc.Path -Name 'Start' -ErrorAction SilentlyContinue
                if ($null -ne $props -and [int]$props.Start -eq 4) {
                    if ($PSCmdlet.ShouldProcess($svc.Path, "Restore $($svc.Name) Start value from 4 (Disabled) to $($svc.DefaultStart) (Manual)")) {
                        Set-ItemProperty -LiteralPath $svc.Path -Name 'Start' -Value ([int]$svc.DefaultStart) -Type DWord
                        Write-Host "Restored $($svc.Name) service Start=$($svc.DefaultStart) (Manual)." -ForegroundColor Yellow
                    }
                }
                else {
                    Write-Verbose "$($svc.Name) is not disabled; no restoration needed."
                }
            }
            catch {
                Write-Warning "Unable to inspect or restore $($svc.Name) at '$($svc.Path)': $_"
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Main uninstallation flow
# ---------------------------------------------------------------------------

$binDir = Join-Path -Path $InstallDir -ChildPath 'bin'

Write-Host 'Uninstalling Exam.Cli...' -ForegroundColor Cyan

# 1. Clean up any leftover lockdown firewall rules and hardware service blocks
Clear-LeftoverLockdownState

# 2. Stop and delete Windows Service
Remove-ExamWindowsService -Name $ServiceName

# 3. Remove PATH entry
Remove-MachinePathEntry -Directory $binDir

# 4. Remove installed binaries and InstallDir
if (Test-Path -LiteralPath $binDir -PathType Container) {
    foreach ($binaryName in @('exam-service.exe', 'exam-cli.exe', 'exam-admin.exe')) {
        $binPath = Join-Path -Path $binDir -ChildPath $binaryName
        if (Test-Path -LiteralPath $binPath -PathType Leaf) {
            if ($PSCmdlet.ShouldProcess($binPath, 'Remove installed binary')) {
                Remove-Item -LiteralPath $binPath -Force
                Write-Verbose "Removed binary: $binPath"
            }
        }
    }

    $remainingBinItems = @(Get-ChildItem -LiteralPath $binDir -Force -ErrorAction SilentlyContinue)
    if ($remainingBinItems.Count -eq 0) {
        if ($PSCmdlet.ShouldProcess($binDir, 'Remove empty bin directory')) {
            Remove-Item -LiteralPath $binDir -Force
        }
    }
}

if (Test-Path -LiteralPath $InstallDir -PathType Container) {
    $remainingInstallItems = @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue)
    if ($remainingInstallItems.Count -eq 0) {
        if ($PSCmdlet.ShouldProcess($InstallDir, 'Remove empty installation directory')) {
            Remove-Item -LiteralPath $InstallDir -Force
        }
    }
}

# 4. Optionally purge $DataDir
if ($PurgeData.IsPresent) {
    if (Test-Path -LiteralPath $DataDir -PathType Container) {
        if ($PSCmdlet.ShouldProcess($DataDir, 'Permanently purge all Exam.Cli data (bundles, logs, state, workspaces)')) {
            Remove-Item -LiteralPath $DataDir -Recurse -Force
            Write-Host "Purged data directory: $DataDir" -ForegroundColor Yellow
        }
    }
    else {
        Write-Verbose "Data directory does not exist: $DataDir"
    }
}
else {
    Write-Host "Preserved data directory (exam bundles, state, logs, workspaces): $DataDir" -ForegroundColor DarkGray
    Write-Host 'Pass -PurgeData to permanently delete exam data.' -ForegroundColor DarkGray
}

Write-Host ''
Write-Host 'Exam.Cli uninstallation completed.' -ForegroundColor Green
