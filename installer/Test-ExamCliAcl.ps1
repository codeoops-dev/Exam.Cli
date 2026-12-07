#Requires -Version 5.1
<#
.SYNOPSIS
    Audits NTFS ACLs for Exam.Cli data directories and per-session workspaces.

.DESCRIPTION
    Verifies that:
    1. Sensitive Exam.Cli directories ($DataDir\state, logs, bundles, workspaces)
       and optional config.json have ACL inheritance disabled.
    2. NT AUTHORITY\SYSTEM and BUILTIN\Administrators retain FullControl.
    3. Non-admin broad groups (BUILTIN\Users, Everyone, Authenticated Users)
       have ZERO access to state, logs, bundles, workspaces, and any session
       workspace.
    4. Sensitive directories (state, logs, bundles, workspaces) grant NO access
       to any non-admin standard account.
    5. When -SessionId is specified (or when session folders exist under
       workspaces), verifies per-session isolation: inheritance disabled,
       SYSTEM/Admins FullControl, no broad group access, candidate has no
       ChangePermissions/TakeOwnership rights, and no cross-session access.

    Outputs a pass/fail report table (or JSON with -Json) and exits with code 0
    on pass or 1 on any ACL violation.

.PARAMETER DataDir
    Exam.Cli data root directory. Defaults to C:\ProgramData\ExamCli.

.PARAMETER WorkspaceRoot
    Visible Exam.Cli workspace root directory. Defaults to C:\ExamWorkspace.

.PARAMETER SessionId
    Optional specific session workspace under $WorkspaceRoot\$SessionId or
    $DataDir\workspaces\$SessionId to audit in detail (including cross-session
    isolation checks).

.PARAMETER ExpectedCandidateAccount
    Optional Windows account expected to have Modify access on -SessionId.

.PARAMETER Json
    Outputs the audit report as JSON instead of a formatted table.

.EXAMPLE
    .\Test-ExamCliAcl.ps1

.EXAMPLE
    .\Test-ExamCliAcl.ps1 -DataDir C:\ProgramData\ExamCli -SessionId sess-2026-001 -ExpectedCandidateAccount .\Candidate01
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$DataDir = 'C:\ProgramData\ExamCli',

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$WorkspaceRoot = 'C:\ExamWorkspace',

    [Parameter()]
    [ValidatePattern('^$|^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')]
    [string]$SessionId = '',

    [Parameter()]
    [string]$ExpectedCandidateAccount = '',

    [Parameter()]
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Warn if not elevated (reading hardened SYSTEM/Admins-only ACLs requires Administrator)
$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning 'Running without Administrator privileges. Reading ACLs on hardened Exam.Cli folders may fail with Access Denied.'
}

# Well-known SIDs (locale-independent)
$SystemSid = (New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null
)).Value
$AdminsSid = (New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null
)).Value
$UsersSid = (New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null
)).Value
$EveryoneSid = (New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::WorldSid, $null
)).Value
$AuthUsersSid = (New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::AuthenticatedUserSid, $null
)).Value

$AllowedAdminSids = @($SystemSid, $AdminsSid)
$ForbiddenBroadSids = @{
    $UsersSid     = 'BUILTIN\Users'
    $EveryoneSid  = 'Everyone'
    $AuthUsersSid = 'NT AUTHORITY\Authenticated Users'
}

$script:AuditResults = New-Object System.Collections.Generic.List[object]

function Add-AuditResult {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [string]$Check,

        [Parameter(Mandatory = $true)]
        [bool]$Passed,

        [Parameter(Mandatory = $true)]
        [string]$Details
    )

    $script:AuditResults.Add([PSCustomObject]@{
        Target  = $Target
        Check   = $Check
        Status  = if ($Passed) { 'PASS' } else { 'FAIL' }
        Details = $Details
    })
}

function Resolve-RuleSid {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.AccessControl.FileSystemAccessRule]$Rule
    )

    $idRef = $Rule.IdentityReference
    if ($idRef -is [System.Security.Principal.SecurityIdentifier]) {
        return $idRef.Value
    }
    try {
        return $idRef.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        return $idRef.Value
    }
}

function Test-HasFullControl {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.AccessControl.FileSystemAccessRule[]]$AllowRules,

        [Parameter(Mandatory = $true)]
        [string]$TargetSid
    )

    $fullMask = [int][System.Security.AccessControl.FileSystemRights]::FullControl
    $genericAll = 0x10000000

    foreach ($rule in $AllowRules) {
        $sid = Resolve-RuleSid -Rule $rule
        if ($sid -eq $TargetSid) {
            $rights = [int]$rule.FileSystemRights
            if ((($rights -band $fullMask) -eq $fullMask) -or (($rights -band $genericAll) -eq $genericAll)) {
                return $true
            }
        }
    }
    return $false
}

function Invoke-FolderAclAudit {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Label,

        [Parameter()]
        [switch]$AllowCandidateModify,

        [Parameter()]
        [string]$ExpectedCandidateSid = ''
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Add-AuditResult -Target $Label -Check 'PathExists' -Passed $false -Details "Path not found: $Path"
        return @()
    }

    try {
        $acl = Get-Acl -LiteralPath $Path
    }
    catch {
        Add-AuditResult -Target $Label -Check 'ReadAcl' -Passed $false -Details "Unable to read ACL: $_"
        return @()
    }

    # 1. Inheritance must be disabled
    $inheritanceDisabled = [bool]$acl.AreAccessRulesProtected
    $details = if ($inheritanceDisabled) { 'ACL inheritance is disabled.' } else { 'ACL inheritance is ENABLED (violation).' }
    Add-AuditResult -Target $Label -Check 'InheritanceDisabled' -Passed $inheritanceDisabled -Details $details

    $allowRules = @($acl.Access | Where-Object { $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow })

    # 2. SYSTEM and Administrators must retain FullControl
    $sysHasFull = Test-HasFullControl -AllowRules $allowRules -TargetSid $SystemSid
    $details = if ($sysHasFull) { 'NT AUTHORITY\SYSTEM has FullControl.' } else { 'NT AUTHORITY\SYSTEM is missing FullControl.' }
    Add-AuditResult -Target $Label -Check 'SystemFullControl' -Passed $sysHasFull -Details $details

    $admHasFull = Test-HasFullControl -AllowRules $allowRules -TargetSid $AdminsSid
    $details = if ($admHasFull) { 'BUILTIN\Administrators has FullControl.' } else { 'BUILTIN\Administrators is missing FullControl.' }
    Add-AuditResult -Target $Label -Check 'AdminsFullControl' -Passed $admHasFull -Details $details

    # 3. Broad groups (Users, Everyone, Authenticated Users) must have ZERO access
    $broadViolations = @()
    foreach ($rule in $allowRules) {
        $sid = Resolve-RuleSid -Rule $rule
        if ($ForbiddenBroadSids.ContainsKey($sid)) {
            $broadViolations += "$($ForbiddenBroadSids[$sid]) ($($rule.FileSystemRights))"
        }
    }
    $noBroadAccess = ($broadViolations.Count -eq 0)
    $details = if ($noBroadAccess) {
        'Users, Everyone, and Authenticated Users have zero access.'
    }
    else {
        "Forbidden broad principal ACEs found: $($broadViolations -join '; ')"
    }
    Add-AuditResult -Target $Label -Check 'NoBroadGroupAccess' -Passed $noBroadAccess -Details $details

    # 4. Non-admin principal checks
    $nonAdminRules = @()
    $nonAdminSids = @()
    foreach ($rule in $allowRules) {
        $sid = Resolve-RuleSid -Rule $rule
        if (($AllowedAdminSids -notcontains $sid) -and (-not $ForbiddenBroadSids.ContainsKey($sid))) {
            $nonAdminRules += $rule
            if ($nonAdminSids -notcontains $sid) {
                $nonAdminSids += $sid
            }
        }
    }

    if (-not $AllowCandidateModify.IsPresent) {
        # Strict admin-only folders: zero non-admin ACEs allowed
        $noNonAdmin = ($nonAdminRules.Count -eq 0)
        $nonAdminSummary = @($nonAdminRules | ForEach-Object { "$($_.IdentityReference) ($($_.FileSystemRights))" }) -join '; '
        $details = if ($noNonAdmin) {
            'Only SYSTEM and Administrators have access.'
        }
        else {
            "Unexpected non-admin ACEs found: $nonAdminSummary"
        }
        Add-AuditResult -Target $Label -Check 'AdminOnlyAccess' -Passed $noNonAdmin -Details $details
    }
    else {
        # Per-session workspace: candidate may have Modify, but NEVER ChangePermissions or TakeOwnership
        $elevatedRightMask = [int]([System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership)
        $genericAll = 0x10000000

        $privilegeViolations = @()
        foreach ($rule in $nonAdminRules) {
            $rights = [int]$rule.FileSystemRights
            if ((($rights -band $elevatedRightMask) -ne 0) -or (($rights -band $genericAll) -eq $genericAll)) {
                $privilegeViolations += "$($rule.IdentityReference) ($($rule.FileSystemRights))"
            }
        }

        $noElevatedCandidateRights = ($privilegeViolations.Count -eq 0)
        $details = if ($noElevatedCandidateRights) {
            'No non-admin account holds ChangePermissions, TakeOwnership, or FullControl.'
        }
        else {
            "Excessive candidate permissions found: $($privilegeViolations -join '; ')"
        }
        Add-AuditResult -Target $Label -Check 'CandidateLeastPrivilege' -Passed $noElevatedCandidateRights -Details $details

        # At most one non-admin candidate SID per session workspace
        $singleCandidate = ($nonAdminSids.Count -eq 1)
        $details = if ($singleCandidate) {
            "Workspace is scoped to a single candidate SID ($($nonAdminSids[0]))."
        }
        elseif ($nonAdminSids.Count -eq 0) {
            'No candidate account has access to this workspace.'
        }
        else {
            "Multiple non-admin SIDs have access to this workspace: $($nonAdminSids -join ', ')"
        }
        Add-AuditResult -Target $Label -Check 'SingleCandidateIsolation' -Passed $singleCandidate -Details $details

        if (-not [string]::IsNullOrWhiteSpace($ExpectedCandidateSid)) {
            $matchesExpected = ($nonAdminSids.Count -eq 1) -and ($nonAdminSids[0] -eq $ExpectedCandidateSid)
            $details = if ($matchesExpected) {
                "Workspace candidate matches expected SID ($ExpectedCandidateSid)."
            }
            else {
                "Expected candidate SID '$ExpectedCandidateSid', found: $($nonAdminSids -join ', ')"
            }
            Add-AuditResult -Target $Label -Check 'ExpectedCandidateMatch' -Passed $matchesExpected -Details $details
        }
    }

    return $nonAdminSids
}

# ---------------------------------------------------------------------------
# Main audit flow
# ---------------------------------------------------------------------------

$expectedCandidateSid = ''
if (-not [string]::IsNullOrWhiteSpace($ExpectedCandidateAccount)) {
    try {
        $ntAcc = New-Object System.Security.Principal.NTAccount($ExpectedCandidateAccount)
        $expectedCandidateSid = $ntAcc.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        Add-AuditResult -Target 'Parameters' -Check 'ResolveExpectedCandidate' -Passed $false -Details "Could not resolve '$ExpectedCandidateAccount': $_"
    }
}

# 1. Audit core sensitive directories and visible workspace root
$coreTargets = @(
    @{ Label = 'state';          Path = (Join-Path -Path $DataDir -ChildPath 'state') },
    @{ Label = 'logs';           Path = (Join-Path -Path $DataDir -ChildPath 'logs') },
    @{ Label = 'bundles';        Path = (Join-Path -Path $DataDir -ChildPath 'bundles') },
    @{ Label = 'workspaces';     Path = (Join-Path -Path $DataDir -ChildPath 'workspaces') },
    @{ Label = 'workspace_root'; Path = $WorkspaceRoot }
)

foreach ($target in $coreTargets) {
    $null = Invoke-FolderAclAudit -Path $target.Path -Label $target.Label
}

# Audit config.json if present
$configPath = Join-Path -Path $DataDir -ChildPath 'config.json'
if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    $null = Invoke-FolderAclAudit -Path $configPath -Label 'config.json'
}

# 2. Audit session workspace(s) and cross-session isolation
$workspacesDir = Join-Path -Path $DataDir -ChildPath 'workspaces'
if (-not [string]::IsNullOrWhiteSpace($SessionId)) {
    $visibleSessionPath = Join-Path -Path $WorkspaceRoot -ChildPath $SessionId
    $internalSessionPath = Join-Path -Path $workspacesDir -ChildPath $SessionId

    if (Test-Path -LiteralPath $visibleSessionPath -PathType Container) {
        $activeRoot = $WorkspaceRoot
        $sessionPath = $visibleSessionPath
        $sessionLabel = "workspace_root\$SessionId"
    }
    else {
        $activeRoot = $workspacesDir
        $sessionPath = $internalSessionPath
        $sessionLabel = "workspaces\$SessionId"
    }

    $sessionCandidateSids = @(Invoke-FolderAclAudit -Path $sessionPath -Label $sessionLabel -AllowCandidateModify -ExpectedCandidateSid $expectedCandidateSid)

    # Cross-session isolation check: verify candidate from $SessionId has ZERO access to any other session folder
    if ((Test-Path -LiteralPath $activeRoot -PathType Container) -and ($sessionCandidateSids.Count -gt 0)) {
        $otherSessions = @(Get-ChildItem -LiteralPath $activeRoot -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.Name.Equals($SessionId, [System.StringComparison]::OrdinalIgnoreCase) })

        $crossViolations = @()
        foreach ($other in $otherSessions) {
            try {
                $otherAcl = Get-Acl -LiteralPath $other.FullName
                $otherAllowRules = @($otherAcl.Access | Where-Object { $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow })
                foreach ($rule in $otherAllowRules) {
                    $ruleSid = Resolve-RuleSid -Rule $rule
                    if ($sessionCandidateSids -contains $ruleSid) {
                        $crossViolations += "$($other.Name) grants $($rule.FileSystemRights) to $ruleSid"
                    }
                }
            }
            catch {
                $crossViolations += "Failed to read ACL on $($other.Name): $_"
            }
        }

        $crossIsolated = ($crossViolations.Count -eq 0)
        $crossDetails = if ($crossIsolated) {
            "Verified zero access to $($otherSessions.Count) other session workspace(s)."
        }
        else {
            "Cross-session access violation: $($crossViolations -join '; ')"
        }
        Add-AuditResult -Target $sessionLabel -Check 'CrossSessionIsolation' -Passed $crossIsolated -Details $crossDetails
    }
}
else {
    # Audit any existing session workspaces under both $WorkspaceRoot and $DataDir\workspaces
    if (Test-Path -LiteralPath $WorkspaceRoot -PathType Container) {
        $visibleSessions = @(Get-ChildItem -LiteralPath $WorkspaceRoot -Directory -Force -ErrorAction SilentlyContinue)
        foreach ($sessionDir in $visibleSessions) {
            $null = Invoke-FolderAclAudit -Path $sessionDir.FullName -Label "workspace_root\$($sessionDir.Name)" -AllowCandidateModify
        }
    }
    if (Test-Path -LiteralPath $workspacesDir -PathType Container) {
        $existingSessions = @(Get-ChildItem -LiteralPath $workspacesDir -Directory -Force -ErrorAction SilentlyContinue)
        foreach ($sessionDir in $existingSessions) {
            $null = Invoke-FolderAclAudit -Path $sessionDir.FullName -Label "workspaces\$($sessionDir.Name)" -AllowCandidateModify
        }
    }
}

# 3. Output report
$failedCount = @($script:AuditResults | Where-Object { $_.Status -eq 'FAIL' }).Count
$passedCount = @($script:AuditResults | Where-Object { $_.Status -eq 'PASS' }).Count

if ($Json.IsPresent) {
    [ordered]@{
        data_dir       = $DataDir
        workspace_root = $WorkspaceRoot
        session_id     = if ([string]::IsNullOrWhiteSpace($SessionId)) { $null } else { $SessionId }
        passed         = ($failedCount -eq 0)
        passed_count   = $passedCount
        failed_count   = $failedCount
        checks         = @($script:AuditResults)
    } | ConvertTo-Json -Depth 5
}
else {
    $script:AuditResults | Format-Table -Property Target, Check, Status, Details -AutoSize
    Write-Host "ACL Audit Summary: $passedCount passed, $failedCount failed." -ForegroundColor $(if ($failedCount -eq 0) { 'Green' } else { 'Red' })
}

if ($failedCount -gt 0) {
    exit 1
}
exit 0
