#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates an isolated per-session exam workspace with hardened NTFS ACLs.

.DESCRIPTION
    Creates $WorkspacesRoot\$SessionId, disables NTFS ACL inheritance, grants
    FullControl to NT AUTHORITY\SYSTEM and BUILTIN\Administrators, grants
    Modify (read/write/create/delete inside the workspace only, without
    TakeOwnership or ChangePermissions) to -CandidateAccount, and ensures
    BUILTIN\Users, Everyone, and Authenticated Users have NO access.

    Optionally copies starter files (such as Exam.cs) from -StarterFilesDir
    and resets their ACLs to inherit from the newly hardened workspace.
    Emits structured JSON metadata about the created workspace to stdout.

.PARAMETER SessionId
    Unique exam session identifier (alphanumeric, dots, underscores, hyphens).

.PARAMETER CandidateAccount
    Windows user account for the exam candidate (e.g. .\Candidate01 or LAB\student).

.PARAMETER WorkspacesRoot
    Parent directory for all exam workspaces.
    Defaults to C:\ProgramData\ExamCli\workspaces.

.PARAMETER StarterFilesDir
    Optional directory whose contents are copied into the new workspace.

.EXAMPLE
    .\New-ExamWorkspace.ps1 -SessionId sess-2026-001 -CandidateAccount .\Candidate01 -StarterFilesDir C:\ExamTemplates\DotNet
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')]
    [string]$SessionId,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$CandidateAccount,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$WorkspacesRoot = 'C:\ProgramData\ExamCli\workspaces',

    [Parameter()]
    [string]$StarterFilesDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Well-known SIDs (locale-independent)
$SystemSid = New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null
)
$AdminsSid = New-Object System.Security.Principal.SecurityIdentifier(
    [System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null
)
$ForbiddenBroadSids = @(
    (New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null)).Value,
    (New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::WorldSid, $null)).Value,
    (New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::AuthenticatedUserSid, $null)).Value
)

$InheritContainerAndObject = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$PropagationNone = [System.Security.AccessControl.PropagationFlags]::None
$AllowType = [System.Security.AccessControl.AccessControlType]::Allow

# 1. Resolve and validate CandidateAccount -> SID
try {
    $candidateNtAccount = New-Object System.Security.Principal.NTAccount($CandidateAccount)
    $candidateSid = $candidateNtAccount.Translate([System.Security.Principal.SecurityIdentifier])
    $canonicalAccount = $candidateSid.Translate([System.Security.Principal.NTAccount]).Value
}
catch {
    throw "Failed to resolve CandidateAccount '$CandidateAccount' to a valid Windows SID: $_"
}

if ($ForbiddenBroadSids -contains $candidateSid.Value) {
    throw "Refusing to grant workspace access to broad principal '$canonicalAccount' ($($candidateSid.Value)). Specify a dedicated candidate account."
}

# 2. Ensure WorkspacesRoot exists and is hardened (SYSTEM + Administrators only)
if (-not (Test-Path -LiteralPath $WorkspacesRoot -PathType Container)) {
    if ($PSCmdlet.ShouldProcess($WorkspacesRoot, 'Create and harden workspaces root directory')) {
        New-Item -Path $WorkspacesRoot -ItemType Directory -Force | Out-Null

        $rootAcl = Get-Acl -LiteralPath $WorkspacesRoot
        $rootAcl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($rootAcl.Access)) {
            $rootAcl.RemoveAccessRuleSpecific($rule) | Out-Null
        }
        $rootAcl.SetOwner($AdminsSid)
        $rootAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $SystemSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $InheritContainerAndObject,
            $PropagationNone,
            $AllowType
        )))
        $rootAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $AdminsSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $InheritContainerAndObject,
            $PropagationNone,
            $AllowType
        )))
        Set-Acl -LiteralPath $WorkspacesRoot -AclObject $rootAcl
        Write-Verbose "Created and hardened workspaces root: $WorkspacesRoot"
    }
}

# 3. Validate workspace path stays strictly inside WorkspacesRoot
$resolvedRoot = [System.IO.Path]::GetFullPath($WorkspacesRoot).TrimEnd('\')
$workspacePath = [System.IO.Path]::GetFullPath((Join-Path -Path $resolvedRoot -ChildPath $SessionId))
if (-not $workspacePath.StartsWith($resolvedRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Resolved workspace path '$workspacePath' escapes WorkspacesRoot '$resolvedRoot'."
}

# 4. Create session workspace directory
if (-not (Test-Path -LiteralPath $workspacePath -PathType Container)) {
    if ($PSCmdlet.ShouldProcess($workspacePath, "Create isolated exam workspace for session '$SessionId'")) {
        New-Item -Path $workspacePath -ItemType Directory -Force | Out-Null
        Write-Verbose "Created workspace directory: $workspacePath"
    }
}

# 5. Apply isolated per-session NTFS ACL
#    - Inheritance disabled (no inherited ACEs from parent)
#    - SYSTEM: FullControl
#    - Administrators: FullControl
#    - CandidateAccount: Modify (Read, Write, Create, Delete, Execute; NO ChangePermissions or TakeOwnership)
#    - Users / Everyone / Authenticated Users: ZERO access
if ((Test-Path -LiteralPath $workspacePath -PathType Container) -and
    $PSCmdlet.ShouldProcess($workspacePath, "Apply isolated NTFS ACL for '$canonicalAccount' (Modify only)")) {

    $acl = Get-Acl -LiteralPath $workspacePath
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
    $candidateRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $candidateSid,
        [System.Security.AccessControl.FileSystemRights]::Modify,
        $InheritContainerAndObject,
        $PropagationNone,
        $AllowType
    )

    $acl.AddAccessRule($sysRule)
    $acl.AddAccessRule($admRule)
    $acl.AddAccessRule($candidateRule)

    Set-Acl -LiteralPath $workspacePath -AclObject $acl
    Write-Verbose "Applied isolated workspace ACL to: $workspacePath"
}

# 6. Copy starter files (if provided) and reset their ACLs to inherit from workspace
$starterFilesMetadata = @()
if (-not [string]::IsNullOrWhiteSpace($StarterFilesDir)) {
    if (-not (Test-Path -LiteralPath $StarterFilesDir -PathType Container)) {
        throw "StarterFilesDir '$StarterFilesDir' does not exist."
    }

    $resolvedStarterRoot = [System.IO.Path]::GetFullPath($StarterFilesDir).TrimEnd('\')
    $sourceItems = @(Get-ChildItem -LiteralPath $resolvedStarterRoot -Recurse -Force)

    foreach ($item in $sourceItems) {
        $relativePath = $item.FullName.Substring($resolvedStarterRoot.Length).TrimStart('\')
        $destPath = Join-Path -Path $workspacePath -ChildPath $relativePath

        if ($item.PSIsContainer) {
            if (-not (Test-Path -LiteralPath $destPath -PathType Container)) {
                if ($PSCmdlet.ShouldProcess($destPath, 'Create starter subdirectory')) {
                    New-Item -Path $destPath -ItemType Directory -Force | Out-Null
                }
            }
        }
        else {
            $destParent = Split-Path -Path $destPath -Parent
            if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
                if ($PSCmdlet.ShouldProcess($destParent, 'Create starter file parent directory')) {
                    New-Item -Path $destParent -ItemType Directory -Force | Out-Null
                }
            }

            if ($PSCmdlet.ShouldProcess($destPath, "Copy starter file '$relativePath'")) {
                Copy-Item -LiteralPath $item.FullName -Destination $destPath -Force

                # Reset child item ACL to inherit cleanly from $workspacePath (no stray source ACLs)
                $childAcl = Get-Acl -LiteralPath $destPath
                $childAcl.SetAccessRuleProtection($false, $false)
                foreach ($explicitRule in @($childAcl.Access | Where-Object { -not $_.IsInherited })) {
                    $childAcl.RemoveAccessRuleSpecific($explicitRule) | Out-Null
                }
                $childAcl.SetOwner($AdminsSid)
                Set-Acl -LiteralPath $destPath -AclObject $childAcl

                $hash = (Get-FileHash -LiteralPath $destPath -Algorithm SHA256).Hash.ToLowerInvariant()
                $fileInfo = Get-Item -LiteralPath $destPath -Force
                $starterFilesMetadata += [ordered]@{
                    relative_path = $relativePath.Replace('\', '/')
                    sha256        = $hash
                    size_bytes    = [int64]$fileInfo.Length
                }
            }
        }
    }
}

# 7. Emit structured JSON metadata to stdout
$result = [ordered]@{
    session_id           = $SessionId
    workspace_path       = $workspacePath
    candidate_account    = $canonicalAccount
    candidate_sid        = $candidateSid.Value
    candidate_rights     = 'Modify'
    inheritance_disabled = $true
    created_at_utc       = [DateTime]::UtcNow.ToString('o')
    starter_files        = @($starterFilesMetadata)
}

$result | ConvertTo-Json -Depth 5
