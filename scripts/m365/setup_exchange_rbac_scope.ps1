<#
.SYNOPSIS
    Configures Exchange Online Application RBAC scoped exclusively to the pilot mail-enabled security group (T20 / S01).
.DESCRIPTION
    Creates the Exchange ServicePrincipal linked to the Entra App Registration, creates a scoped
    ManagementScope restricted to members of the specified mail-enabled security group, assigns ONLY
    "Application Mail.Read", and optionally validates authorization against an allowed and denied mailbox.
    Requires module ExchangeOnlineManagement (Connect-ExchangeOnline). No secrets or tenant values are hardcoded.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$AppId,

    [Parameter(Mandatory = $true)]
    [string]$ServicePrincipalObjectId,

    [Parameter(Mandatory = $true)]
    [string]$SecurityGroupEmail,

    [Parameter(Mandatory = $false)]
    [string]$ScopeName = "Orion-PoC-Mailbox-Scope",

    [Parameter(Mandatory = $false)]
    [string]$AssignmentName = "Orion-PoC-MailRead-Scoped",

    [Parameter(Mandatory = $false)]
    [string]$TestAuthorizedMailbox = "",

    [Parameter(Mandatory = $false)]
    [string]$TestUnauthorizedMailbox = ""
)

$ErrorActionPreference = "Stop"

Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline

$group = Get-Group -Identity $SecurityGroupEmail
if (-not $group) {
    throw "Mail-enabled security group '$SecurityGroupEmail' was not found."
}

$sp = Get-ServicePrincipal -Identity $AppId -ErrorAction SilentlyContinue
if (-not $sp) {
    if ($PSCmdlet.ShouldProcess($AppId, "New-ServicePrincipal")) {
        $sp = New-ServicePrincipal -AppId $AppId -ObjectId $ServicePrincipalObjectId -DisplayName "OrionEmailShield-PoC-ReadOnly"
    }
}

$filter = "MemberOfGroup -eq '$($group.DistinguishedName)'"
$existingScope = Get-ManagementScope -Identity $ScopeName -ErrorAction SilentlyContinue
if (-not $existingScope) {
    if ($PSCmdlet.ShouldProcess($ScopeName, "New-ManagementScope")) {
        New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter $filter | Out-Null
    }
}

$existingRole = Get-ManagementRoleAssignment -Identity $AssignmentName -ErrorAction SilentlyContinue
if (-not $existingRole) {
    if ($PSCmdlet.ShouldProcess($AssignmentName, "New-ManagementRoleAssignment (Application Mail.Read)")) {
        New-ManagementRoleAssignment `
            -Name $AssignmentName `
            -App $AppId `
            -Role "Application Mail.Read" `
            -CustomResourceScope $ScopeName | Out-Null
    }
}

Write-Host "[OK] Exchange Application RBAC configured with strictly scoped 'Application Mail.Read' on group '$SecurityGroupEmail'."

if ($TestAuthorizedMailbox) {
    Write-Host "--- Positive scope test ($TestAuthorizedMailbox) ---"
    Test-ServicePrincipalAuthorization -Identity $AppId -Resource $TestAuthorizedMailbox | Format-List RoleName, InScope, TargetResource
}

if ($TestUnauthorizedMailbox) {
    Write-Host "--- Negative scope test ($TestUnauthorizedMailbox) ---"
    Test-ServicePrincipalAuthorization -Identity $AppId -Resource $TestUnauthorizedMailbox | Format-List RoleName, InScope, TargetResource
}
