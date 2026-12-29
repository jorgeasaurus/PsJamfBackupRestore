<#
.SYNOPSIS
Updates a Jamf API role with required Create, Read, and Update privileges.

.DESCRIPTION
This script retrieves all available privileges from the Jamf API and filters them to include only those objects that have Create, Read, and Update capabilities. It then updates a specified API role with these filtered privileges.

.PARAMETER ApiRoleName
The name of the API role to update. Default is "BackupRestoreClient".

.NOTES
Requires:
- config.local.ps1 (recommended, gitignored) or config.ps1 file containing Jamf API configuration
- JamfBackupRestoreFunctions.ps1 file containing required functions
- Valid Jamf Pro API credentials

.EXAMPLE
.\AddApiRolePrivileges.ps1

.EXAMPLE
.\AddApiRolePrivileges.ps1 -ApiRoleName "MyCustomRole"

.FUNCTIONALITY
- Authenticates with Jamf Pro API
- Retrieves and validates existence of specified API role
- Gets all available API privileges
- Filters privileges to include only objects with Create, Read, and Update capabilities
- Updates the specified role with filtered privileges
- Provides feedback on the update operation

.OUTPUTS
Displays status messages about the operation progress and results, including:
- Role validation
- Update status
- Count and list of applied privileges

.NOTES
Author: Jorge Suarez
#>

[CmdletBinding()]
param (
    [string]$ApiRoleName = "BackupRestoreClient"
)

$baseDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
$localConfigPath = Join-Path -Path $baseDir -ChildPath "config.local.ps1"
$defaultConfigPath = Join-Path -Path $baseDir -ChildPath "config.ps1"
$configPath = if (Test-Path -LiteralPath $localConfigPath) { $localConfigPath } else { $defaultConfigPath }

. $configPath
. (Join-Path -Path $baseDir -ChildPath "JamfBackupRestoreFunctions.ps1")

if ($null -eq $script:Config) {
    throw "Config is not initialized."
}

$script:Config.Token = Get-JamfToken -Config $script:Config

# Find the API Role ID
$roles = Invoke-JamfApiCall -Endpoint "api-roles" -Token $script:Config.Token -ApiVersion "v1"
$role = $roles.results | Where-Object { $_.displayName -eq $ApiRoleName }
if (-not $role) {
    Write-Host "Role '$ApiRoleName' not found. Exiting." -ForegroundColor Red
    exit 1
}
$roleId = $role.id

# Get all available privileges
$allPrivilegesResponse = Invoke-JamfApiCall -Endpoint "api-role-privileges" -Token $script:Config.Token -ApiVersion "v1"
if (-not $allPrivilegesResponse) {
    Write-Host "Failed to retrieve privileges list. Exiting." -ForegroundColor Red
    exit 1
}
$allPrivileges = $allPrivilegesResponse.privileges

# Filter privileges for objects with Create, Read, and Update
$crudPrivileges = @()
$objectNames = $allPrivileges | ForEach-Object { $_ -replace '^(Create|Read|Update|Send|Flush|Delete|View)\s+', '' } | Sort-Object -Unique

foreach ($object in $objectNames) {
    $create = "Create $object"
    $read = "Read $object"
    $update = "Update $object"

    if (($allPrivileges -contains $create) -and
        ($allPrivileges -contains $read) -and
        ($allPrivileges -contains $update)) {
        $crudPrivileges += $create
        $crudPrivileges += $read
        $crudPrivileges += $update
    }
}

# Prepare the update payload as a JSON string
$updatePayload = @{
    displayName = $role.displayName
    privileges  = $crudPrivileges
} | ConvertTo-Json -Depth 10

# Update the role
Write-Host "Updating '$ApiRoleName' (ID: $roleId) with required privileges..." -ForegroundColor Cyan
$result = Invoke-JamfApiCall -Endpoint "api-roles/$roleId" -Token $script:Config.Token -Method "PUT" -Body $updatePayload -ApiVersion "v1"
if ($result) {
    Write-Host "Role '$ApiRoleName' updated successfully with $($crudPrivileges.Count) privileges!" -ForegroundColor Green
    Write-Host "Applied privileges: $($crudPrivileges -join ', ')"
} else {
    Write-Host "Failed to update role '$ApiRoleName'." -ForegroundColor Red
    exit 1
}