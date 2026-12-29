# Usage Example:
$baseDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
$localConfigPath = Join-Path -Path $baseDir -ChildPath "config.local.ps1"
$configPath = if (Test-Path -LiteralPath $localConfigPath) { $localConfigPath } else { Join-Path -Path $baseDir -ChildPath "config.ps1" }

. $configPath
. (Join-Path -Path $baseDir -ChildPath "JamfBackupRestoreFunctions.ps1")

if ($null -eq $script:Config) {
    throw "Config is not initialized."
}

# Request a Jamf token using OAuth (ClientId/ClientSecret) or Basic auth from $script:Config
$script:Config.Token = Get-JamfToken -Config $script:Config

# Download multiple resource objects from Jamf Pro
@(
    "osxconfigurationprofiles",
    "mobiledeviceconfigurationprofiles",
    "scripts",
    "restrictedsoftware",
    "policies",
    "computer-prestages",
    "computerextensionattributes",
    "computergroups",
    "mobiledevicegroups",
    "mobiledeviceextensionattributes",
    "departments",
    "buildings",
    "categories",
    "computers",
    "mobiledevices",
    "mobiledeviceapplications",
    "macapplications",
    "users",
    "usergroups",
    "sites",
    "printers",
    "dockitems"
) | ForEach-Object {
    Export-JamfResource -Resource $_ -ClearExports
}

# Download a single object from Jamf Pro (defaults DownloadDirectory to DataFolder/<Resource>)
Export-JamfObject -Id "3" -Resource "osxconfigurationprofiles"

# Upload an updated configuration profile XML object back into Jamf Pro (supports -WhatIf)
Import-JamfObject `
    -Token $script:Config.Token `
    -FilePath (Join-Path $script:Config.DataFolder "osxconfigurationprofiles/9_Browser_Profile_Settings.xml") `
    -Resource "osxconfigurationprofiles" `
    -Id "9" `
    -Update `
    -WhatIf

# Upload an updated policy object into Jamf Pro
Import-JamfObject `
    -Token $script:Config.Token `
    -Resource "policies" `
    -FilePath (Join-Path $script:Config.DataFolder "policies/3_Google_Chrome.xml") `
    -Id "3" `
    -Update

# Upload a new category object into Jamf Pro
Import-JamfObject `
    -Token $script:Config.Token `
    -FilePath (Join-Path $script:Config.DataFolder "categories/Security.xml") `
    -Resource "categories"

# Upload all policies from backup (Classic resources default to *.xml)
Import-JamfResource -Resource "policies"

# Upload all computer prestages from backup (v3 resources default to *.json)
Import-JamfResource -Resource "computer-prestages" -WhatIf

# Update specific departments by ID
Import-JamfResource -Resource "departments" -Ids @(1, 2) -Update

# Upload and update existing objects
Import-JamfResource -Resource "buildings" -Update

# Upload from a custom directory
Import-JamfResource -Resource "policies" -SourceDirectory (Join-Path (Get-Location) "CustomBackup/policies")

# Revoke Token
Revoke-JamfToken -Token $script:Config.Token