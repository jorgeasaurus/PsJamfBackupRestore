# PsJamfBackupRestore 🚀

A PowerShell-based utility for backing up and restoring JAMF Pro configurations through the JAMF API.

![PowerShellOutputExample](https://raw.githubusercontent.com/jorgeasaurus/PsJamfBackupRestore/refs/heads/main/Output.png)

## 📋 Features

- Authentication support for both:
  - 🔑 Username/Password
  - 🎫 OAuth Client ID/Secret

- Support for multiple configuration types:
  - 💻 Computers & Computer Groups
  - 📱 Mobile Devices & Device Groups
  - ⚙️ Configuration Profiles (macOS & iOS)
  - 📦 Mobile Device Applications
  - 🔧 Scripts & Extension Attributes
  - 🎯 Policies
  - 🔄 Computer Prestages
  - 🏢 Buildings & Departments
  - 🏷️ Categories
  - 🚫 Restricted Software
  - 📊 Extension Attributes
  - Users and user groups
  - Mac applications
  - Sites, printers, and dock items

## 🚀 Getting Started

### Prerequisites

- PowerShell 5.1 or higher
- JAMF Pro admin credentials or API Role Credentials
- Network access to your JAMF Pro instance

### Installation

1. Clone this repository or download the files
2. Configure `config.ps1` with your JAMF Pro instance details

```powershell

[hashtable]$script:Config = @{
    BaseUrl      = "https://example.jamfcloud.com"
    Username     = "username"           # Leave empty if using API credentials
    Password     = "password"           # Leave empty if using API credentials
    #clientId     = "your-client-id"    # Fill if using API credentials
    #clientSecret = "your-client-secret"# Fill if using API credentials
    DataFolder         = Join-Path (Get-Location) "JAMF_Backup"
    UseDatedSubfolder  = $false          # When $true, use a dated folder under DataFolder
    DateFolderFormat   = "MM-dd-yyyy"    # Used only when UseDatedSubfolder is $true
    DefaultSiteName    = "GLOB"          # Folder for objects with no site when sites exist
    ApiVersion         = "classic"       # Use 'v1','v2' or 'classic'
    Token              = $null
}

```
### Basic Usage Examples

```powershell

# Import Configs and Functions: 
. (Join-Path (Get-Location) "config.ps1")
. (Join-Path (Get-Location) "JamfBackupRestoreFunctions.ps1")

if ($null -eq $script:Config) {
    throw "Config is not initialized."
}

$tokenParams = @{
    Username    = $script:Config.Username
    Password    = $script:Config.Password
    BaseUrl     = $script:Config.BaseUrl
}
$script:Config.Token = Get-JamfToken @tokenParams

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
    Download-JamfObjects -resource $_ -ClearExports
}

# Download a single object from Jamf Pro
Download-JamfObject -ID "3" -Resource "osxconfigurationprofiles"

# Upload an updated object back into Jamf Pro
Upload-JamfObject `
    -Token $script:Config.Token `
    -FilePath "$($script:Config.DataFolder)/osxconfigurationprofiles/9_Browser_Profile_Settings.xml" `
    -Resource "osxconfigurationprofiles" `
    -Id "9" `
    -Update

#Upload an updated policy object into Jamf Pro 
Upload-JamfObject `
    -Token $script:Config.Token `
    -Resource "policies" `
    -FilePath "$($script:Config.DataFolder)/policies/3_Google_Chrome.xml" `
    -Id "3" `
    -Update

# Upload a new category object into Jamf Pro 
Upload-JamfObject `
    -Token $script:Config.Token `
    -FilePath "$($script:Config.DataFolder)/categories/Security.xml" `
    -Resource "categories"

# Upload all policies from backup
Upload-JamfObjects -Resource "policies"

# Update specific policies by ID
Upload-JamfObjects -Resource "departments" -Ids @(1, 2) -Update

# Upload and update existing objects
Upload-JamfObjects -Resource "buildings" -Update

# Upload from a custom directory
Upload-JamfObjects -Resource "policies" -SourceDirectory (Join-Path (Get-Location) "CustomBackup/policies")

# Revoke Token
Invalidate-JamfToken -Token $script:Config.Token
```

## 📁 Backup Structure

Backups are written under `DataFolder` (by default `JAMF_Backup` in the working directory). `UseDatedSubfolder` is off by default, so that path does not change. Set it to `$true` to add a date folder (`DateFolderFormat`, default `MM-dd-yyyy`) under `DataFolder`. Downloads and `Upload-JamfObjects` both use that folder.

When the Jamf instance has no sites, files stay in the resource folder. Computer groups, mobile device groups, and user groups still use `smart` and `static` subfolders.

When the instance has at least one site, site-aware resources (including users and user groups) are stored in a folder named for the object's site. An empty site, or a site name of `NONE`, uses `DefaultSiteName` (`GLOB` unless you change it). A user assigned to more than one site is stored in one folder whose name joins those site names with `_`. Groups are nested as `smart/<site>` or `static/<site>`.

`Upload-JamfObjects` searches these subfolders, and still finds files left directly in the resource folder by an older backup. Pass the full relative path to `Upload-JamfObject` when you restore a single file.

```
JAMF_Backup/
├── buildings/
├── categories/
├── computer-prestages/
├── computerextensionattributes/
├── computergroups/
│   ├── smart/
│   │   ├── East/
│   │   └── GLOB/
│   └── static/
│       └── East/
├── computers/
│   ├── East/
│   └── GLOB/
├── departments/
├── dockitems/
├── macapplications/
├── mobiledeviceapplications/
├── mobiledeviceconfigurationprofiles/
├── mobiledeviceextensionattributes/
├── mobiledevicegroups/
├── mobiledevices/
├── osxconfigurationprofiles/
├── policies/
│   ├── East/
│   │   └── 1_Policy_Name.xml
│   └── GLOB/
│       └── 2_Policy_Name.xml
├── printers/
├── restrictedsoftware/
├── scripts/
│   ├── 1_Script_Name.xml
│   ├── 1_Script_Name.sh
│   ├── 2_Script_Name.xml
│   └── 2_Script_Name.sh
├── sites/
├── usergroups/
└── users/
```

## 🔐 Security Features

- Secure token-based authentication
- Token auto-renewal
- Token invalidation on completion
- Support for OAuth client credentials

## 🛠️ Functions Reference

```powershell
Get-JamfToken         # Authenticate and obtain API token
Download-JamfObjects  # Backup multiple objects
Upload-JamfObjects    # Restore multiple objects
Test-AndRenewAPIToken # Handle token renewal
Invalidate-JamfToken  # Secure token cleanup
```

## 📝 Contributing

Contributions are welcome! Please feel free to submit pull requests.

## ⚖️ License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For issues and feature requests, please open an issue in the repository.
