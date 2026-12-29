# PsJamfBackupRestore 🚀

A PowerShell-based utility for backing up and restoring JAMF Pro configurations through the JAMF API.

![PowerShellOutputExample](https://raw.githubusercontent.com/jorgeasaurus/PsJamfBackupRestore/refs/heads/main/Output.png)

## 📋 Features

- Authentication support for both:
  - 🎫 OAuth Client ID/Secret (recommended)
  - 🔑 Username/Password (Basic auth or `PSCredential`)
- Automatic token expiration tracking, OAuth token renewal, HTTP 401 retry, and HTTP 429/5xx backoff
- Support for multiple configuration types:
  - 💻 Computers & Computer Groups
  - 📱 Mobile Devices & Device Groups
  - ⚙️ Configuration Profiles (macOS & iOS — full `.xml` object + extracted `.plist` payload)
  - 📦 Mobile Device Applications
  - 🔧 Scripts & Extension Attributes (`.xml` + UTF-8 without BOM `.sh`)
  - 🎯 Policies
  - 🔄 Computer Prestages (v3 JSON) & Patch Software Title Configurations (v2 JSON)
  - 🏢 Buildings & Departments
  - 🏷️ Categories
  - 🚫 Restricted Software
  - 📊 Extension Attributes
  - Users and user groups
  - Mac applications
  - Sites, printers, and dock items

## 🚀 Getting Started

### Prerequisites

- PowerShell 5.1 or PowerShell 7+
- JAMF Pro admin credentials or API Role Credentials
- Network access to your JAMF Pro instance

### Installation

1. Clone this repository or download the files
2. Copy `config.example.ps1` to `config.local.ps1` (excluded by `.gitignore`) and populate your JAMF Pro instance details so credentials are never committed to Git:

```powershell
[hashtable]$script:Config = @{
    BaseUrl           = "https://example.jamfcloud.com"
    ClientId          = "your-client-id"     # Recommended: OAuth API credentials
    ClientSecret      = "your-client-secret" # Recommended: OAuth API credentials
    Username          = ""                   # Optional fallback for Basic auth
    Password          = ""                   # Optional fallback for Basic auth
    DataFolder        = Join-Path (Get-Location) "JAMF_Backup"
    UseDatedSubfolder = $false               # When $true, use a dated folder under DataFolder
    DateFolderFormat  = "MM-dd-yyyy"         # Used only when UseDatedSubfolder is $true
    DefaultSiteName   = "GLOB"               # Folder for objects with no site when sites exist
    ApiVersion        = "classic"            # Use 'v1', 'v2', 'v3', or 'classic'
    Token             = $null
}
```

### Basic Usage Examples

```powershell
# Import configuration and functions:
. (Join-Path (Get-Location) "config.local.ps1")
. (Join-Path (Get-Location) "JamfBackupRestoreFunctions.ps1")

if ($null -eq $script:Config) {
    throw "Config is not initialized."
}

# Obtain a Jamf API token (OAuth or Basic based on $script:Config)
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

# Download a single object from Jamf Pro (-DownloadDirectory defaults to DataFolder/<Resource>)
Export-JamfObject -Id "3" -Resource "osxconfigurationprofiles"

# Preview or upload an updated configuration profile XML object back into Jamf Pro
Import-JamfObject `
    -Token $script:Config.Token `
    -FilePath "$($script:Config.DataFolder)/osxconfigurationprofiles/9_Browser_Profile_Settings.xml" `
    -Resource "osxconfigurationprofiles" `
    -Id "9" `
    -Update `
    -WhatIf

# Upload an updated policy object into Jamf Pro
Import-JamfObject `
    -Token $script:Config.Token `
    -Resource "policies" `
    -FilePath "$($script:Config.DataFolder)/policies/3_Google_Chrome.xml" `
    -Id "3" `
    -Update

# Upload a new category object into Jamf Pro
Import-JamfObject `
    -Token $script:Config.Token `
    -FilePath "$($script:Config.DataFolder)/categories/Security.xml" `
    -Resource "categories"

# Upload all policies from backup (defaults to *.xml for Classic resources)
Import-JamfResource -Resource "policies"

# Upload all computer prestages from backup (defaults to *.json for v2/v3 resources)
Import-JamfResource -Resource "computer-prestages" -WhatIf

# Update specific departments by ID
Import-JamfResource -Resource "departments" -Ids @(1, 2) -Update

# Upload and update existing objects
Import-JamfResource -Resource "buildings" -Update

# Upload from a custom directory
Import-JamfResource -Resource "policies" -SourceDirectory (Join-Path (Get-Location) "CustomBackup/policies")

# Revoke Token
Revoke-JamfToken -Token $script:Config.Token
```

## 📁 Backup Structure

Backups are written under `DataFolder` (by default `JAMF_Backup` in the working directory). `UseDatedSubfolder` is off by default, so that path does not change. Set it to `$true` to add a date folder (`DateFolderFormat`, default `MM-dd-yyyy`) under `DataFolder`. Exports and `Import-JamfResource` (`Upload-JamfObjects`) both use that folder.

File formats are consistent end-to-end between backup and restore:
- **Classic API objects** (policies, scripts, groups, categories, configuration profiles, etc.) are saved as **`<id>_<name>.xml`** (formatted UTF-8 XML used directly for restore).
- **Configuration profile inner payloads** (`<payloads>`) are extracted alongside the full `.xml` as **`<id>_<name>.plist`** for easy inspection without interfering with `*.xml` restores.
- **Modern v2/v3 API objects** (`computer-prestages`, `patch-software-title-configurations`) are saved as **`<id>_<name>.json`**, and `Import-JamfResource` defaults to `*.json` for those resources.
- **Scripts & script extension attributes** extract their script body as UTF-8 without BOM **`<id>_<name>.sh`** (deduplicating any trailing `.sh` in the Jamf script name).

When the Jamf instance has no sites, files stay in the resource folder. Computer groups, mobile device groups, and user groups still use `smart` and `static` subfolders.

When the instance has at least one site, site-aware resources (including users and user groups) are stored in a folder named for the object's site. An empty site, or a site name of `NONE`, uses `DefaultSiteName` (`GLOB` unless you change it). A user assigned to more than one site is stored in one folder whose name joins those site names with `_`. Groups are nested as `smart/<site>` or `static/<site>`.

`Import-JamfResource` (`Upload-JamfObjects`) searches these subfolders, and still finds files left directly in the resource folder by an older backup. Pass the full relative path to `Import-JamfObject` (`Upload-JamfObject`) when you restore a single file.

```
JAMF_Backup/
├── buildings/
├── categories/
├── computer-prestages/
│   └── 1_Prestage_Name.json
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
│   └── GLOB/
│       ├── 9_Browser_Profile_Settings.xml
│       └── 9_Browser_Profile_Settings.plist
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

- OAuth client credentials (URL-encoded form body) and Basic auth (`PSCredential` or username/password)
- Token expiration tracking and automatic renewal (OAuth mints fresh tokens; Basic auth uses `auth/keep-alive`)
- HTTP 429/5xx retry with `Retry-After` and exponential backoff
- Token invalidation on completion
- `.gitignore` excludes `config.local.ps1`, `config.ps1`, `.env`, and `*.secrets.ps1`
- `Invoke-GitPush` stages only the backup directory, supports `-WhatIf`, and aborts if sensitive config files are modified or staged

## 🛠️ Functions Reference

Approved PowerShell verb names are provided alongside backward-compatible aliases for existing scripts:

| Function | Legacy Alias | Purpose |
|---|---|---|
| `Get-JamfToken` | — | Authenticate and obtain an API token (supports `-Config`) |
| `Export-JamfObject` | `Download-JamfObject` | Backup a single Jamf object |
| `Export-JamfResource` | `Download-JamfObjects` | Backup one or all objects for a resource |
| `Import-JamfObject` | `Upload-JamfObject` | Restore a single XML or JSON object (supports `-WhatIf`) |
| `Import-JamfResource` | `Upload-JamfObjects` | Restore multiple objects from a backup directory (supports `-WhatIf`) |
| `Get-JamfObjectId` | `Get-JamfObjectIds` | List all object IDs for a resource (with v2/v3 pagination) |
| `Test-AndRenewAPIToken` | — | Renew expiring tokens appropriately for OAuth or Basic auth |
| `Revoke-JamfToken` | `Invalidate-JamfToken` | Revoke an active API token |
| `Initialize-JamfDirectory` | `Ensure-DirectoryExists` | Create a directory if it does not exist |
| `Invoke-GitPush` | — | Safely commit and push only the backup directory |

## 🧪 Testing & Linting

Run PSScriptAnalyzer and Pester unit tests locally:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path ./tests -Output Detailed
```

## 📝 Contributing

Contributions are welcome! Please feel free to submit pull requests.

## ⚖️ License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For issues and feature requests, please open an issue in the repository.
