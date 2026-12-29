# Copy this file to config.local.ps1 (gitignored) or configure your local config.ps1
# without committing real credentials.
[hashtable]$script:Config = @{
    BaseUrl           = "https://example.jamfcloud.com" # URL of your Jamf Pro server
    # Recommended: OAuth API Client credentials
    ClientId          = "" # Fill if using OAuth API credentials
    ClientSecret      = "" # Fill if using OAuth API credentials
    # Legacy fallback: Jamf Pro Basic auth credentials (leave empty if using OAuth)
    Username          = ""
    Password          = ""
    DataFolder        = Join-Path (Get-Location) "JAMF_Backup"
    UseDatedSubfolder = $false # When $true, read and write backups under DataFolder\<date>
    DateFolderFormat  = "MM-dd-yyyy" # Used only when UseDatedSubfolder is $true
    DefaultSiteName   = "GLOB" # Folder used when sites exist but an object is not assigned to one
    ApiVersion        = "classic" # Use 'v1', 'v2', 'v3', or 'classic'
    Token             = $null
}
