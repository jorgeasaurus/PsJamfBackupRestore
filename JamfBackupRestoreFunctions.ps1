<#
.SYNOPSIS
    Functions for Jamf Backup and Restore operations.

.DESCRIPTION
    This script provides functions to obtain and manage Jamf API tokens, make API calls, download Jamf objects, format XML files, and handle file system operations.
    It uses an explicit configuration hashtable ($Config) to pass required parameters, reducing reliance on global state.

.NOTES
    File Name      : JamfBackupRestoreFunctions.ps1
    Author         : Jorge Suarez
    Prerequisite   : PowerShell
    Dependencies   : Requires access to Jamf Pro API
    Version        : 0.2.0
    Contributors   : Cyril Niklaus, wewenttothemoon

.COMPONENT
    Jamf Pro API Integration

.ROLE
    System Administration
    Backup Management
    API Integration

.FUNCTIONALITY
    - Jamf API token management
    - API request handling with retry and backoff
    - Object backup and restoration
    - XML file formatting
    - File system operations
#>

function Get-JamfActiveConfig {
    <#
    .SYNOPSIS
        Returns the active configuration dictionary from the nearest scope without failing under StrictMode.
    #>
    [CmdletBinding()]
    param ()

    $configVar = Get-Variable -Name 'Config' -ErrorAction SilentlyContinue
    if ($null -ne $configVar -and $configVar.Value -is [System.Collections.IDictionary]) {
        return $configVar.Value
    }

    $scriptConfigVar = Get-Variable -Name 'Config' -Scope Script -ErrorAction SilentlyContinue
    if ($null -ne $scriptConfigVar -and $scriptConfigVar.Value -is [System.Collections.IDictionary]) {
        return $scriptConfigVar.Value
    }

    return $null
}

function Get-JamfConfigValue {
    <#
    .SYNOPSIS
        Reads a key from a configuration dictionary or the active $Config safely.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Key,

        [System.Collections.IDictionary]$Configuration
    )

    $cfg = if ($null -ne $Configuration) { $Configuration } else { Get-JamfActiveConfig }
    if ($null -ne $cfg -and $cfg.Contains($Key)) {
        return $cfg[$Key]
    }
    return $null
}

function Get-JamfHttpStatusCode {
    <#
    .SYNOPSIS
        Extracts an integer HTTP status code from a PowerShell ErrorRecord across PS 5.1 and PS 7+.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        $ErrorRecord
    )

    try {
        $ex = $ErrorRecord.Exception
        while ($null -ne $ex) {
            $response = $ex.Response
            if ($null -ne $response -and $null -ne $response.StatusCode) {
                $statusCode = $response.StatusCode
                if ($statusCode -is [int]) {
                    return $statusCode
                }
                if ($null -ne $statusCode.PSObject.Properties['value__']) {
                    return [int]$statusCode.value__
                }
                return [int]$statusCode
            }
            $ex = $ex.InnerException
        }
        return $null
    } catch {
        return $null
    }
}

function Get-JamfRetryDelay {
    <#
    .SYNOPSIS
        Resolves retry delay seconds from a Retry-After response header or falls back to exponential backoff.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        $ErrorRecord,

        [int]$Attempt = 0,

        [int]$BaseDelaySeconds = 2,

        [int]$MaxDelaySeconds = 60
    )

    $retryAfterRaw = $null
    try {
        $response = $ErrorRecord.Exception.Response
        if ($null -ne $response -and $null -ne $response.Headers) {
            $headers = $response.Headers
            if ($headers -is [System.Collections.IDictionary]) {
                foreach ($k in $headers.Keys) {
                    if ([string]::Equals([string]$k, 'Retry-After', [System.StringComparison]::OrdinalIgnoreCase)) {
                        $retryAfterRaw = [string]$headers[$k]
                        break
                    }
                }
            } elseif ($headers.PSObject.Methods.Name -contains 'TryGetValues') {
                $values = $null
                if ($headers.TryGetValues('Retry-After', [ref]$values)) {
                    $retryAfterRaw = ($values | Select-Object -First 1)
                }
            } else {
                $retryAfterRaw = $headers['Retry-After']
            }
        }
    } catch {
        $retryAfterRaw = $null
    }

    if (-not [string]::IsNullOrWhiteSpace([string]$retryAfterRaw)) {
        $parsedSeconds = 0
        if ([int]::TryParse(([string]$retryAfterRaw).Trim(), [ref]$parsedSeconds)) {
            return [Math]::Min($MaxDelaySeconds, [Math]::Max(1, $parsedSeconds))
        }

        $parsedDate = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse(([string]$retryAfterRaw).Trim(), [ref]$parsedDate)) {
            $delta = [int][Math]::Ceiling(($parsedDate - [datetimeoffset]::UtcNow).TotalSeconds)
            return [Math]::Min($MaxDelaySeconds, [Math]::Max(1, $delta))
        }
    }

    $backoff = [int]($BaseDelaySeconds * [Math]::Pow(2, $Attempt))
    return [Math]::Min($MaxDelaySeconds, [Math]::Max(1, $backoff))
}

function Invoke-JamfRetryDelay {
    <#
    .SYNOPSIS
        Sleeps for the specified number of seconds between API retries.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [int]$Seconds
    )

    if ($Seconds -gt 0) {
        Start-Sleep -Seconds $Seconds
    }
}

function Write-JamfUtf8File {
    <#
    .SYNOPSIS
        Writes text content as UTF-8 without a byte order mark (BOM).
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Content
    )

    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($resolvedPath, $Content, $utf8NoBom)
}

function Get-JamfResourceApiVersion {
    <#
    .SYNOPSIS
        Returns the Jamf API version associated with a resource name.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Resource
    )

    switch ($Resource) {
        'computer-prestages' { return 'v3' }
        'patch-software-title-configurations' { return 'v2' }
        default { return 'classic' }
    }
}

function Get-JamfToken {
    <#
    .SYNOPSIS
        Obtains a Jamf Pro API bearer token using OAuth client credentials or Basic authentication.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSAvoidUsingUsernameAndPasswordParams', '',
        Justification = 'Maintained for backward compatibility with Jamf Pro Basic auth; OAuth client credentials or -Credential are recommended.'
    )]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSAvoidUsingPlainTextForPassword', '',
        Justification = 'Maintained for backward compatibility with config.ps1; OAuth client credentials or -Credential are recommended.'
    )]
    [CmdletBinding(DefaultParameterSetName = 'Parameters')]
    param (
        [Parameter(ParameterSetName = 'Parameters')]
        [string]$BaseUrl,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$Username,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$Password,

        [Parameter(ParameterSetName = 'Parameters')]
        [PSCredential]$Credential,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$ClientId,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$ClientSecret,

        [Parameter(Mandatory = $true, ParameterSetName = 'ConfigObject')]
        [Alias('Config')]
        [System.Collections.IDictionary]$Configuration
    )

    $targetConfig = if ($PSCmdlet.ParameterSetName -eq 'ConfigObject') {
        $Configuration
    } else {
        Get-JamfActiveConfig
    }

    if ($PSCmdlet.ParameterSetName -eq 'ConfigObject') {
        $BaseUrl = [string](Get-JamfConfigValue -Key 'BaseUrl' -Configuration $Configuration)
        $ClientId = [string](Get-JamfConfigValue -Key 'ClientId' -Configuration $Configuration)
        $ClientSecret = [string](Get-JamfConfigValue -Key 'ClientSecret' -Configuration $Configuration)
        $Username = [string](Get-JamfConfigValue -Key 'Username' -Configuration $Configuration)
        $Password = [string](Get-JamfConfigValue -Key 'Password' -Configuration $Configuration)
        $configCred = Get-JamfConfigValue -Key 'Credential' -Configuration $Configuration
        if ($configCred -is [PSCredential]) {
            $Credential = $configCred
        }
    } else {
        if (-not $PSBoundParameters.ContainsKey('BaseUrl')) {
            $BaseUrl = [string](Get-JamfConfigValue -Key 'BaseUrl' -Configuration $targetConfig)
        }

        $explicitBasic = $PSBoundParameters.ContainsKey('Username') -or
            $PSBoundParameters.ContainsKey('Password') -or
            $PSBoundParameters.ContainsKey('Credential')
        $explicitOAuth = $PSBoundParameters.ContainsKey('ClientId') -or
            $PSBoundParameters.ContainsKey('ClientSecret')

        if (-not $explicitBasic) {
            if (-not $PSBoundParameters.ContainsKey('ClientId')) {
                $ClientId = [string](Get-JamfConfigValue -Key 'ClientId' -Configuration $targetConfig)
            }
            if (-not $PSBoundParameters.ContainsKey('ClientSecret')) {
                $ClientSecret = [string](Get-JamfConfigValue -Key 'ClientSecret' -Configuration $targetConfig)
            }
        }
        if (-not $explicitOAuth) {
            if (-not $PSBoundParameters.ContainsKey('Username')) {
                $Username = [string](Get-JamfConfigValue -Key 'Username' -Configuration $targetConfig)
            }
            if (-not $PSBoundParameters.ContainsKey('Password')) {
                $Password = [string](Get-JamfConfigValue -Key 'Password' -Configuration $targetConfig)
            }
            if (-not $explicitBasic) {
                $configCred = Get-JamfConfigValue -Key 'Credential' -Configuration $targetConfig
                if ($configCred -is [PSCredential]) {
                    $Credential = $configCred
                }
            }
        }
    }

    if ($null -ne $Credential) {
        $Username = $Credential.UserName
        $Password = $Credential.GetNetworkCredential().Password
    }

    if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
        throw "BaseUrl is required to obtain a Jamf API token."
    }
    $BaseUrl = $BaseUrl.TrimEnd('/')

    $rocketIcon = [char]::ConvertFromUtf32(0x1F680)
    $checkIcon = [char]0x2705
    $crossIcon = [char]0x274C

    Write-Host "PSJamfBackupRestore $rocketIcon`n" -ForegroundColor Green
    Write-Host "BaseUrl: [$BaseUrl]" -ForegroundColor Green

    $body = $null
    $authType = $null

    if (-not [string]::IsNullOrWhiteSpace($ClientId) -and -not [string]::IsNullOrWhiteSpace($ClientSecret)) {
        Write-Host "ClientId: [$ClientId]" -ForegroundColor Green
        Write-Host "ClientSecret: [REDACTED]" -ForegroundColor Green
        # Use OAuth authentication if client credentials are provided
        $tokenUrl = "$BaseUrl/api/oauth/token"
        $encodedClientId = [System.Uri]::EscapeDataString($ClientId)
        $encodedClientSecret = [System.Uri]::EscapeDataString($ClientSecret)
        $body = "client_id=$encodedClientId&client_secret=$encodedClientSecret&grant_type=client_credentials"
        $headers = @{
            "Content-Type" = "application/x-www-form-urlencoded"
            "Accept"       = "application/json"
        }
        $authType = 'OAuth'
    } elseif (-not [string]::IsNullOrWhiteSpace($Username) -and -not [string]::IsNullOrWhiteSpace($Password)) {
        Write-Host "Username: [$Username]" -ForegroundColor Green
        Write-Host "Password: [REDACTED]" -ForegroundColor Green
        # Use Basic authentication if username/password are provided
        $tokenUrl = "$BaseUrl/api/v1/auth/token"
        $base64Auth = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${Username}:${Password}"))
        $headers = @{
            "Authorization" = "Basic $base64Auth"
            "Accept"        = "application/json"
        }
        $authType = 'Basic'
    } else {
        throw "Must provide either Username/Password, Credential, or ClientId/ClientSecret."
    }

    Write-Host "Obtaining Jamf API token..." -ForegroundColor Cyan -NoNewline

    try {
        # Make the token request
        $tokenSplat = @{
            Uri             = $tokenUrl
            Method          = 'Post'
            Headers         = $headers
            UseBasicParsing = $true
        }
        if (-not [string]::IsNullOrEmpty($body)) {
            $tokenSplat['Body'] = $body
        }

        $response = Invoke-WebRequest @tokenSplat
        $json = $response.Content | ConvertFrom-Json

        # Extract token from response, handling both OAuth and Basic auth response formats
        $token = $null
        if ($null -ne $json -and $null -ne $json.PSObject.Properties['access_token'] -and -not [string]::IsNullOrWhiteSpace([string]$json.access_token)) {
            $token = [string]$json.access_token
        } elseif ($null -ne $json -and $null -ne $json.PSObject.Properties['token'] -and -not [string]::IsNullOrWhiteSpace([string]$json.token)) {
            $token = [string]$json.token
        }

        if ([string]::IsNullOrWhiteSpace($token)) {
            throw "Authentication succeeded but no token was returned in the response."
        }

        if ($null -ne $targetConfig) {
            $targetConfig['AuthType'] = $authType
            if ($null -ne $json.PSObject.Properties['expires_in'] -and $null -ne $json.expires_in) {
                $targetConfig['TokenExpiresAt'] = [datetime]::UtcNow.AddSeconds([double]$json.expires_in)
            } elseif ($null -ne $json.PSObject.Properties['expires'] -and -not [string]::IsNullOrWhiteSpace([string]$json.expires)) {
                $parsedExpiry = [datetimeoffset]::MinValue
                if ([datetimeoffset]::TryParse([string]$json.expires, [ref]$parsedExpiry)) {
                    $targetConfig['TokenExpiresAt'] = $parsedExpiry.UtcDateTime
                }
            } else {
                $targetConfig['TokenExpiresAt'] = $null
            }
        }

        Write-Host " - $checkIcon"
        return $token
    } catch {
        $statusCode = Get-JamfHttpStatusCode -ErrorRecord $_
        if ($statusCode -eq 401) {
            Write-Host " - $crossIcon Unauthorized access. Check your credentials." -ForegroundColor Red
            throw "Unauthorized access (HTTP 401): Unable to obtain Jamf API token. Check your credentials."
        }
        Write-Host " - $crossIcon" -ForegroundColor Red
        throw "Unexpected Error obtaining Jamf API token: $_"
    }
}

function Test-AndRenewAPIToken {
    <#
    .SYNOPSIS
        Checks whether the current API token needs renewal and refreshes it using the appropriate flow.
    #>
    [CmdletBinding()]
    param (
        [string]$BaseUrl,
        [string]$ApiVersion = "v1",
        [string]$Token,
        [int]$RefreshBufferSeconds = 60,
        [switch]$Force
    )

    $cfg = Get-JamfActiveConfig
    if (-not $PSBoundParameters.ContainsKey('BaseUrl')) {
        $BaseUrl = [string](Get-JamfConfigValue -Key 'BaseUrl' -Configuration $cfg)
    }
    if (-not $PSBoundParameters.ContainsKey('Token')) {
        $Token = [string](Get-JamfConfigValue -Key 'Token' -Configuration $cfg)
    }

    $authType = [string](Get-JamfConfigValue -Key 'AuthType' -Configuration $cfg)
    $clientId = [string](Get-JamfConfigValue -Key 'ClientId' -Configuration $cfg)
    $clientSecret = [string](Get-JamfConfigValue -Key 'ClientSecret' -Configuration $cfg)
    $isOAuth = ($authType -eq 'OAuth') -or (
        [string]::IsNullOrWhiteSpace($authType) -and
        -not [string]::IsNullOrWhiteSpace($clientId) -and
        -not [string]::IsNullOrWhiteSpace($clientSecret)
    )

    $tokenExpiresAt = Get-JamfConfigValue -Key 'TokenExpiresAt' -Configuration $cfg
    $needsRefresh = $Force.IsPresent -or [string]::IsNullOrWhiteSpace($Token)
    if (-not $needsRefresh) {
        if ($tokenExpiresAt -is [datetime]) {
            $needsRefresh = ([datetime]::UtcNow.AddSeconds($RefreshBufferSeconds) -ge $tokenExpiresAt.ToUniversalTime())
        } else {
            # Expiry is unknown, so refresh/verify once.
            $needsRefresh = $true
        }
    }

    if (-not $needsRefresh) {
        return
    }

    if ($isOAuth) {
        # OAuth client_credentials tokens do not support /api/v1/auth/keep-alive; mint a fresh token directly.
        $newToken = Get-JamfToken -BaseUrl $BaseUrl
        if ($null -ne $cfg) {
            $cfg['Token'] = $newToken
        }
        return
    }

    if ([string]::IsNullOrWhiteSpace($Token)) {
        $newToken = Get-JamfToken -BaseUrl $BaseUrl
        if ($null -ne $cfg) {
            $cfg['Token'] = $newToken
        }
        return
    }

    try {
        # Attempt to keep the current Basic-auth token alive
        $keepAliveSplat = @{
            BaseUrl          = $BaseUrl
            ApiVersion       = $ApiVersion
            Endpoint         = "auth/keep-alive"
            Method           = "POST"
            Token            = $Token
            SkipTokenRefresh = $true
        }
        $response = Invoke-JamfApiCall @keepAliveSplat
        if ($null -ne $response -and -not [string]::IsNullOrWhiteSpace([string]$response.token)) {
            if ($null -ne $cfg) {
                $cfg['Token'] = [string]$response.token
                if ($null -ne $response.PSObject.Properties['expires'] -and -not [string]::IsNullOrWhiteSpace([string]$response.expires)) {
                    $parsedExpiry = [datetimeoffset]::MinValue
                    if ([datetimeoffset]::TryParse([string]$response.expires, [ref]$parsedExpiry)) {
                        $cfg['TokenExpiresAt'] = $parsedExpiry.UtcDateTime
                    }
                }
            }
        } else {
            throw "No token returned from keep-alive request."
        }
    } catch {
        # If keep-alive fails, obtain a new token
        Write-Host "Attempting to refresh token..."
        $newToken = Get-JamfToken -BaseUrl $BaseUrl
        if ($null -ne $cfg) {
            $cfg['Token'] = $newToken
        }
    }
}

function Invoke-JamfApiCall {
    <#
    .SYNOPSIS
        Makes authenticated HTTP requests to Jamf Pro APIs with automatic 401 token renewal and 429/5xx retry.
    #>
    [CmdletBinding()]
    param (
        [string]$BaseUrl,
        [string]$ApiVersion,
        [Parameter(Mandatory = $true)]
        [string]$Endpoint,
        [string]$Method = "GET",
        [string]$Body,
        [string]$Token,
        [switch]$XML,
        [int]$MaxRetries = 3,
        [int]$BaseRetryDelaySeconds = 2,
        [switch]$SkipTokenRefresh
    )

    $cfg = Get-JamfActiveConfig
    if (-not $PSBoundParameters.ContainsKey('BaseUrl')) {
        $BaseUrl = [string](Get-JamfConfigValue -Key 'BaseUrl' -Configuration $cfg)
    }
    if (-not $PSBoundParameters.ContainsKey('ApiVersion')) {
        $ApiVersion = [string](Get-JamfConfigValue -Key 'ApiVersion' -Configuration $cfg)
    }
    if (-not $PSBoundParameters.ContainsKey('Token')) {
        $Token = [string](Get-JamfConfigValue -Key 'Token' -Configuration $cfg)
    }

    # Validate token exists
    if ([string]::IsNullOrWhiteSpace($Token)) {
        throw "No token provided."
    }

    # Build the full API URL
    $urlSplat = @{
        BaseUrl    = $BaseUrl
        ApiVersion = $ApiVersion
        Endpoint   = $Endpoint
    }
    $fullUrl = Get-JamfApiUrl @urlSplat

    # Set content type based on XML switch
    $contentType = if ($XML) { "application/xml" } else { "application/json" }
    $accept = if ($XML) { "text/xml" } else { "application/json" }

    # Prepare request headers
    $headers = @{
        "Authorization" = "Bearer $Token"
        "Content-Type"  = $contentType
        "Accept"        = $accept
    }

    # Build API request parameters
    $apiSplat = @{
        URI             = $fullUrl
        Method          = $Method
        Headers         = $headers
        UseBasicParsing = $true
    }

    # Add body if provided
    if ($Body) {
        $apiSplat.Add("Body", $Body)
    }

    $attempt = 0
    $authRetried = $false

    while ($true) {
        try {
            $response = Invoke-WebRequest @apiSplat

            # Return response based on format
            if ($XML) {
                return $response.Content
            }
            if ([string]::IsNullOrWhiteSpace([string]$response.Content)) {
                return $null
            }
            return ($response.Content | ConvertFrom-Json)
        } catch {
            $statusCode = Get-JamfHttpStatusCode -ErrorRecord $_

            # Handle token expiration once per request
            if ($statusCode -eq 401 -and -not $SkipTokenRefresh -and -not $authRetried) {
                $authRetried = $true
                Write-Host "Token expired. Renewing token..."
                $newToken = Get-JamfToken -BaseUrl $BaseUrl
                if ([string]::IsNullOrWhiteSpace($newToken)) {
                    throw "API Error ($Method $fullUrl): Failed to obtain a renewed Jamf API token."
                }
                if ($null -ne $cfg) {
                    $cfg['Token'] = $newToken
                }
                $headers["Authorization"] = "Bearer $newToken"
                $apiSplat["Headers"] = $headers
                continue
            }

            # Handle transient rate-limiting (429) for all methods and server errors (5xx) for idempotent methods only
            $normalizedMethod = $Method.ToUpperInvariant()
            $isIdempotentMethod = $normalizedMethod -in @('GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE')
            $isRetryableStatus = ($statusCode -eq 429) -or ($isIdempotentMethod -and $statusCode -in @(500, 502, 503, 504))
            if ($isRetryableStatus -and $attempt -lt $MaxRetries) {
                $delaySeconds = Get-JamfRetryDelay -ErrorRecord $_ -Attempt $attempt -BaseDelaySeconds $BaseRetryDelaySeconds
                Write-Warning "Transient HTTP $statusCode on $Method $fullUrl. Retrying in $delaySeconds second(s) (attempt $($attempt + 1) of $MaxRetries)..."
                Invoke-JamfRetryDelay -Seconds $delaySeconds
                $attempt++
                continue
            }

            $statusSuffix = if ($null -ne $statusCode) { " [HTTP $statusCode]" } else { '' }
            $apiException = New-Object System.Exception("API Error ($Method $fullUrl)$statusSuffix`: $_", $_.Exception)
            throw $apiException
        }
    }
}

function Get-JamfApiUrl {
    <#
    .SYNOPSIS
        Constructs Jamf Pro API URLs based on API version and endpoint.
    #>
    [CmdletBinding()]
    param (
        [string]$BaseUrl,    # Base URL of the Jamf instance
        [string]$ApiVersion, # API version to use (v1, v2, v3, or classic)
        [string]$Endpoint    # API endpoint to call
    )

    $trimmedBase = if ($null -ne $BaseUrl) { $BaseUrl.TrimEnd('/') } else { '' }
    $trimmedEndpoint = if ($null -ne $Endpoint) { $Endpoint.TrimStart('/') } else { '' }

    # Return appropriate URL format based on API version
    switch ($ApiVersion) {
        "v1" { "$trimmedBase/api/v1/$trimmedEndpoint" }
        "v2" { "$trimmedBase/api/v2/$trimmedEndpoint" }
        "v3" { "$trimmedBase/api/v3/$trimmedEndpoint" }
        "classic" { "$trimmedBase/JSSResource/$trimmedEndpoint" }
        default { throw "Invalid ApiVersion '$ApiVersion'. Use 'v1', 'v2', 'v3', or 'classic'." }
    }
}

function Format-XML {
    <#
    .SYNOPSIS
        Pretty-prints an XML file as UTF-8 while preserving valid Unicode characters and stripping invalid XML 1.0 control characters.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [string]$OutputPath = $FilePath
    )

    $xmlWriter = $null
    try {
        $resolvedInput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $resolvedOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

        # Read the entire file as UTF-8
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $content = [System.IO.File]::ReadAllText($resolvedInput, $utf8NoBom)

        # Strip only characters that are illegal in XML 1.0 while preserving all valid UTF-8 characters
        $cleanContent = $content -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]', ''

        # Parse XML before opening the output writer so parse errors do not truncate the target file
        $xml = [xml]$cleanContent

        # Create XML writer with UTF-8 (no BOM) encoding
        $xmlWriter = New-Object System.Xml.XmlTextWriter($resolvedOutput, $utf8NoBom)
        $xmlWriter.Formatting = [System.Xml.Formatting]::Indented
        $xmlWriter.Indentation = 4

        # Save the formatted XML to file
        $xml.Save($xmlWriter)
    } catch {
        Write-Error "Failed to format XML '$FilePath': $_"
    } finally {
        if ($null -ne $xmlWriter) {
            $xmlWriter.Close()
        }
    }
}

function Initialize-JamfDirectory {
    <#
    .SYNOPSIS
        Creates a directory if it does not already exist.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$DirectoryPath
    )

    if ([string]::IsNullOrWhiteSpace($DirectoryPath)) {
        throw "DirectoryPath cannot be empty."
    }

    if (-not (Test-Path -LiteralPath $DirectoryPath)) {
        New-Item -Path $DirectoryPath -ItemType Directory -Force | Out-Null
    }
}

function Get-SanitizedDisplayName {
    <#
    .SYNOPSIS
        Sanitizes object names by replacing non-alphanumeric characters with underscores.
    #>
    [CmdletBinding()]
    param (
        [string]$Id,
        [string]$Name
    )

    $sanitizedName = $Name -replace '[^\x30-\x39\x41-\x5A\x61-\x7A]+', '_'
    return "$($Id)_$sanitizedName"
}

function ConvertTo-JamfPathSegment {
    <#
    .SYNOPSIS
        Makes a single path segment safe on Windows and Unix filesystems.
    #>
    [CmdletBinding()]
    param (
        [AllowEmptyString()]
        [string]$Name
    )

    if ([string]::IsNullOrWhiteSpace($Name)) {
        return $null
    }
    # Brackets are wildcards for -Path, so they are replaced along with other illegal characters.
    $safe = $Name -replace '[[\]<>:"/\\|?*\x00-\x1F]', '_'
    $safe = $safe.Trim().Trim('.')
    if ([string]::IsNullOrWhiteSpace($safe)) {
        return $null
    }
    return $safe
}

function Get-JamfDefaultSiteName {
    <#
    .SYNOPSIS
        Returns the folder name used when the instance has sites but an object is not assigned to one.
    #>
    [CmdletBinding()]
    param ()

    $configured = [string](Get-JamfConfigValue -Key 'DefaultSiteName')
    if ([string]::IsNullOrWhiteSpace($configured)) {
        $configured = 'GLOB'
    }
    $safe = ConvertTo-JamfPathSegment -Name $configured
    if ([string]::IsNullOrWhiteSpace($safe)) {
        return 'GLOB'
    }
    return $safe
}

function Get-JamfSiteFolderName {
    <#
    .SYNOPSIS
        Resolves one folder name from a site value, including users assigned to several sites.
    #>
    [CmdletBinding()]
    param (
        $RawSiteName,
        [string]$DefaultSiteName
    )

    $names = @()
    foreach ($item in @($RawSiteName)) {
        if ($null -eq $item) {
            continue
        }
        $text = if ($item -is [System.Xml.XmlElement]) { $item.InnerText } else { [string]$item }
        if (-not [string]::IsNullOrWhiteSpace($text)) {
            $names += $text.Trim()
        }
    }

    $assigned = @($names | Where-Object { $_.ToUpperInvariant() -ne 'NONE' })
    if ($assigned.Count -eq 0) {
        return $DefaultSiteName
    }

    $segments = @()
    foreach ($site in ($assigned | Select-Object -Unique)) {
        $segment = ConvertTo-JamfPathSegment -Name $site
        if (-not [string]::IsNullOrWhiteSpace($segment)) {
            $segments += $segment
        }
    }

    if ($segments.Count -eq 0) {
        return $DefaultSiteName
    }
    return ($segments -join '_')
}

function Test-JamfResourceUsesSiteFolder {
    <#
    .SYNOPSIS
        Returns true for Jamf resources whose backup path can include a site folder.
    #>
    [CmdletBinding()]
    param (
        [string]$Resource
    )

    return $Resource -in @(
        'computergroups',
        'computers',
        'macapplications',
        'mobiledeviceapplications',
        'mobiledeviceconfigurationprofiles',
        'mobiledevicegroups',
        'osxconfigurationprofiles',
        'policies',
        'restrictedsoftware',
        'users',
        'usergroups'
    )
}

function Get-JamfExportSubfolder {
    <#
    .SYNOPSIS
        Computes the relative folder under the resource directory for an exported Classic XML object.
    #>
    [CmdletBinding()]
    param (
        [string]$Resource,
        [xml]$Xml,
        [bool]$HasSites
    )

    $groupType = $null
    if ($Resource -in @('computergroups', 'mobiledevicegroups', 'usergroups')) {
        $isSmartNode = $Xml.SelectSingleNode('/*/is_smart')
        if ($null -eq $isSmartNode) {
            $isSmartNode = $Xml.SelectSingleNode('//is_smart')
        }
        if ($null -ne $isSmartNode) {
            $groupType = if ($isSmartNode.InnerText -eq 'true') { 'smart' } else { 'static' }
        }
    }

    $siteName = $null
    if ($HasSites -and (Test-JamfResourceUsesSiteFolder -Resource $Resource)) {
        $rawSiteName = switch ($Resource) {
            'computergroups' { $Xml.computer_group.site.name }
            'computers' { $Xml.computer.general.site.name }
            'macapplications' { $Xml.mac_application.general.site.name }
            'mobiledeviceapplications' { $Xml.mobile_device_application.general.site.name }
            'mobiledeviceconfigurationprofiles' { $Xml.mobile_device_configuration_profile.general.site.name }
            'mobiledevicegroups' { $Xml.mobile_device_group.site.name }
            'osxconfigurationprofiles' { $Xml.os_x_configuration_profile.general.site.name }
            'policies' { $Xml.policy.general.site.name }
            'restrictedsoftware' { $Xml.restricted_software.general.site.name }
            'users' { $Xml.user.sites.site.name }
            'usergroups' { $Xml.user_group.site.name }
        }
        $siteName = Get-JamfSiteFolderName -RawSiteName $rawSiteName -DefaultSiteName (Get-JamfDefaultSiteName)
    }

    if ($groupType) {
        if ($HasSites -and $siteName) {
            return (Join-Path -Path $groupType -ChildPath $siteName)
        }
        return $groupType
    }
    if ($siteName) {
        return $siteName
    }
    return ''
}

function Test-JamfInstanceHasSite {
    <#
    .SYNOPSIS
        Returns true when the Jamf Pro instance has at least one configured site.
    #>
    [CmdletBinding()]
    param ()

    $sitesXml = Invoke-JamfApiCall -Endpoint 'sites' -Method 'GET' -ApiVersion 'classic' -XML:$true
    if ([string]::IsNullOrWhiteSpace([string]$sitesXml)) {
        return $false
    }
    $sizeText = ([xml]$sitesXml).sites.size
    if ([string]::IsNullOrWhiteSpace([string]$sizeText)) {
        return $false
    }
    return ([int]$sizeText -ne 0)
}

function Get-JamfDataFolder {
    <#
    .SYNOPSIS
        Returns the configured DataFolder, plus an optional dated child when UseDatedSubfolder is enabled.
    #>
    [CmdletBinding()]
    param ()

    $cfg = Get-JamfActiveConfig
    $folder = [string](Get-JamfConfigValue -Key 'DataFolder' -Configuration $cfg)
    if ([string]::IsNullOrWhiteSpace($folder)) {
        $folder = Join-Path (Get-Location) 'JAMF_Backup'
    }

    $useDated = [bool](Get-JamfConfigValue -Key 'UseDatedSubfolder' -Configuration $cfg)
    if ($useDated) {
        $format = [string](Get-JamfConfigValue -Key 'DateFolderFormat' -Configuration $cfg)
        if ([string]::IsNullOrWhiteSpace($format)) {
            $format = 'MM-dd-yyyy'
        }
        $folder = Join-Path $folder (Get-Date -Format $format)
    }
    return $folder
}

function Export-JamfObject {
    <#
    .SYNOPSIS
        Downloads and saves a single Jamf Pro object along with any extracted configuration profile plist or script file.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [string]$Resource,

        [string]$DownloadDirectory,

        [object]$HasSites
    )

    try {
        if ([string]::IsNullOrWhiteSpace($DownloadDirectory)) {
            $DownloadDirectory = Join-Path -Path (Get-JamfDataFolder) -ChildPath $Resource
        }

        # Validate token status before proceeding
        Test-AndRenewAPIToken

        # Get object details from Jamf
        $jamfObject = Get-JamfObject -Id $Id -Resource $Resource
        $apiVersion = Get-JamfResourceApiVersion -Resource $Resource
        $isJsonResource = $apiVersion -in @('v2', 'v3')
        $displayName = Get-SanitizedDisplayName -Id $Id -Name $jamfObject.name

        $targetDir = $DownloadDirectory

        # Classic API full object XML (primary restore file: .xml)
        $classicXmlContent = if ($null -ne $jamfObject.xml) { $jamfObject.xml } else { $jamfObject.plist }
        if (-not [string]::IsNullOrWhiteSpace([string]$classicXmlContent)) {
            [xml]$xml = $classicXmlContent

            # HasSites is passed by Export-JamfResource. A direct call looks it up once for site-aware resources.
            if ($PSBoundParameters.ContainsKey('HasSites') -and $null -ne $HasSites) {
                $instanceHasSites = [bool]$HasSites
            } elseif (Test-JamfResourceUsesSiteFolder -Resource $Resource) {
                $instanceHasSites = Test-JamfInstanceHasSite
            } else {
                $instanceHasSites = $false
            }

            $subfolder = Get-JamfExportSubfolder -Resource $Resource -Xml $xml -HasSites $instanceHasSites
            if ($subfolder) {
                $targetDir = Join-Path -Path $DownloadDirectory -ChildPath $subfolder
            }

            Initialize-JamfDirectory -DirectoryPath $targetDir
            $xmlFilePath = Join-Path -Path $targetDir -ChildPath "$displayName.xml"
            Write-JamfUtf8File -Path $xmlFilePath -Content $classicXmlContent
            Format-XML -FilePath $xmlFilePath
        }

        # Save JSON payload (for v2/v3 resources) or extracted mobileconfig payload (.plist for Classic config profiles)
        if (-not [string]::IsNullOrWhiteSpace([string]$jamfObject.payload)) {
            Initialize-JamfDirectory -DirectoryPath $targetDir
            if ($isJsonResource) {
                $jsonFilePath = Join-Path -Path $targetDir -ChildPath "$displayName.json"
                Write-JamfUtf8File -Path $jsonFilePath -Content $jamfObject.payload
            } else {
                $plistFilePath = Join-Path -Path $targetDir -ChildPath "$displayName.plist"
                Write-JamfUtf8File -Path $plistFilePath -Content $jamfObject.payload
                if ($jamfObject.payload.TrimStart().StartsWith('<')) {
                    Format-XML -FilePath $plistFilePath
                }
            }
        }

        # Save script content if it exists (deduplicating trailing .sh before sanitization, UTF-8 without BOM)
        if (-not [string]::IsNullOrEmpty([string]$jamfObject.script)) {
            Initialize-JamfDirectory -DirectoryPath $targetDir
            $rawScriptName = ([string]$jamfObject.name) -replace '(?i)\.sh$', ''
            $scriptDisplayName = if ([string]::IsNullOrWhiteSpace($rawScriptName)) {
                $displayName
            } else {
                Get-SanitizedDisplayName -Id $Id -Name $rawScriptName
            }

            $scriptFilePath = Join-Path -Path $targetDir -ChildPath "$scriptDisplayName.sh"
            Write-JamfUtf8File -Path $scriptFilePath -Content $jamfObject.script
        }
    } catch {
        Write-Error "Error downloading $Resource : ID $Id - $_"
    }
}

function Get-JamfObject {
    <#
    .SYNOPSIS
        Retrieves a single Jamf Pro object by resource type and ID.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [string]$Resource
    )

    $apiVersion = Get-JamfResourceApiVersion -Resource $Resource
    $isModernApi = $apiVersion -in @('v2', 'v3')

    # Build endpoint URL
    $endpoint = if ($isModernApi) { "$Resource/$Id" } else { "$Resource/id/$Id" }

    # Make API call - XML for Classic API, JSON for v2/v3
    $response = Invoke-JamfApiCall -Endpoint $endpoint -Method "GET" -ApiVersion $apiVersion -XML:(-not $isModernApi)

    if ($isModernApi) {
        $name = if ($null -ne $response.PSObject.Properties['displayName'] -and -not [string]::IsNullOrWhiteSpace([string]$response.displayName)) {
            [string]$response.displayName
        } elseif ($null -ne $response.PSObject.Properties['name'] -and -not [string]::IsNullOrWhiteSpace([string]$response.name)) {
            [string]$response.name
        } else {
            $Id
        }

        return @{
            name    = $name
            payload = ($response | ConvertTo-Json -Depth 20)
        }
    }

    # Handle Classic API XML responses
    $xml = [xml]$response

    # Extract embedded configuration profile <payloads> plist if present
    $payloadNode = $xml.SelectSingleNode('/*/general/payloads')
    $payload = if ($null -ne $payloadNode -and -not [string]::IsNullOrWhiteSpace($payloadNode.InnerText)) {
        $payloadNode.InnerText
    } else {
        $null
    }

    # Use non-greedy XPath so nested <site><name> or <category><name> elements are never matched
    $nameNode = $xml.SelectSingleNode('/*/general/name')
    if ($null -eq $nameNode) {
        $nameNode = $xml.SelectSingleNode('/*/name')
    }
    $name = if ($null -ne $nameNode -and -not [string]::IsNullOrWhiteSpace($nameNode.InnerText)) {
        $nameNode.InnerText
    } else {
        $Id
    }

    # Extract script content safely for script-bearing resources
    $scriptNode = if ($Resource -eq 'scripts') {
        $xml.SelectSingleNode('/*/script_contents')
    } elseif ($Resource -eq 'computerextensionattributes') {
        $xml.SelectSingleNode('/*/input_type/script')
    } else {
        $null
    }
    $script = if ($null -ne $scriptNode -and -not [string]::IsNullOrEmpty($scriptNode.InnerText)) {
        $scriptNode.InnerText
    } else {
        $null
    }

    return @{
        name    = $name
        xml     = $response
        payload = $payload
        script  = $script
    }
}

function Export-JamfResource {
    <#
    .SYNOPSIS
        Downloads one or all Jamf Pro objects for a given resource type into the backup directory.
    #>
    [CmdletBinding()]
    param (
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [string]$Resource,

        [switch]$ClearExports
    )

    # Ensure token is valid once before starting batch export
    Test-AndRenewAPIToken

    # Look up sites once for resources that use them, then pass the result into each object export.
    $instanceHasSites = $false
    if (Test-JamfResourceUsesSiteFolder -Resource $Resource) {
        $instanceHasSites = Test-JamfInstanceHasSite
    }

    # Construct the download directory path using the resource type
    $downloadDirectory = Join-Path -Path (Get-JamfDataFolder) -ChildPath $Resource

    if ($ClearExports -and (Test-Path -LiteralPath $downloadDirectory)) {
        Remove-Item -LiteralPath $downloadDirectory -Recurse -Force
    }
    Initialize-JamfDirectory -DirectoryPath $downloadDirectory

    if ($Id) {
        Export-JamfObject -Id $Id -Resource $Resource -DownloadDirectory $downloadDirectory -HasSites $instanceHasSites
        return
    }

    $checkIcon = [char]0x2705
    $crossIcon = [char]0x274C

    Write-Host "Exporting all [$Resource] objects" -NoNewline -ForegroundColor Cyan
    $objectIds = @(Get-JamfObjectId -Resource $Resource)
    try {
        foreach ($objectId in $objectIds) {
            Export-JamfObject -Id $objectId -Resource $Resource -DownloadDirectory $downloadDirectory -HasSites $instanceHasSites
        }
        Write-Host " - $checkIcon" -ForegroundColor Green
    } catch {
        Write-Host " - $crossIcon" -ForegroundColor Red
        Write-Error "Failed to download objects for resource '$Resource': $_"
    }
}

function Get-JamfObjectId {
    <#
    .SYNOPSIS
        Retrieves all object IDs for a Jamf Pro resource, including pagination for v2/v3 endpoints.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Resource,

        [int]$PageSize = 100
    )

    $apiVersion = Get-JamfResourceApiVersion -Resource $Resource

    # Modern v2/v3 endpoints (supports both paginated { totalCount, results } and flat JSON arrays)
    if ($apiVersion -in @('v2', 'v3')) {
        $allIds = New-Object System.Collections.Generic.List[string]
        $page = 0
        $maxPages = 1000

        while ($page -lt $maxPages) {
            $endpoint = if ($page -eq 0 -and $Resource -eq 'patch-software-title-configurations') {
                $Resource
            } else {
                "$Resource`?page=$page&page-size=$PageSize"
            }

            $response = Invoke-JamfApiCall -Endpoint $endpoint -Method "GET" -ApiVersion $apiVersion
            if ($null -eq $response) {
                break
            }

            # Direct JSON array response (e.g., v2 patch-software-title-configurations)
            if ($response -is [System.Array]) {
                foreach ($item in $response) {
                    if ($null -ne $item -and $null -ne $item.PSObject.Properties['id']) {
                        $allIds.Add([string]$item.id)
                    }
                }
                break
            }

            # Paginated response with explicit 'results' property
            if ($null -ne $response.PSObject.Properties['results']) {
                $results = @($response.results)
                foreach ($item in $results) {
                    if ($null -ne $item -and $null -ne $item.PSObject.Properties['id']) {
                        $allIds.Add([string]$item.id)
                    }
                }

                if ($results.Count -eq 0) {
                    break
                }

                $hasTotalCount = $null -ne $response.PSObject.Properties['totalCount'] -and $null -ne $response.totalCount
                if ($hasTotalCount) {
                    if ($allIds.Count -ge [int]$response.totalCount) {
                        break
                    }
                } elseif ($results.Count -lt $PageSize) {
                    break
                }

                $page++
                continue
            }

            # Single-object fallback if an endpoint returns an object with an id directly
            if ($null -ne $response.PSObject.Properties['id']) {
                $allIds.Add([string]$response.id)
            }
            break
        }

        return @($allIds)
    }

    # Classic API endpoint
    $response = Invoke-JamfApiCall -Endpoint $Resource -Method "GET" -ApiVersion $apiVersion
    if ($null -eq $response) {
        Write-Host "No response received for resource: $Resource" -ForegroundColor Red
        return @()
    }

    # Explicit Classic API wrapper property mapping (avoids alphabetical Get-Member selection)
    $classicCollectionMap = @{
        'buildings'                         = 'buildings'
        'categories'                        = 'categories'
        'computerextensionattributes'       = 'computer_extension_attributes'
        'computergroups'                    = 'computer_groups'
        'computers'                         = 'computers'
        'departments'                       = 'departments'
        'dockitems'                         = 'dock_items'
        'macapplications'                   = 'mac_applications'
        'mobiledeviceapplications'          = 'mobile_device_applications'
        'mobiledeviceconfigurationprofiles' = 'mobile_device_configuration_profiles'
        'mobiledeviceextensionattributes'   = 'mobile_device_extension_attributes'
        'mobiledevicegroups'                = 'mobile_device_groups'
        'mobiledevices'                     = 'mobile_devices'
        'osxconfigurationprofiles'          = 'os_x_configuration_profiles'
        'policies'                          = 'policies'
        'printers'                          = 'printers'
        'restrictedsoftware'                = 'restricted_software'
        'scripts'                           = 'scripts'
        'sites'                             = 'sites'
        'usergroups'                        = 'user_groups'
        'users'                             = 'users'
    }

    $objects = $null
    if ($classicCollectionMap.ContainsKey($Resource)) {
        $propName = $classicCollectionMap[$Resource]
        if ($null -ne $response.PSObject.Properties[$propName]) {
            $objects = $response.$propName
        }
    }

    # Safe fallback for unlisted Classic resources: pick the property whose value is an enumerable collection
    if ($null -eq $objects) {
        foreach ($prop in $response.PSObject.Properties) {
            if ($prop.MemberType -ne 'NoteProperty') {
                continue
            }
            if ($null -ne $prop.Value -and $prop.Value -is [System.Collections.IEnumerable] -and -not ($prop.Value -is [string])) {
                $objects = $prop.Value
                break
            }
        }
    }

    if ($null -eq $objects) {
        Write-Host "No collection property found in response for resource: $Resource" -ForegroundColor Yellow
        return @()
    }

    return @($objects | ForEach-Object { $_.id } | Where-Object { $null -ne $_ })
}

function Revoke-JamfToken {
    <#
    .SYNOPSIS
        Invalidates/revokes an active Jamf Pro API bearer token.
    #>
    [CmdletBinding()]
    param (
        [string]$BaseUrl,
        [string]$ApiVersion = "v1",
        [string]$Token
    )

    $cfg = Get-JamfActiveConfig
    if (-not $PSBoundParameters.ContainsKey('BaseUrl')) {
        $BaseUrl = [string](Get-JamfConfigValue -Key 'BaseUrl' -Configuration $cfg)
    }
    if (-not $PSBoundParameters.ContainsKey('Token')) {
        $Token = [string](Get-JamfConfigValue -Key 'Token' -Configuration $cfg)
    }

    if ([string]::IsNullOrWhiteSpace($Token)) {
        Write-Host "Token is required to invalidate." -ForegroundColor Red
        return $false
    }

    try {
        $tokenSplat = @{
            BaseUrl          = $BaseUrl
            ApiVersion       = $ApiVersion
            Endpoint         = "auth/invalidate-token"
            Method           = "POST"
            Token            = $Token
            SkipTokenRefresh = $true
        }
        $response = Invoke-JamfApiCall @tokenSplat

        if ($null -ne $cfg -and $cfg['Token'] -eq $Token) {
            $cfg['Token'] = $null
            $cfg['TokenExpiresAt'] = $null
        }

        if ($null -eq $response) {
            Write-Host "Token successfully invalidated." -ForegroundColor Green
            return $true
        } else {
            Write-Host "Unexpected response: $response" -ForegroundColor Yellow
            return $true
        }
    } catch {
        $statusCode = Get-JamfHttpStatusCode -ErrorRecord $_
        if ($statusCode -eq 401 -or $_.Exception.Message -match '\b401\b') {
            Write-Host "Token already invalid or unauthorized." -ForegroundColor Yellow
            if ($null -ne $cfg -and $cfg['Token'] -eq $Token) {
                $cfg['Token'] = $null
                $cfg['TokenExpiresAt'] = $null
            }
            return $true
        }
        Write-Host "Failed to invalidate token: $_" -ForegroundColor Red
        return $false
    }
}

function Sync-JamfPrestageVersionLock {
    <#
    .SYNOPSIS
        Synchronizes versionLock fields on a computer-prestage payload object for create (0) or update (live server values).
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$PayloadObject,

        [PSCustomObject]$LiveObject,

        [switch]$IsNested
    )

    if ($null -eq $LiveObject) {
        if (-not $IsNested -or $null -ne $PayloadObject.PSObject.Properties['versionLock']) {
            $PayloadObject | Add-Member -NotePropertyName 'versionLock' -NotePropertyValue 0 -Force
        }

        foreach ($prop in @($PayloadObject.PSObject.Properties)) {
            if ($prop.Value -is [PSCustomObject]) {
                Sync-JamfPrestageVersionLock -PayloadObject $prop.Value -IsNested
            }
        }
        return
    }

    if ($null -ne $LiveObject.PSObject.Properties['versionLock'] -and $null -ne $LiveObject.versionLock) {
        $PayloadObject | Add-Member -NotePropertyName 'versionLock' -NotePropertyValue $LiveObject.versionLock -Force
    }

    foreach ($prop in @($PayloadObject.PSObject.Properties)) {
        if ($prop.Value -is [PSCustomObject] -and $null -ne $LiveObject.PSObject.Properties[$prop.Name]) {
            $liveChild = $LiveObject.($prop.Name)
            if ($liveChild -is [PSCustomObject]) {
                Sync-JamfPrestageVersionLock -PayloadObject $prop.Value -LiveObject $liveChild -IsNested
            }
        }
    }
}

function Import-JamfObject {
    <#
    .SYNOPSIS
        Uploads a single XML or JSON backup file to create or update a Jamf Pro object.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        # The Jamf resource name (e.g., "policies", "scripts", "computer-prestages")
        [Parameter(Mandatory = $true)]
        [string]$Resource,

        # Path to the file containing the object payload to upload.
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        # (Optional) The ID of an existing object. If provided with -Update, an update (PUT, or PATCH for patch-software-title-configurations) is performed.
        [string]$Id,

        # If provided (with $Id), this switch indicates that the object should be updated rather than created.
        [switch]$Update,

        # Optional parameters that default from resource mapping or the configuration hashtable.
        [string]$ApiVersion,
        [string]$BaseUrl,
        [string]$Token
    )

    $cfg = Get-JamfActiveConfig
    if (-not $PSBoundParameters.ContainsKey('BaseUrl')) {
        $BaseUrl = [string](Get-JamfConfigValue -Key 'BaseUrl' -Configuration $cfg)
    }
    if (-not $PSBoundParameters.ContainsKey('Token')) {
        $Token = [string](Get-JamfConfigValue -Key 'Token' -Configuration $cfg)
    }
    $resolvedApiVersion = if ($PSBoundParameters.ContainsKey('ApiVersion') -and -not [string]::IsNullOrWhiteSpace($ApiVersion)) {
        $ApiVersion
    } else {
        Get-JamfResourceApiVersion -Resource $Resource
    }

    # Read the payload from the file as UTF-8
    try {
        $resolvedFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $payload = [System.IO.File]::ReadAllText($resolvedFile, $utf8NoBom)
    } catch {
        throw "Failed to read file '$FilePath': $_"
    }

    # Determine if the payload is XML or JSON by checking its first non-whitespace character.
    $trimmedPayload = $payload.TrimStart()
    $isXML = $trimmedPayload.StartsWith("<")

    # Determine the API endpoint and HTTP method based on API version and update mode.
    if ($resolvedApiVersion -eq 'classic') {
        if ($Update -and $Id) {
            $endpoint = "$Resource/id/$Id"
            $method = "PUT"
        } else {
            $endpoint = "$Resource/id/0"
            $method = "POST"
        }
    } else {
        if ($Update -and $Id) {
            $endpoint = "$Resource/$Id"
            $method = if ($Resource -eq 'patch-software-title-configurations') { "PATCH" } else { "PUT" }
        } else {
            $endpoint = $Resource
            $method = "POST"
        }
    }

    if (-not $PSCmdlet.ShouldProcess("$method $endpoint ($resolvedApiVersion)", "Upload Jamf '$Resource' from '$FilePath'")) {
        return
    }

    try {
        # Computer prestages enforce optimistic locking via versionLock:
        # POST requires versionLock = 0; PUT requires the live versionLock from a fresh GET.
        if ($Resource -eq 'computer-prestages' -and -not $isXML) {
            $payloadObj = $payload | ConvertFrom-Json
            if (-not ($payloadObj -is [PSCustomObject])) {
                throw "Expected a JSON object payload for '$Resource'."
            }

            if ($Update -and $Id) {
                $prevCfgToken = if ($null -ne $cfg) { [string](Get-JamfConfigValue -Key 'Token' -Configuration $cfg) } else { $null }
                $livePrestage = Invoke-JamfApiCall -BaseUrl $BaseUrl -ApiVersion $resolvedApiVersion -Endpoint $endpoint -Method 'GET' -Token $Token
                if ($null -eq $livePrestage -or -not ($livePrestage -is [PSCustomObject])) {
                    throw "Failed to retrieve live '$Resource' object '$Id' to resolve current versionLock before update."
                }
                if ($null -ne $cfg) {
                    $updatedCfgToken = [string](Get-JamfConfigValue -Key 'Token' -Configuration $cfg)
                    if ($updatedCfgToken -ne $prevCfgToken -and -not [string]::IsNullOrWhiteSpace($updatedCfgToken)) {
                        $Token = $updatedCfgToken
                    }
                }
                Sync-JamfPrestageVersionLock -PayloadObject $payloadObj -LiveObject $livePrestage
            } else {
                Sync-JamfPrestageVersionLock -PayloadObject $payloadObj
            }

            $payload = $payloadObj | ConvertTo-Json -Depth 20
        }

        $params = @{
            BaseUrl    = $BaseUrl
            ApiVersion = $resolvedApiVersion
            Endpoint   = $endpoint
            Method     = $method
            Body       = $payload
            Token      = $Token
            XML        = $isXML
        }
        $response = Invoke-JamfApiCall @params
        Write-Verbose "Upload successful for '$FilePath' ($method $endpoint)."
        return $response
    } catch {
        throw "Error uploading Jamf object to resource '$Resource': $_"
    }
}

function Get-JamfBackupFile {
    <#
    .SYNOPSIS
        Finds restore candidate files from site/group subfolders and flat backup layouts, deduplicating by object ID.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$SourceDirectory,

        [string]$FilePattern = '*.xml'
    )

    $files = @(Get-ChildItem -LiteralPath $SourceDirectory -Filter $FilePattern -File -Recurse)
    $withoutId = @()
    $byId = @{}

    foreach ($file in $files) {
        if ($file.BaseName -notmatch '^(\d+)_') {
            $withoutId += $file
            continue
        }

        $id = $Matches[1]
        if (-not $byId.ContainsKey($id)) {
            $byId[$id] = $file
            continue
        }

        $current = $byId[$id]
        $fileDepth = @($file.FullName.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)).Count
        $currentDepth = @($current.FullName.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)).Count
        $isNewer = $file.LastWriteTimeUtc -gt $current.LastWriteTimeUtc
        $sameTimeAndDeeper = ($file.LastWriteTimeUtc -eq $current.LastWriteTimeUtc) -and ($fileDepth -gt $currentDepth)
        if ($isNewer -or $sameTimeAndDeeper) {
            $byId[$id] = $file
        }
    }

    return @(@($byId.Values) + $withoutId | Sort-Object -Property FullName)
}

function Import-JamfResource {
    <#
    .SYNOPSIS
        Uploads one or more backed-up Jamf Pro objects from a resource backup directory.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        # The Jamf resource type to upload (e.g., "policies", "scripts", "computer-prestages")
        [Parameter(Mandatory = $true)]
        [string]$Resource,

        # Directory containing the objects to upload. Matches Export-JamfResource, including a dated subfolder when enabled.
        [Parameter(Mandatory = $false)]
        [string]$SourceDirectory,

        # File pattern to match (defaults to *.json for v2/v3 resources and *.xml for Classic resources)
        [Parameter(Mandatory = $false)]
        [string]$FilePattern,

        # If specified, only upload objects with these IDs
        [Parameter(Mandatory = $false)]
        [string[]]$Ids,

        # Whether to update existing objects
        [Parameter(Mandatory = $false)]
        [switch]$Update
    )

    if ([string]::IsNullOrWhiteSpace($SourceDirectory)) {
        $SourceDirectory = Join-Path -Path (Get-JamfDataFolder) -ChildPath $Resource
    }

    if ([string]::IsNullOrWhiteSpace($FilePattern)) {
        $apiVersion = Get-JamfResourceApiVersion -Resource $Resource
        $FilePattern = if ($apiVersion -in @('v2', 'v3')) { '*.json' } else { '*.xml' }
    }

    if (-not (Test-Path -LiteralPath $SourceDirectory)) {
        Write-Error "Source directory not found: $SourceDirectory"
        return
    }

    # Include site and group subfolders. Flat files from older backups are still included.
    $files = Get-JamfBackupFile -SourceDirectory $SourceDirectory -FilePattern $FilePattern

    foreach ($file in $files) {
        # Extract ID from filename (assumes format: "ID_Name.xml" or "ID_Name.json")
        $idMatch = $file.BaseName -match '^(\d+)_'
        $id = if ($idMatch) { $Matches[1] } else { $null }

        # Skip if filtering by IDs and this one isn't in the list
        if ($Ids -and $id -notin $Ids) {
            continue
        }

        Write-Host "Processing $($file.Name)..." -ForegroundColor Cyan

        try {
            $params = @{
                Resource = $Resource
                FilePath = $file.FullName
            }

            if ($Update -and $id) {
                $params['Id'] = $id
                $params['Update'] = $true
            }

            if ($PSCmdlet.ShouldProcess($file.FullName, "Upload Jamf '$Resource'")) {
                Import-JamfObject @params -Confirm:$false
                Write-Host "Successfully uploaded $($file.Name)" -ForegroundColor Green
            }
        } catch {
            Write-Error "Failed to upload $($file.Name): $_"
        }
    }
}

function Invoke-GitPush {
    <#
    .SYNOPSIS
        Safely commits and pushes only the Jamf backup directory after verifying no local secret/config files are modified or staged.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [string]$BackupPath,
        [string]$Remote = 'origin',
        [string]$Branch = 'main',
        [string]$CommitMessage = "Manual-Commit on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    )

    if ([string]::IsNullOrWhiteSpace($BackupPath)) {
        $BackupPath = Get-JamfDataFolder
    }

    if (-not (Test-Path -LiteralPath $BackupPath)) {
        throw "Backup directory not found: $BackupPath"
    }

    $sensitivePattern = '(^|[\\/])(config\.ps1|config\.local\.ps1|.*\.secrets\.ps1|\.env(\..+)?)$'

    # Abort if sensitive config/secret files are modified in working tree or already staged
    $statusLines = @(git status --porcelain '--' config.ps1 config.local.ps1 .env 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to inspect git status: $($statusLines -join [Environment]::NewLine)"
    }
    $dirtySensitive = @($statusLines | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($dirtySensitive.Count -gt 0) {
        throw "Aborting git push: sensitive configuration file(s) have local modifications or are staged:`n$($dirtySensitive -join [Environment]::NewLine)`nRevert or unstage these files before pushing backups."
    }

    $preStaged = @(git diff --cached --name-only 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to inspect staged files: $($preStaged -join [Environment]::NewLine)"
    }
    $stagedSensitive = @($preStaged | Where-Object { $_ -match $sensitivePattern })
    if ($stagedSensitive.Count -gt 0) {
        throw "Aborting git push: sensitive file(s) are staged for commit: $($stagedSensitive -join ', ')"
    }

    if (-not $PSCmdlet.ShouldProcess("$Remote/$Branch", "Stage, commit, and push backup path '$BackupPath'")) {
        return
    }

    # Stage ONLY the backup directory (never 'git add .')
    $addOutput = @(git add '--' $BackupPath 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to stage backup path '$BackupPath': $($addOutput -join [Environment]::NewLine)"
    }

    # Re-verify staged files under BackupPath contain no sensitive config files
    $postStaged = @(git diff --cached --name-only '--' $BackupPath 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to verify staged files: $($postStaged -join [Environment]::NewLine)"
    }
    $postStaged = @($postStaged | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $postSensitive = @($postStaged | Where-Object { $_ -match $sensitivePattern })
    if ($postSensitive.Count -gt 0) {
        throw "Aborting git push: sensitive file(s) detected in staged changes: $($postSensitive -join ', ')"
    }

    if ($postStaged.Count -eq 0) {
        Write-Host "No backup changes to commit in '$BackupPath'." -ForegroundColor Yellow
        return
    }

    $commitOutput = @(git commit --only -m $CommitMessage '--' $BackupPath 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "git commit failed: $($commitOutput -join [Environment]::NewLine)"
    }

    $pushOutput = @(git push $Remote $Branch 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "git push $Remote $Branch failed: $($pushOutput -join [Environment]::NewLine)"
    }

    Write-Host "Backup changes pushed to $Remote/$Branch." -ForegroundColor Green
}

# Backward-compatible aliases for legacy function names
Set-Alias -Name 'Ensure-DirectoryExists' -Value 'Initialize-JamfDirectory'
Set-Alias -Name 'Download-JamfObject' -Value 'Export-JamfObject'
Set-Alias -Name 'Download-JamfObjects' -Value 'Export-JamfResource'
Set-Alias -Name 'Get-JamfObjectIds' -Value 'Get-JamfObjectId'
Set-Alias -Name 'Invalidate-JamfToken' -Value 'Revoke-JamfToken'
Set-Alias -Name 'Upload-JamfObject' -Value 'Import-JamfObject'
Set-Alias -Name 'Upload-JamfObjects' -Value 'Import-JamfResource'