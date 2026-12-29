BeforeAll {
    $script:RepoRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:FunctionsPath = Join-Path -Path $script:RepoRoot -ChildPath 'JamfBackupRestoreFunctions.ps1'
    . $script:FunctionsPath

    function script:New-MockHttpError {
        param (
            [int]$StatusCode,
            [hashtable]$Headers = @{},
            [string]$Message = "HTTP $StatusCode"
        )
        $responseObj = [PSCustomObject]@{
            StatusCode = $StatusCode
            Headers    = $Headers
        }
        $ex = [System.Exception]::new($Message)
        $ex | Add-Member -NotePropertyName 'Response' -NotePropertyValue $responseObj -Force
        return $ex
    }
}

Describe 'Backward-compatible aliases and URL construction' {
    It 'exports backward-compatible aliases for renamed functions' {
        (Get-Alias -Name 'Ensure-DirectoryExists').ReferencedCommand.Name | Should -Be 'Initialize-JamfDirectory'
        (Get-Alias -Name 'Download-JamfObject').ReferencedCommand.Name | Should -Be 'Export-JamfObject'
        (Get-Alias -Name 'Download-JamfObjects').ReferencedCommand.Name | Should -Be 'Export-JamfResource'
        (Get-Alias -Name 'Get-JamfObjectIds').ReferencedCommand.Name | Should -Be 'Get-JamfObjectId'
        (Get-Alias -Name 'Invalidate-JamfToken').ReferencedCommand.Name | Should -Be 'Revoke-JamfToken'
        (Get-Alias -Name 'Upload-JamfObject').ReferencedCommand.Name | Should -Be 'Import-JamfObject'
        (Get-Alias -Name 'Upload-JamfObjects').ReferencedCommand.Name | Should -Be 'Import-JamfResource'
    }

    It 'builds URLs for v1, v2, v3, and classic without duplicate slashes' {
        Get-JamfApiUrl -BaseUrl 'https://jamf.example.com/' -ApiVersion 'v1' -Endpoint '/api-roles' | Should -Be 'https://jamf.example.com/api/v1/api-roles'
        Get-JamfApiUrl -BaseUrl 'https://jamf.example.com' -ApiVersion 'v2' -Endpoint 'patch-software-title-configurations' | Should -Be 'https://jamf.example.com/api/v2/patch-software-title-configurations'
        Get-JamfApiUrl -BaseUrl 'https://jamf.example.com' -ApiVersion 'v3' -Endpoint 'computer-prestages' | Should -Be 'https://jamf.example.com/api/v3/computer-prestages'
        Get-JamfApiUrl -BaseUrl 'https://jamf.example.com' -ApiVersion 'classic' -Endpoint 'policies/id/1' | Should -Be 'https://jamf.example.com/JSSResource/policies/id/1'
    }

    It 'includes v3 in Invalid ApiVersion error message' {
        { Get-JamfApiUrl -BaseUrl 'https://jamf.example.com' -ApiVersion 'v9' -Endpoint 'policies' } |
            Should -Throw "*'v1', 'v2', 'v3', or 'classic'*"
    }
}

Describe 'Get-JamfToken' {
    BeforeEach {
        $script:Config = @{
            BaseUrl      = 'https://jamf.example.com'
            ClientId     = 'client+id&special=1'
            ClientSecret = 'sec/ret+value&more=2%'
            Token        = $null
        }
    }

    It 'accepts -Config parameter and URL-encodes OAuth client credentials' {
        $script:capturedBody = $null
        $script:capturedUri = $null
        Mock Invoke-WebRequest {
            $script:capturedBody = $Body
            $script:capturedUri = $Uri
            return [PSCustomObject]@{
                Content = '{"access_token":"oauth-tok-123","expires_in":1200}'
            }
        }

        $tok = Get-JamfToken -Config $script:Config
        $tok | Should -Be 'oauth-tok-123'
        $script:capturedUri | Should -Be 'https://jamf.example.com/api/oauth/token'
        $script:capturedBody | Should -Be "client_id=$([Uri]::EscapeDataString('client+id&special=1'))&client_secret=$([Uri]::EscapeDataString('sec/ret+value&more=2%'))&grant_type=client_credentials"
        $script:Config['AuthType'] | Should -Be 'OAuth'
        $script:Config['TokenExpiresAt'] | Should -BeOfType [datetime]
    }

    It 'throws on HTTP 401 instead of returning null' {
        Mock Invoke-WebRequest {
            throw (New-MockHttpError -StatusCode 401 -Message 'Unauthorized')
        }

        { Get-JamfToken -Config $script:Config } | Should -Throw '*HTTP 401*'
    }

    It 'does not throw under StrictMode when no Config variable is defined' {
        $savedConfig = $script:Config
        Remove-Variable -Name 'Config' -Scope Script -ErrorAction SilentlyContinue
        try {
            Set-StrictMode -Version Latest
            Get-JamfActiveConfig | Should -BeNullOrEmpty

            Mock Invoke-WebRequest {
                return [PSCustomObject]@{
                    Content = '{"access_token":"strict-tok","expires_in":600}'
                }
            }

            $tok = Get-JamfToken -BaseUrl 'https://jamf.example.com' -ClientId 'cid' -ClientSecret 'csec'
            $tok | Should -Be 'strict-tok'
        } finally {
            Set-StrictMode -Off
            $script:Config = $savedConfig
        }
    }

    It 'preserves Credential from active Config during -BaseUrl token renewal' {
        $sec = [System.Security.SecureString]::new()
        foreach ($ch in 'cred-pass'.ToCharArray()) { $sec.AppendChar($ch) }
        $sec.MakeReadOnly()
        $cred = [PSCredential]::new('cred-user', $sec)

        $script:Config = @{
            BaseUrl    = 'https://jamf.example.com'
            Credential = $cred
            Token      = $null
        }

        $script:capturedAuthHeader = $null
        $script:capturedUri = $null
        Mock Invoke-WebRequest {
            $script:capturedAuthHeader = $Headers['Authorization']
            $script:capturedUri = $Uri
            return [PSCustomObject]@{
                Content = '{"token":"cred-renewed-tok","expires":"2099-01-01T00:00:00Z"}'
            }
        }

        $tok = Get-JamfToken -BaseUrl $script:Config.BaseUrl
        $tok | Should -Be 'cred-renewed-tok'
        $script:capturedUri | Should -Be 'https://jamf.example.com/api/v1/auth/token'
        $expectedBasic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('cred-user:cred-pass'))
        $script:capturedAuthHeader | Should -Be "Basic $expectedBasic"
    }
}

Describe 'Test-AndRenewAPIToken' {
    It 'skips network calls when token expiry is still outside the refresh buffer' {
        $script:Config = @{
            BaseUrl        = 'https://jamf.example.com'
            ClientId       = 'my-client'
            ClientSecret   = 'my-secret'
            AuthType       = 'OAuth'
            Token          = 'valid-oauth-token'
            TokenExpiresAt = [datetime]::UtcNow.AddMinutes(15)
        }

        Mock Invoke-JamfApiCall { throw 'Should not call Invoke-JamfApiCall' }
        Mock Get-JamfToken { throw 'Should not mint new token' }

        Test-AndRenewAPIToken
        Should -Invoke Invoke-JamfApiCall -Times 0
        Should -Invoke Get-JamfToken -Times 0
        $script:Config.Token | Should -Be 'valid-oauth-token'
    }

    It 'renews expiring OAuth tokens via Get-JamfToken and never calls auth/keep-alive' {
        $script:Config = @{
            BaseUrl        = 'https://jamf.example.com'
            ClientId       = 'my-client'
            ClientSecret   = 'my-secret'
            AuthType       = 'OAuth'
            Token          = 'expiring-oauth-token'
            TokenExpiresAt = [datetime]::UtcNow.AddSeconds(10)
        }

        Mock Invoke-JamfApiCall { throw 'OAuth must not call auth/keep-alive' }
        Mock Get-JamfToken { return 'fresh-oauth-token' }

        Test-AndRenewAPIToken
        Should -Invoke Invoke-JamfApiCall -Times 0
        Should -Invoke Get-JamfToken -Times 1
        $script:Config.Token | Should -Be 'fresh-oauth-token'
    }

    It 'renews expiring Basic auth tokens via auth/keep-alive' {
        $script:Config = @{
            BaseUrl        = 'https://jamf.example.com'
            Username       = 'admin'
            Password       = 'secret'
            AuthType       = 'Basic'
            Token          = 'old-basic-token'
            TokenExpiresAt = [datetime]::UtcNow.AddSeconds(10)
        }

        Mock Invoke-JamfApiCall {
            return [PSCustomObject]@{
                token   = 'renewed-basic-token'
                expires = [datetime]::UtcNow.AddMinutes(30).ToString('o')
            }
        }

        Test-AndRenewAPIToken
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter { $Endpoint -eq 'auth/keep-alive' -and $SkipTokenRefresh }
        $script:Config.Token | Should -Be 'renewed-basic-token'
    }
}

Describe 'Invoke-JamfApiCall' {
    BeforeEach {
        $script:Config = @{
            BaseUrl    = 'https://jamf.example.com'
            ApiVersion = 'classic'
            Token      = 'expired-token'
        }
    }

    It 'interpolates renewed token properly in Authorization header after HTTP 401' {
        $script:seenAuthHeaders = @()
        $script:callCount = 0

        Mock Get-JamfToken { return 'renewed-secret-token' }
        Mock Invoke-WebRequest {
            $script:callCount++
            $script:seenAuthHeaders += $Headers['Authorization']
            if ($script:callCount -eq 1) {
                throw (New-MockHttpError -StatusCode 401 -Message 'Token expired')
            }
            return [PSCustomObject]@{ Content = '{"ok":true}' }
        }

        $result = Invoke-JamfApiCall -Endpoint 'policies'
        $result.ok | Should -BeTrue
        $script:seenAuthHeaders.Count | Should -Be 2
        $script:seenAuthHeaders[0] | Should -Be 'Bearer expired-token'
        $script:seenAuthHeaders[1] | Should -Be 'Bearer renewed-secret-token'
        $script:seenAuthHeaders[1] | Should -Not -Match 'Hashtable'
        $script:Config.Token | Should -Be 'renewed-secret-token'
    }

    It 'retries on HTTP 429 honoring Retry-After and succeeds' {
        $script:attemptCount = 0
        $script:sleptSeconds = @()

        Mock Invoke-JamfRetryDelay {
            $script:sleptSeconds += $Seconds
        }
        Mock Invoke-WebRequest {
            $script:attemptCount++
            if ($script:attemptCount -eq 1) {
                throw (New-MockHttpError -StatusCode 429 -Headers @{ 'Retry-After' = '3' } -Message 'Too Many Requests')
            }
            return [PSCustomObject]@{ Content = '{"retried":true}' }
        }

        $result = Invoke-JamfApiCall -Endpoint 'policies' -WarningAction SilentlyContinue
        $result.retried | Should -BeTrue
        $script:attemptCount | Should -Be 2
        $script:sleptSeconds | Should -Be @(3)
    }

    It 'retries on HTTP 503 with exponential backoff and succeeds' {
        $script:attemptCount = 0
        $script:sleptSeconds = @()

        Mock Invoke-JamfRetryDelay {
            $script:sleptSeconds += $Seconds
        }
        Mock Invoke-WebRequest {
            $script:attemptCount++
            if ($script:attemptCount -le 2) {
                throw (New-MockHttpError -StatusCode 503 -Message 'Service Unavailable')
            }
            return [PSCustomObject]@{ Content = '{"recovered":true}' }
        }

        $result = Invoke-JamfApiCall -Endpoint 'policies' -BaseRetryDelaySeconds 1 -WarningAction SilentlyContinue
        $result.recovered | Should -BeTrue
        $script:attemptCount | Should -Be 3
        $script:sleptSeconds | Should -Be @(1, 2)
    }

    It 'does not retry POST requests on HTTP 500/502/503/504 to avoid duplicating objects' {
        $script:attemptCount = 0
        Mock Invoke-JamfRetryDelay { throw 'Should not retry POST on 5xx' }
        Mock Invoke-WebRequest {
            $script:attemptCount++
            throw (New-MockHttpError -StatusCode 502 -Message 'Bad Gateway')
        }

        { Invoke-JamfApiCall -Endpoint 'policies/id/0' -Method 'POST' -Body '<policy/>' -XML } | Should -Throw '*HTTP 502*'
        $script:attemptCount | Should -Be 1
    }

    It 'still retries POST requests on HTTP 429 rate-limiting' {
        $script:attemptCount = 0
        Mock Invoke-JamfRetryDelay {}
        Mock Invoke-WebRequest {
            $script:attemptCount++
            if ($script:attemptCount -eq 1) {
                throw (New-MockHttpError -StatusCode 429 -Headers @{ 'Retry-After' = '1' } -Message 'Too Many Requests')
            }
            return [PSCustomObject]@{ Content = '{"created":true}' }
        }

        $result = Invoke-JamfApiCall -Endpoint 'computer-prestages' -Method 'POST' -Body '{}' -ApiVersion 'v3' -WarningAction SilentlyContinue
        $result.created | Should -BeTrue
        $script:attemptCount | Should -Be 2
    }

    It 'renews token on HTTP 401 when Config authenticates only with Credential' {
        $sec = [System.Security.SecureString]::new()
        foreach ($ch in 'cred-pass'.ToCharArray()) { $sec.AppendChar($ch) }
        $sec.MakeReadOnly()
        $cred = [PSCredential]::new('cred-user', $sec)

        $script:Config = @{
            BaseUrl    = 'https://jamf.example.com'
            ApiVersion = 'classic'
            Credential = $cred
            Token      = 'expired-cred-token'
        }

        $script:apiCalls = 0
        Mock Invoke-WebRequest {
            if ($Uri -like '*/api/v1/auth/token') {
                return [PSCustomObject]@{
                    Content = '{"token":"fresh-cred-token","expires":"2099-01-01T00:00:00Z"}'
                }
            }
            $script:apiCalls++
            if ($script:apiCalls -eq 1) {
                throw (New-MockHttpError -StatusCode 401 -Message 'Expired')
            }
            return [PSCustomObject]@{ Content = '{"ok":true}' }
        }

        $res = Invoke-JamfApiCall -Endpoint 'policies'
        $res.ok | Should -BeTrue
        $script:apiCalls | Should -Be 2
        $script:Config.Token | Should -Be 'fresh-cred-token'
    }
}

Describe 'Format-XML' {
    It 'preserves UTF-8 non-ASCII characters and strips only invalid XML 1.0 control chars' {
        $xmlFile = Join-Path -Path $TestDrive -ChildPath 'unicode.xml'
        $rocket = [char]::ConvertFromUtf32(0x1F680)
        $rawXml = "<policy><general><name>Caf$([char]0x00E9) M$([char]0x00FC)nchen $([char]0x65E5)$([char]0x672C)$([char]0x8A9E) $rocket$([char]0x0001)$([char]0x000B)</name></general></policy>"
        Write-JamfUtf8File -Path $xmlFile -Content $rawXml

        Format-XML -FilePath $xmlFile

        $formatted = [System.IO.File]::ReadAllText($xmlFile, [System.Text.UTF8Encoding]::new($false))
        $formatted | Should -Match "Caf$([char]0x00E9)"
        $formatted | Should -Match "M$([char]0x00FC)nchen"
        $formatted | Should -Match "$([char]0x65E5)$([char]0x672C)$([char]0x8A9E)"
        $formatted | Should -Match $rocket
        $formatted | Should -Not -Match "[\x01\x0B]"
        # Verify valid XML
        { [xml]$formatted } | Should -Not -Throw
    }

    It 'does not truncate file or leak file handle on invalid XML' {
        $badFile = Join-Path -Path $TestDrive -ChildPath 'invalid.xml'
        Write-JamfUtf8File -Path $badFile -Content '<broken><unclosed>'

        Format-XML -FilePath $badFile -ErrorAction SilentlyContinue

        # File remains intact and removable (handle was not leaked)
        [System.IO.File]::ReadAllText($badFile) | Should -Be '<broken><unclosed>'
        { Remove-Item -LiteralPath $badFile -Force } | Should -Not -Throw
    }
}

Describe 'Get-JamfObjectId pagination and explicit property selection' {
    It 'paginates v3 computer-prestages across multiple pages' {
        Mock Invoke-JamfApiCall {
            if ($Endpoint -match 'page=0') {
                return [PSCustomObject]@{
                    totalCount = 3
                    results    = @(
                        [PSCustomObject]@{ id = '10' },
                        [PSCustomObject]@{ id = '11' }
                    )
                }
            }
            if ($Endpoint -match 'page=1') {
                return [PSCustomObject]@{
                    totalCount = 3
                    results    = @(
                        [PSCustomObject]@{ id = '12' }
                    )
                }
            }
            throw "Unexpected endpoint: $Endpoint"
        }

        $ids = Get-JamfObjectId -Resource 'computer-prestages' -PageSize 2
        $ids | Should -Be @('10', '11', '12')
    }

    It 'uses explicit collection property lookup instead of alphabetical Get-Member' {
        Mock Invoke-JamfApiCall {
            return [PSCustomObject]@{
                aaa_metadata = 'should-be-ignored'
                policies     = @(
                    [PSCustomObject]@{ id = 1; name = 'A' },
                    [PSCustomObject]@{ id = 2; name = 'B' }
                )
            }
        }

        $ids = Get-JamfObjectId -Resource 'policies'
        $ids | Should -Be @(1, 2)
    }

    It 'supports v2 patch-software-title-configurations direct array responses' {
        Mock Invoke-JamfApiCall {
            return @(
                [PSCustomObject]@{ id = '100'; displayName = 'Chrome' },
                [PSCustomObject]@{ id = '101'; displayName = 'Firefox' }
            )
        }

        $ids = Get-JamfObjectId -Resource 'patch-software-title-configurations'
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter { $ApiVersion -eq 'v2' }
        $ids | Should -Be @('100', '101')
    }
}

Describe 'Backup and restore consistency (.xml, .plist, .json, .sh)' {
    BeforeEach {
        $script:BackupRoot = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
        $script:Config = @{
            BaseUrl           = 'https://jamf.example.com'
            ApiVersion        = 'classic'
            Token             = 'test-token'
            AuthType          = 'OAuth'
            TokenExpiresAt    = [datetime]::UtcNow.AddMinutes(20)
            DataFolder        = $script:BackupRoot
            UseDatedSubfolder = $false
            DefaultSiteName   = 'GLOB'
        }
    }

    It 'uses non-greedy XPath so nested category/site names do not override object name' {
        $policyXml = @'
<policy>
  <general>
    <id>42</id>
    <category><id>1</id><name>Browsers</name></category>
    <site><id>2</id><name>East</name></site>
    <name>Install Chrome</name>
  </general>
</policy>
'@
        Mock Invoke-JamfApiCall { return $policyXml }

        $obj = Get-JamfObject -Id '42' -Resource 'policies'
        $obj.name | Should -Be 'Install Chrome'
        $obj.xml | Should -Be $policyXml
    }

    It 'defaults DownloadDirectory for single-object Download-JamfObject and saves .xml for Classic objects' {
        $policyXml = '<policy><general><id>3</id><name>Install Chrome</name><site><name>None</name></site></general></policy>'
        Mock Test-JamfInstanceHasSite { return $false }
        Mock Invoke-JamfApiCall { return $policyXml }

        Download-JamfObject -Id '3' -Resource 'policies'

        $expectedXml = Join-Path -Path $script:BackupRoot -ChildPath 'policies/3_Install_Chrome.xml'
        Test-Path -LiteralPath $expectedXml | Should -BeTrue
        $found = Get-JamfBackupFile -SourceDirectory (Join-Path $script:BackupRoot 'policies')
        $found.Count | Should -Be 1
        $found[0].Name | Should -Be '3_Install_Chrome.xml'
    }

    It 'saves config profile full XML as .xml and inner payload as .plist so Upload-JamfObjects restores only .xml' {
        $profileXml = @'
<os_x_configuration_profile>
  <general>
    <id>9</id>
    <name>Browser Profile</name>
    <site><name>None</name></site>
    <payloads>&lt;plist version="1.0"&gt;&lt;dict&gt;&lt;key&gt;PayloadType&lt;/key&gt;&lt;string&gt;Configuration&lt;/string&gt;&lt;/dict&gt;&lt;/plist&gt;</payloads>
  </general>
</os_x_configuration_profile>
'@
        Mock Test-JamfInstanceHasSite { return $false }
        Mock Invoke-JamfApiCall {
            if ($Method -eq 'GET') { return $profileXml }
            return '<os_x_configuration_profile><id>9</id></os_x_configuration_profile>'
        }

        Export-JamfObject -Id '9' -Resource 'osxconfigurationprofiles'

        $profileDir = Join-Path -Path $script:BackupRoot -ChildPath 'osxconfigurationprofiles'
        Test-Path -LiteralPath (Join-Path $profileDir '9_Browser_Profile.xml') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $profileDir '9_Browser_Profile.plist') | Should -BeTrue

        $script:uploadedFiles = @()
        Mock Import-JamfObject {
            $script:uploadedFiles += $FilePath
            return 'ok'
        }

        Upload-JamfObjects -Resource 'osxconfigurationprofiles' -Update -Confirm:$false
        $script:uploadedFiles.Count | Should -Be 1
        $script:uploadedFiles[0] | Should -Match '9_Browser_Profile\.xml$'
    }

    It 'deduplicates .sh before sanitization and writes UTF-8 without BOM for scripts' {
        $scriptXml = @'
<script>
  <id>5</id>
  <name>deploy_app.sh</name>
  <script_contents>#!/bin/bash
echo "hello"
</script_contents>
</script>
'@
        Mock Invoke-JamfApiCall { return $scriptXml }

        Export-JamfObject -Id '5' -Resource 'scripts'

        $scriptsDir = Join-Path -Path $script:BackupRoot -ChildPath 'scripts'
        $shPath = Join-Path -Path $scriptsDir -ChildPath '5_deploy_app.sh'
        $badShPath = Join-Path -Path $scriptsDir -ChildPath '5_deploy_app_sh.sh'

        Test-Path -LiteralPath $shPath | Should -BeTrue
        Test-Path -LiteralPath $badShPath | Should -BeFalse

        # Verify NO UTF-8 BOM (EF BB BF)
        $bytes = [System.IO.File]::ReadAllBytes($shPath)
        $bytes.Length | Should -BeGreaterThan 3
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
        [System.Text.Encoding]::UTF8.GetString($bytes) | Should -Match '^#!/bin/bash'
    }

    It 'uses v2 API consistently for patch-software-title-configurations in Get-JamfObject' {
        Mock Invoke-JamfApiCall {
            return [PSCustomObject]@{
                id          = '77'
                displayName = 'Google Chrome Patch'
            }
        }

        $obj = Get-JamfObject -Id '77' -Resource 'patch-software-title-configurations'
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter {
            $ApiVersion -eq 'v2' -and $Endpoint -eq 'patch-software-title-configurations/77' -and -not $XML
        }
        $obj.name | Should -Be 'Google Chrome Patch'
    }

    It 'exports a single multi-character string ID once without iterating characters' {
        $script:exportedIds = @()
        Mock Test-AndRenewAPIToken {}
        Mock Get-JamfObjectId { return '123' }
        Mock Export-JamfObject {
            $script:exportedIds += $Id
        }

        Export-JamfResource -Resource 'computer-prestages'

        $script:exportedIds.Count | Should -Be 1
        $script:exportedIds[0] | Should -Be '123'
    }

    It 'uses PATCH for v2 patch-software-title-configurations updates in Import-JamfObject' {
        $patchDir = Join-Path -Path $script:BackupRoot -ChildPath 'patch-software-title-configurations'
        Initialize-JamfDirectory -DirectoryPath $patchDir
        $jsonPath = Join-Path -Path $patchDir -ChildPath '77_Google_Chrome.json'
        Write-JamfUtf8File -Path $jsonPath -Content '{"id":"77","displayName":"Google Chrome Patch"}'

        Mock Invoke-JamfApiCall {
            return [PSCustomObject]@{ id = '77'; displayName = 'Google Chrome Patch' }
        }

        $result = Import-JamfObject -Resource 'patch-software-title-configurations' -FilePath $jsonPath -Id '77' -Update -Confirm:$false
        $result.id | Should -Be '77'
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter {
            $ApiVersion -eq 'v2' -and $Endpoint -eq 'patch-software-title-configurations/77' -and $Method -eq 'PATCH' -and -not $XML
        }
    }

    It 'handles v3 JSON computer-prestages in Import-JamfObject with live versionLock on update, respects -WhatIf, and emits no stray stdout' {
        $prestageDir = Join-Path -Path $script:BackupRoot -ChildPath 'computer-prestages'
        Initialize-JamfDirectory -DirectoryPath $prestageDir
        $jsonPath = Join-Path -Path $prestageDir -ChildPath '12_Corp_Prestage.json'
        Write-JamfUtf8File -Path $jsonPath -Content '{"id":"12","displayName":"Corp Prestage","versionLock":3,"skipSetupItems":{"Biometric":true},"locationInformation":{"id":"-1","versionLock":1}}'

        $script:capturedPutBody = $null
        Mock Invoke-JamfApiCall {
            if ($Method -eq 'GET') {
                return [PSCustomObject]@{
                    id                  = '12'
                    versionLock         = 9
                    skipSetupItems      = [PSCustomObject]@{ Biometric = $false }
                    locationInformation = [PSCustomObject]@{ id = '-1'; versionLock = 5 }
                }
            }
            $script:capturedPutBody = $Body
            return [PSCustomObject]@{ id = '12'; status = 'updated' }
        }

        # -WhatIf must make zero API calls (not even the live GET)
        $whatIfResult = Import-JamfObject -Resource 'computer-prestages' -FilePath $jsonPath -Id '12' -Update -WhatIf
        $whatIfResult | Should -BeNullOrEmpty
        Should -Invoke Invoke-JamfApiCall -Times 0

        # Real update fetches live versionLock via GET then sends PUT with live locks and no stray stdout
        $result = @(Import-JamfObject -Resource 'computer-prestages' -FilePath $jsonPath -Id '12' -Update -Confirm:$false)
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter {
            $ApiVersion -eq 'v3' -and $Endpoint -eq 'computer-prestages/12' -and $Method -eq 'GET'
        }
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter {
            $ApiVersion -eq 'v3' -and $Endpoint -eq 'computer-prestages/12' -and $Method -eq 'PUT' -and -not $XML
        }
        $sent = $script:capturedPutBody | ConvertFrom-Json
        $sent.versionLock | Should -Be 9
        $sent.locationInformation.versionLock | Should -Be 5
        $sent.skipSetupItems.PSObject.Properties['versionLock'] | Should -BeNullOrEmpty
        $result.Count | Should -Be 1
        $result[0].status | Should -Be 'updated'
    }

    It 'resets computer-prestages versionLock to 0 on create (POST)' {
        $prestageDir = Join-Path -Path $script:BackupRoot -ChildPath 'computer-prestages'
        Initialize-JamfDirectory -DirectoryPath $prestageDir
        $jsonPath = Join-Path -Path $prestageDir -ChildPath '12_Corp_Prestage.json'
        Write-JamfUtf8File -Path $jsonPath -Content '{"id":"12","displayName":"Corp Prestage","versionLock":7,"skipSetupItems":{"Biometric":true},"locationInformation":{"id":"-1","versionLock":4},"accountSettings":{"id":"-1","versionLock":2}}'

        $script:capturedPostBody = $null
        Mock Invoke-JamfApiCall {
            $script:capturedPostBody = $Body
            return [PSCustomObject]@{ id = '99' }
        }

        $result = Import-JamfObject -Resource 'computer-prestages' -FilePath $jsonPath -Confirm:$false
        $result.id | Should -Be '99'
        Should -Invoke Invoke-JamfApiCall -Times 0 -ParameterFilter { $Method -eq 'GET' }
        Should -Invoke Invoke-JamfApiCall -Times 1 -ParameterFilter {
            $ApiVersion -eq 'v3' -and $Endpoint -eq 'computer-prestages' -and $Method -eq 'POST' -and -not $XML
        }

        $sent = $script:capturedPostBody | ConvertFrom-Json
        $sent.versionLock | Should -Be 0
        $sent.locationInformation.versionLock | Should -Be 0
        $sent.accountSettings.versionLock | Should -Be 0
        $sent.skipSetupItems.PSObject.Properties['versionLock'] | Should -BeNullOrEmpty
    }
}

Describe 'Invoke-GitPush safety' {
    BeforeEach {
        $script:TempRepo = Join-Path -Path $TestDrive -ChildPath ("gitrepo_" + [guid]::NewGuid().ToString('N'))
        New-Item -Path $script:TempRepo -ItemType Directory -Force | Out-Null
        Push-Location -LiteralPath $script:TempRepo
        git init -q -b main
        git config user.email 'test@example.com'
        git config user.name 'Test User'
        Write-JamfUtf8File -Path (Join-Path $script:TempRepo 'config.ps1') -Content '$script:Config = @{ BaseUrl = "https://example.jamfcloud.com" }'
        git add config.ps1
        git commit -q -m 'Initial commit'
    }

    AfterEach {
        Pop-Location
    }

    It 'aborts if config.ps1 is modified in the working tree' {
        $backupDir = Join-Path -Path $script:TempRepo -ChildPath 'JAMF_Backup'
        New-Item -Path $backupDir -ItemType Directory -Force | Out-Null
        Write-JamfUtf8File -Path (Join-Path $backupDir '1_Policy.xml') -Content '<policy/>'

        # Modify config.ps1 with a real secret
        Write-JamfUtf8File -Path (Join-Path $script:TempRepo 'config.ps1') -Content '$script:Config = @{ Password = "REAL_SECRET" }'

        { Invoke-GitPush -BackupPath $backupDir -Confirm:$false } | Should -Throw '*sensitive configuration file*'
    }

    It 'stages only BackupPath and does not stage unrelated files when using -WhatIf' {
        $backupDir = Join-Path -Path $script:TempRepo -ChildPath 'JAMF_Backup'
        New-Item -Path $backupDir -ItemType Directory -Force | Out-Null
        Write-JamfUtf8File -Path (Join-Path $backupDir '1_Policy.xml') -Content '<policy/>'
        Write-JamfUtf8File -Path (Join-Path $script:TempRepo 'unrelated.txt') -Content 'do not stage'

        Invoke-GitPush -BackupPath $backupDir -WhatIf

        $staged = @(git diff --cached --name-only)
        $staged.Count | Should -Be 0
    }

    It 'commits and pushes only BackupPath while leaving unrelated untracked and pre-staged files out of the commit' {
        $bareRemote = Join-Path -Path $TestDrive -ChildPath ("remote_" + [guid]::NewGuid().ToString('N') + '.git')
        git init -q --bare $bareRemote
        git remote add origin $bareRemote
        git push -q -u origin main

        $backupDir = Join-Path -Path $script:TempRepo -ChildPath 'JAMF_Backup'
        New-Item -Path $backupDir -ItemType Directory -Force | Out-Null
        Write-JamfUtf8File -Path (Join-Path $backupDir '1_Policy.xml') -Content '<policy/>'
        Write-JamfUtf8File -Path (Join-Path $script:TempRepo 'unrelated.txt') -Content 'must remain untracked'
        Write-JamfUtf8File -Path (Join-Path $script:TempRepo 'staged_unrelated.txt') -Content 'must stay staged and uncommitted'
        git add staged_unrelated.txt

        Invoke-GitPush -BackupPath $backupDir -Confirm:$false

        $committedFiles = @(git show --pretty='' --name-only HEAD)
        $committedFiles | Should -Contain 'JAMF_Backup/1_Policy.xml'
        $committedFiles | Should -Not -Contain 'unrelated.txt'
        $committedFiles | Should -Not -Contain 'staged_unrelated.txt'
        $committedFiles | Should -Not -Contain 'config.ps1'

        $stillStaged = @(git diff --cached --name-only)
        $stillStaged | Should -Contain 'staged_unrelated.txt'

        # Re-running with no changes in BackupPath must not commit the unrelated staged file
        $headBefore = git rev-parse HEAD
        Invoke-GitPush -BackupPath $backupDir -Confirm:$false
        (git rev-parse HEAD) | Should -Be $headBefore
    }
}

Describe 'Revoke-JamfToken and repository script syntax' {
    It 'does not mint a new token when revoking an already-expired token' {
        $script:Config = @{
            BaseUrl = 'https://jamf.example.com'
            Token   = 'stale-token'
        }

        Mock Get-JamfToken { throw 'Should not mint a new token during revoke' }
        Mock Invoke-WebRequest {
            throw (New-MockHttpError -StatusCode 401 -Message 'Token already expired')
        }

        $ok = Revoke-JamfToken -Token 'stale-token'
        $ok | Should -BeTrue
        Should -Invoke Get-JamfToken -Times 0
        $script:Config.Token | Should -BeNullOrEmpty
    }

    It 'parses all PowerShell scripts in the repository with zero syntax errors' {
        $scripts = Get-ChildItem -Path $script:RepoRoot -Filter '*.ps1' -File
        $scripts.Count | Should -BeGreaterThan 0
        foreach ($scriptFile in $scripts) {
            $tokens = $null
            $parseErrors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$tokens, [ref]$parseErrors) | Out-Null
            $parseErrors.Count | Should -Be 0 -Because "$($scriptFile.Name) should have no parse errors"
        }
    }
}
