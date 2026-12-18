# Version 1.2
#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $ParameterFile,
    [ValidateSet('AzureCloud', 'AzureUSGovernment')] [string] $CloudEnvironment = 'AzureCloud',
    [switch] $All,
    [switch] $MDC,
    [switch] $MCSB,
    [switch] $RISK,
    [Parameter(DontShow)] [hashtable] $AllRunState,
    [string] $TenantId,
    [string] $ExpectedAccount,
    [string] $OutputFolder
)

function Get-EsaExportModuleCache {
    $base=if($IsWindows){$env:LOCALAPPDATA}elseif($env:XDG_DATA_HOME){$env:XDG_DATA_HOME}else{Join-Path (Join-Path $HOME '.local') 'share'}
    if([string]::IsNullOrWhiteSpace($base) -or -not(Split-Path -Path $base -IsAbsolute) -or $base -match '(?:^|[\\/])\.\.?(?:[\\/]|$)'){
        throw 'A valid absolute local application-data path is required for component installation.'
    }
    $root=Join-Path (Join-Path (Join-Path $base 'ESA') 'PowerShell') 'Modules'
    if($root -match '(?i)(?:^|[\\/])OneDrive(?:[ -][^\\/]*)?(?:[\\/]|$)' -or ($IsWindows -and $root -match '^[\\/]{2}')){
        throw 'Component installation requires a local, non-OneDrive directory; no fallback location was used.'
    }
    foreach($syncRoot in @($env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer)){
        if([string]::IsNullOrWhiteSpace($syncRoot)){continue}
        $normalized=$syncRoot.TrimEnd([char]92,[char]47)
        if($root.Equals($normalized,[StringComparison]::OrdinalIgnoreCase) -or $root.StartsWith($normalized+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){
            throw 'The component cache resolves inside a OneDrive sync root; no files were downloaded.'
        }
    }
    $ancestor=$root
    while($ancestor){
        if(Test-Path -LiteralPath $ancestor){
            $item=Get-Item -LiteralPath $ancestor -Force -ErrorAction Stop
            if(-not $item.PSIsContainer -or (Get-EsaExportProperty $item 'LinkType') -in @('Junction','SymbolicLink')){
                throw 'The component cache must use ordinary local directories, not files or redirected links.'
            }
        }
        $ancestor=Split-Path -Path $ancestor -Parent
    }
    return $root
}

function Import-EsaExportModule {
    param([string] $Name, [string] $MinimumVersion, [switch] $WindowsCompatibility, [string] $LogPath)
    $loaded=@(Get-Module -Name $Name | Where-Object { -not $MinimumVersion -or $_.Version -ge $MinimumVersion })
    if ($loaded.Count -and -not $WindowsCompatibility) {
        if($LogPath){"Component ready: $Name; version=$($loaded[0].Version); reused=True"|Add-Content -LiteralPath $LogPath -Encoding utf8}
        return $loaded[0]
    }
    if ($WindowsCompatibility -and (-not $IsWindows -or $ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage')) {
        throw "The $Name component requires a supported Windows PowerShell compatibility host."
    }
    $cache=Get-EsaExportModuleCache
    $cachePrefix=$cache.TrimEnd([char]92,[char]47)+[IO.Path]::DirectorySeparatorChar
    $modulePaths=@($env:PSModulePath -split [IO.Path]::PathSeparator)
    if($modulePaths -notcontains $cache){$env:PSModulePath=if([string]::IsNullOrWhiteSpace($env:PSModulePath)){$cache}else{$cache+[IO.Path]::PathSeparator+$env:PSModulePath}}
    $preference=@(@{Expression={([string](Get-EsaExportProperty $_ 'Path')).StartsWith($cachePrefix,[StringComparison]::OrdinalIgnoreCase)};Descending=$true},@{Expression='Version';Descending=$true})
    $available=@(Get-Module -ListAvailable -Name $Name | Where-Object { -not $MinimumVersion -or $_.Version -ge $MinimumVersion } | Sort-Object -Property $preference)
    if (-not $available.Count) {
        Write-Host "Installing missing component: $Name..." -ForegroundColor Cyan
        $null=New-Item -ItemType Directory -Path $cache -Force -ErrorAction Stop
        $save=@{Name=$Name;Repository='PSGallery';LiteralPath=$cache;Force=$true;AcceptLicense=$true;ErrorAction='Stop'}
        if ($MinimumVersion) { $save.MinimumVersion=$MinimumVersion }
        Save-Module @save
        $available=@(Get-Module -ListAvailable -Name $Name | Where-Object {
            (-not $MinimumVersion -or $_.Version -ge $MinimumVersion) -and
            ([string](Get-EsaExportProperty $_ 'Path')).StartsWith($cachePrefix,[StringComparison]::OrdinalIgnoreCase)
        } | Sort-Object Version -Descending)
        if (-not $available.Count) { throw "Component $Name was not made available in the local cache. No fallback installation was attempted." }
    }
    $import=@{Name=$available[0].Path;Global=$true;PassThru=$true;ErrorAction='Stop'}
    if (-not $import.Name) { $import.Name=$Name }
    if ($WindowsCompatibility) { $import.UseWindowsPowerShell=$true; $import.WarningAction='SilentlyContinue' }
    $module=Import-Module @import
    if ($LogPath) { "Component ready: $Name; version=$($available[0].Version); WindowsCompatibility=$WindowsCompatibility" | Add-Content -LiteralPath $LogPath -Encoding utf8 }
    return $module
}

function Get-ExportFileName {
    param([string]$Path)
    return ($Path -split '[\\/]')[-1]
}

function Get-ExportBaseName {
    param([string]$Path)
    return ((Get-ExportFileName $Path) -replace '\.[^.]*$', '')
}

function Test-ExportPathRooted {
    param([string]$Path)
    return $Path -match '^(?:[A-Za-z]:|[\\/])'
}

function Get-EsaExportOutputNames {
    param($Configuration)
    $mode = [string](Get-EsaExportProperty $Configuration 'Mode')
    $query = Get-ExportFileName ([string](Get-EsaExportProperty $Configuration 'QueryFile'))
    $primary = if ($mode -ieq 'RiskBased') { 'Export_MDC_RiskBased_Recommendations.csv' }
        elseif ($query -match '^MCSB') { 'Export_MCSB_Compliance.csv' }
        else { 'Export_MDC_Recommendations.csv' }
    return @{
        Primary = $primary
        AttackPaths = 'Export_MDC_AttackPaths.csv'
        CspmPlans = 'Export_MDC_CSPMPlans.csv'
        DefenderPlans = 'Export_Defender_Plans.csv'
        LicenseInventory = 'Export_License_Inventory.csv'
    }
}

function Get-EsaCspmSubscriptionPlans {
    param([string[]]$SubscriptionIds)
    $query = "securityresources | where type =~ 'microsoft.security/pricings' and name =~ 'CloudPosture' | where id =~ strcat('/subscriptions/', subscriptionId, '/providers/Microsoft.Security/pricings/CloudPosture') | project id, subscriptionId, cloudPosturePricingTier=tostring(properties.pricingTier)"
    $requested = @($SubscriptionIds | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
    for ($offset = 0; $offset -lt $requested.Count; $offset += 1000) {
        $last = $offset + 999
        if ($last -ge $requested.Count) { $last = $requested.Count - 1 }
        $chunk = @($requested[$offset..$last])
        $capturedAt = (Get-Date).ToUniversalTime().ToString('o')
        $bySubscription = @{}
        $failed = $false
        try {
            $skip = 0
            do {
                $queryParameters = @{ Subscription=$chunk; Query=$query; First=1000; ErrorAction='Stop' }
                if ($skip -gt 0) { $queryParameters.Skip = $skip }
                $response = Search-AzGraph @queryParameters
                if ($null -eq $response) { throw 'The CloudPosture query returned no response object.' }
                $data = if ($response.PSObject.Properties.Name -contains 'Data') { @($response.Data) } else { @($response) }
                if ($data.Count -gt 1000) { throw 'The CloudPosture page exceeded the requested page size.' }
                foreach ($item in $data) {
                    $key = ([string]$item.subscriptionId).Trim().ToLowerInvariant()
                    if ($key -notin $chunk -or $bySubscription.ContainsKey($key)) { throw 'CloudPosture evidence has an out-of-scope or duplicate subscription.' }
                    $tier = if ($item.PSObject.Properties.Name -contains 'cloudPosturePricingTier') { ([string]$item.cloudPosturePricingTier).Trim() } else { '' }
                    $bySubscription[$key] = $tier
                }
                $truncated = $response.PSObject.Properties.Name -contains 'ResultTruncated' -and [string]$response.ResultTruncated -ieq 'true'
                if ($truncated -and $data.Count -lt 1000) { throw 'The CloudPosture response was truncated before the expected page boundary.' }
                $skip += 1000
            } while ($data.Count -eq 1000)
        } catch {
            $failed = $true
            $bySubscription = @{}
            Write-Warning ("CloudPosture plan evidence unavailable for {0} subscription(s): {1}" -f $chunk.Count, $_.Exception.Message)
        }
        foreach ($subscription in $chunk) {
            $tier = if ($bySubscription.ContainsKey($subscription)) { $bySubscription[$subscription] } else { '' }
            $state = if ($tier -ieq 'Standard') { 'Enabled' } elseif ($tier -ieq 'Free') { 'Disabled' } else { 'Unknown' }
            $evidence = if ($failed) { 'QueryFailed' } elseif (-not $bySubscription.ContainsKey($subscription)) { 'NoPricingRecord' } elseif ($state -eq 'Unknown') { 'UnrecognizedPricingTier' } else { 'PricingRecord' }
            New-Object -TypeName PSObject -Property ([ordered]@{
                subscriptionId = $subscription
                cloudPosturePricingTier = $tier
                cspmPlanState = $state
                planEvidence = $evidence
                capturedAtUtc = $capturedAt
            })
        }
    }
}

function Get-ResourceGraphErrorCode {
    param([Parameter(Mandatory)] $ErrorRecord)

    $rawContent = $null
    if ($ErrorRecord.Exception -and $ErrorRecord.Exception.PSObject.Properties['Response'] `
        -and $ErrorRecord.Exception.Response -and $ErrorRecord.Exception.Response.PSObject.Properties['Content']) {
        $rawContent = $ErrorRecord.Exception.Response.Content
    }
    if (-not $rawContent) { return "Unknown" }

    try {
        $details = $rawContent | ConvertFrom-Json -ErrorAction Stop
        if ($details -and $details.error -and $details.error.code) {
            return [string]$details.error.code
        }
    } catch {
        Write-Debug "Get-ResourceGraphErrorCode: failed to parse error body as JSON; returning 'Unknown'."
    }
    return "Unknown"
}

function Test-IsRetriableResourceGraphError {
    param(
        [Parameter(Mandatory)] $ErrorRecord,
        [string] $ErrorCode = "Unknown"
    )

    if ($ErrorCode -in @("GatewayTimeout", "InternalServerError", "ServiceUnavailable", "RateLimiting", "TooManyRequests")) {
        return $true
    }

    $errorText = $ErrorRecord | Out-String
    if ($errorText -match "RateLimiting|TooManyRequests|throttled") { return $true }

    $exception = $ErrorRecord.Exception
    while ($exception) {
        if ($exception -is [System.TimeoutException] -or
            $exception -is [System.Threading.Tasks.TaskCanceledException] -or
            $exception -is [System.OperationCanceledException] -or
            $exception -is [System.Net.Http.HttpRequestException] -or
            $exception -is [System.IO.IOException]) {
            return $true
        }
        $exception = $exception.InnerException
    }

    return ($errorText -match "task was canceled|timed out|connection reset by peer|ssl connection could not be established|error while copying content to a stream")
}

function Invoke-SearchAzGraphWithRetry {
    param(
        [Parameter(Mandatory)] [string] $SubscriptionId,
        [Parameter(Mandatory)] [string] $Query,
        [Parameter(Mandatory)] [int]    $First,
        [int]    $Skip = 0,
        [string] $OperationName = "Resource Graph query",
        [int]    $MaxRetries = 3,
        [int]    $RetryDelaySeconds = 2,
        [int]    $RateLimitMaxRetries = 10,
        [int]    $RateLimitRetryDelaySeconds = 5
    )

    $retryCount = 0
    while ($true) {
        try {
            if ($Skip -gt 0) {
                $response = Search-AzGraph -Query $Query -Subscription $SubscriptionId -First $First -Skip $Skip -ErrorAction Stop
            } else {
                $response = Search-AzGraph -Query $Query -Subscription $SubscriptionId -First $First -ErrorAction Stop
            }
            # Search-AzGraph (Az.ResourceGraph >= 0.10.0) returns a PSResourceGraphResponse<PSObject>
            # wrapper with rows under .Data; older versions returned a flat PSObject[].
            # Normalize so callers always see an array of rows.
            $result = if ($null -eq $response) {
                @()
            } elseif ($response.PSObject.Properties.Name -contains 'Data') {
                @($response.Data)
            } else {
                @($response)
            }
            return [ordered]@{
                Succeeded    = $true
                Result       = $result
                ErrorMessage = $null
                ErrorCode    = $null
            }
        } catch {
            $errorRecord  = $_
            $errorMessage = $errorRecord | Format-List -Force | Out-String
            $errorCode    = Get-ResourceGraphErrorCode -ErrorRecord $errorRecord
            $isRetriable  = Test-IsRetriableResourceGraphError -ErrorRecord $errorRecord -ErrorCode $errorCode
            $isRateLimited = ($errorCode -in @("RateLimiting", "TooManyRequests")) -or
                             (($errorRecord | Out-String) -match "RateLimiting|TooManyRequests|throttled")
            $retryLimit   = if ($isRateLimited) { $RateLimitMaxRetries } else { $MaxRetries }

            if (-not $isRetriable -or $retryCount -ge $retryLimit) {
                return [ordered]@{
                    Succeeded    = $false
                    Result       = @()
                    ErrorMessage = $errorMessage
                    ErrorCode    = $errorCode
                }
            }

            $retryCount++
            $backoffDelay = if ($isRateLimited) {
                $RateLimitRetryDelaySeconds * $retryCount
            } else {
                $multiplier = 1
                for ($exponent = 0; $exponent -lt $retryCount; $exponent++) { $multiplier *= 2 }
                $multiplier * $RetryDelaySeconds
            }
            $reason = if ([string]::IsNullOrWhiteSpace($errorCode)) { "Unknown" } else { $errorCode }
            # Skip the first rate-limit warning - the first retry almost always
            # succeeds and the noise is more confusing than helpful. Surface it
            # only from attempt 2 onwards (or immediately for non-rate-limit errors).
            if (-not ($isRateLimited -and $retryCount -eq 1)) {
                Write-Host "Warning: $OperationName for subscription $SubscriptionId hit $reason. Retrying in $backoffDelay seconds... (Attempt $retryCount of $retryLimit)" -ForegroundColor Yellow
            }
            Start-Sleep -Seconds $backoffDelay
        }
    }
}

function Merge-CsvFile {
    param(
        [string[]] $SourceFiles,
        [string]   $DestinationFile
    )

    $existing = @($SourceFiles | Where-Object { $_ -and (Test-Path $_) })
    if ($existing.Count -eq 0) { return $false }

    $utf8   = [System.Text.UTF8Encoding]::new($false)
    $writer = [System.IO.StreamWriter]::new($DestinationFile, $false, $utf8)
    try {
        $first = $true
        foreach ($file in $existing) {
            $reader = [System.IO.StreamReader]::new($file)
            try {
                if (-not $first -and -not $reader.EndOfStream) {
                    [void]$reader.ReadLine()  # skip header on subsequent fragments
                }
                while (-not $reader.EndOfStream) {
                    $writer.WriteLine($reader.ReadLine())
                }
                $first = $false
            } finally { $reader.Dispose() }
        }
    } finally { $writer.Dispose() }
    return $true
}

function Merge-TextFile {
    param(
        [string[]] $SourceFiles,
        [string]   $DestinationFile
    )

    $existing = @($SourceFiles | Where-Object { $_ -and (Test-Path $_) })
    if ($existing.Count -eq 0) { return $false }

    $utf8   = [System.Text.UTF8Encoding]::new($false)
    $writer = [System.IO.StreamWriter]::new($DestinationFile, $false, $utf8)
    try {
        foreach ($file in $existing) {
            $reader = [System.IO.StreamReader]::new($file)
            try {
                while (-not $reader.EndOfStream) {
                    $writer.WriteLine($reader.ReadLine())
                }
            } finally { $reader.Dispose() }
        }
    } finally { $writer.Dispose() }
    return $true
}

function Get-FormattedFileSize {
    param([long] $Bytes)

    if ($Bytes -lt 1KB) { return ("{0:N0} Bytes" -f $Bytes) }
    if ($Bytes -lt 1MB) { return ("{0:N2} KB"    -f ($Bytes / 1KB)) }
    if ($Bytes -lt 1GB) { return ("{0:N2} MB"    -f ($Bytes / 1MB)) }
    return ("{0:N2} GB" -f ($Bytes / 1GB))
}

function Get-M365ProductName {
    param([string] $SkuPartNumber)
    if (-not $SkuPartNumber) { return '' }
    if ($script:M365SkuFriendlyNames.ContainsKey($SkuPartNumber)) {
        return $script:M365SkuFriendlyNames[$SkuPartNumber]
    }
    return $SkuPartNumber
}

function Export-EsaDefenderPlans {
    <#
        Exports the enabled/disabled Microsoft Defender for Cloud plans for every
        supplied subscription via Azure Resource Graph (no per-plan portal clicks).
        One batched query per <=1000-subscription chunk, paged. Returns the row
        objects written (or $null on hard failure). Output columns:
            PlanName, SubPlan, PricingTier, Enabled, Scope
    #>
    param(
        [Parameter(Mandatory)] [string[]] $SubscriptionIds,
        [Parameter(Mandatory)] [string]   $OutputFile
    )

    $query = @'
securityresources
| where type == "microsoft.security/pricings"
| project subscriptionId,
          planName = tostring(name),
          subPlan = tostring(properties.subPlan),
          pricingTier = tostring(properties.pricingTier)
'@

    $rows = @()
    # ARG accepts up to 1000 subscriptions per call; chunk defensively.
    $chunkSize = 1000
    for ($ci = 0; $ci -lt $SubscriptionIds.Count; $ci += $chunkSize) {
        $lastIndex = $ci + $chunkSize - 1
        if ($lastIndex -ge $SubscriptionIds.Count) { $lastIndex = $SubscriptionIds.Count - 1 }
        $chunk = $SubscriptionIds[$ci..$lastIndex]
        $skip = 0
        while ($true) {
            $attempt = 0
            $maxAttempts = 4
            $resp = $null
            $lastError = $null
            while ($attempt -lt $maxAttempts) {
                try {
                    if ($skip -gt 0) {
                        $resp = Search-AzGraph -Query $query -Subscription $chunk -First 1000 -Skip $skip -ErrorAction Stop
                    } else {
                        $resp = Search-AzGraph -Query $query -Subscription $chunk -First 1000 -ErrorAction Stop
                    }
                    $lastError = $null
                    break
                } catch {
                    $lastError = $_
                    $attempt++
                    if ($attempt -lt $maxAttempts) {
                        $delay = 1
                        for ($exponent = 0; $exponent -lt $attempt; $exponent++) { $delay *= 2 }
                        Write-Host ("Warning: Defender plans query failed (attempt {0}/{1}); retrying in {2}s..." -f $attempt, $maxAttempts, $delay) -ForegroundColor Yellow
                        Start-Sleep -Seconds $delay
                    }
                }
            }
            if ($lastError) {
                Write-Host ("Warning: Defender plans query failed after {0} attempts: {1}" -f $maxAttempts, ($lastError.Exception.Message)) -ForegroundColor Yellow
                return $null
            }

            $data = if ($null -eq $resp) { @() }
                    elseif ($resp.PSObject.Properties.Name -contains 'Data') { @($resp.Data) }
                    else { @($resp) }
            if ($data.Count -eq 0) { break }

            foreach ($d in $data) {
                $tier = "$($d.pricingTier)".Trim()
                $enabled = if ($tier -match '(?i)standard') { 'Yes' }
                           elseif ($tier -match '(?i)free') { 'No' }
                           else { 'Unknown' }
                $rows += ,[ordered]@{
                    PlanName    = "$($d.planName)".Trim()
                    SubPlan     = "$($d.subPlan)".Trim()
                    PricingTier = $tier
                    Enabled     = $enabled
                    Scope       = "$($d.subscriptionId)".Trim()
                }
            }

            if ($data.Count -lt 1000) { break }
            $skip += 1000
        }
    }

    $sorted = @($rows | Sort-Object { $_.Scope }, { $_.PlanName })
    $sorted | Export-Csv -Path $OutputFile -Encoding UTF8
    return $sorted
}

function Export-EsaLicenseInventory {
    <#
        Exports the Microsoft 365 / security SKUs owned by the in-scope tenant via
        Microsoft Graph (/v1.0/subscribedSkus), reusing the current Azure session
        to mint a Graph token (no extra module). Returns the row objects written
        (or $null on hard failure). Output columns:
            SkuPartNumber, ProductName, AssignedUnits, Owned
    #>
    param(
        [Parameter(Mandatory)] [string] $GraphResource,
        [Parameter(Mandatory)] [string] $TenantId,
        [Parameter(Mandatory)] [string] $OutputFile
    )

    try {
        $tok = Get-AzAccessToken -ResourceUrl $GraphResource -TenantId $TenantId -ErrorAction Stop
    } catch {
        Write-Host ("Warning: could not acquire a Microsoft Graph token for the license inventory: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        Write-Host "  The M365 license inventory needs directory read access (e.g. Global Reader or Directory.Read.All)." -ForegroundColor Yellow
        return $null
    }

    # Az.Accounts 5.x returns the token as a SecureString by default; earlier
    # versions return a plain string. Normalize to a plain bearer string.
    $access = if ($tok.Token -is [System.Security.SecureString]) {
        if ($languageMode -eq 'ConstrainedLanguage') { ConvertFrom-SecureString -SecureString $tok.Token -AsPlainText }
        else { [System.Net.NetworkCredential]::new('', $tok.Token).Password }
    } else {
        [string]$tok.Token
    }
    if (-not $access) {
        Write-Host "Warning: Microsoft Graph token was empty; skipping license inventory." -ForegroundColor Yellow
        return $null
    }

    $headers = @{ Authorization = "Bearer $access" }
    $uri = "$GraphResource/v1.0/subscribedSkus?`$select=skuId,skuPartNumber,consumedUnits,prepaidUnits,capabilityStatus,appliesTo"
    $rows = @()

    while ($uri) {
        try {
            $resp = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -ErrorAction Stop
        } catch {
            $status = $null
            try { $status = $_.Exception.Response.StatusCode.value__ } catch {}
            if ($status -eq 403) {
                Write-Host "Warning: Microsoft Graph returned 403 Forbidden for subscribedSkus." -ForegroundColor Yellow
                Write-Host "  The signed-in user needs directory read access (e.g. Global Reader or Directory.Read.All) to export the license inventory." -ForegroundColor Yellow
            } else {
                Write-Host ("Warning: subscribedSkus query failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
            }
            return $null
        }

        foreach ($s in @($resp.value)) {
            $prepaid = 0
            if ($s.prepaidUnits -and $null -ne $s.prepaidUnits.enabled) { $prepaid = [int]$s.prepaidUnits.enabled }
            $owned = if ($prepaid -gt 0) { 'Yes' } else { 'No' }
            $rows += ,[ordered]@{
                SkuPartNumber = "$($s.skuPartNumber)".Trim()
                ProductName   = Get-M365ProductName "$($s.skuPartNumber)".Trim()
                AssignedUnits = $prepaid
                Owned         = $owned
            }
        }

        $uri = if ($resp.PSObject.Properties.Name -contains '@odata.nextLink') { $resp.'@odata.nextLink' } else { $null }
    }

    $sorted = @($rows | Sort-Object { $_.SkuPartNumber })
    $sorted | Export-Csv -Path $OutputFile -Encoding UTF8
    return $sorted
}

function Get-EsaExportProperty {
    param($Object, [string] $Path)
    if ($null -ne $Object) {
        if ($Object -is [System.Collections.IDictionary]) {
            if ($Object.Contains($Path)) { return ,$Object[$Path] }
        } else {
            $literal = $Object.PSObject.Properties[$Path]
            if ($null -ne $literal) { return ,$literal.Value }
        }
    }
    $value = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $value) { return $null }
        if ($value -is [System.Collections.IDictionary]) {
            if (-not $value.Contains($part)) { return $null }
            $value = $value[$part]
        } else {
            $property = $value.PSObject.Properties[$part]
            if ($null -eq $property) { return $null }
            $value = $property.Value
        }
    }
    return ,$value
}

function Invoke-EsaMdcExportStage {
param(
    [string]$ParameterFile,
    [string] [ValidateSet("AzureCloud", "AzureUSGovernment")]
    $CloudEnvironment = "AzureCloud",
    [switch]$All,
    [Parameter(DontShow)][hashtable]$AllRunState
)
# Display usage instructions if no parameter file is provided
if (-not $ParameterFile -and -not $All) {
    Write-Host "Usage: ESA_MDC_DataExport.ps1 <ParameterFile>" -ForegroundColor Cyan
    Write-Host "       ESA_MDC_DataExport.ps1 -All" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "This script exports classic or risk-based Defender for Cloud (MDC) recommendations, or MCSB compliance recommendations, from Azure Resource Graph."
    Write-Host "It requires a JSON parameter file specifying query details, output settings, and subscriptions."
    Write-Host ""
    Write-Host "Available parameter files (don't change the file names):"
    Write-Host "  - MDC_Params.json           (For Defender for Cloud Secure Score Recommendations)"
    Write-Host "  - MDC_RiskBased_Params.json (Optional: Defender for Cloud risk-based recommendations)"
    Write-Host "  - MCSB_Params.json          (For MCSB regulatory compliance recommendations)"
    Write-Host "  - Entitlements_Params.json  (Optional: Defender for Cloud plans + M365 license inventory)"
    Write-Host ""
    Write-Host "Example usage:"
    Write-Host "  .\ESA_MDC_DataExport.ps1 -All" -ForegroundColor Green
    Write-Host "  .\ESA_MDC_DataExport.ps1 MDC_Params.json" -ForegroundColor Green
    Write-Host "  .\ESA_MDC_DataExport.ps1 MDC_RiskBased_Params.json" -ForegroundColor Green
    Write-Host "  .\ESA_MDC_DataExport.ps1 MCSB_Params.json" -ForegroundColor Green
    Write-Host "  .\ESA_MDC_DataExport.ps1 Entitlements_Params.json" -ForegroundColor Green
    Write-Host "  .\ESA_MDC_DataExport.ps1 -CloudEnvironment AzureUSGovernment MDC_Params.json" -ForegroundColor Green
    Write-Host "  .\ESA_MDC_DataExport.ps1 -CloudEnvironment AzureUSGovernment MCSB_Params.json" -ForegroundColor Green
    Write-Host ""
    Write-Host "Use -All to run MDC_Params.json, MCSB_Params.json, and MDC_RiskBased_Params.json together."
    Write-Host "Each existing configuration keeps its own settings; no shared configuration is required."
    Write-Host "Individual parameter-file commands and optional Entitlements remain available."
    Write-Host "RiskBased writes recommendations, attack paths, and an optional CSPM subscription-plan sidecar."
    Write-Host ""
    Write-Host "Note: Required PowerShell modules:" -ForegroundColor Yellow
    Write-Host "  - Az.Accounts"
    Write-Host "  - Az.ResourceGraph"
    Write-Host ""
    Write-Host "After login, you may see messages such as 'WARNING: Unable to acquire token for tenant ...' or 'WARNING: To override which subscription Connect-AzAccount selects by default...'. These messages can be ignored.`n"
    Write-Host "Connect-AzAccount may require you to select a subscription and tenant, but this script will handle that independently."
    
    exit 1
}

if ($All -and ($ParameterFile -or $AllRunState)) {
    throw '-All cannot be combined with a single parameter file or internal run state.'
}

$languageMode = $ExecutionContext.SessionState.LanguageMode
if ($languageMode -notin @('FullLanguage', 'ConstrainedLanguage')) {
    throw "Unsupported PowerShell language mode: $languageMode"
}
if ($languageMode -eq 'ConstrainedLanguage' -and $PSVersionTable.PSVersion.Major -lt 7) {
    throw 'ConstrainedLanguage export requires PowerShell 7 or later.'
}







# Check if the script is running as Administrator (Windows) or root (Linux/macOS).
# On non-Windows PowerShell Core the Windows-only IsInRole check silently returns
# $false, so root execution would slip through without an explicit platform branch
# (issue #6). $IsLinux / $IsMacOS are automatic variables in PowerShell Core 6.0+.
if ($IsLinux -or $IsMacOS) {
    if ([int](id -u) -eq 0) {
        Write-Host "Error: This script must NOT be run as root!" -ForegroundColor Red
        exit 1
    }
} elseif ($languageMode -eq 'ConstrainedLanguage') {
    $groups = & (Join-Path $env:SystemRoot 'System32\whoami.exe') /groups /fo csv /nh
    if ($LASTEXITCODE -ne 0) { throw 'Unable to determine Windows elevation status.' }
    $integrity = [regex]::Match(($groups -join "`n"), 'S-1-16-(\d+)')
    if (-not $integrity.Success) { throw 'Windows integrity level was not returned; elevation check failed.' }
    if ([int]$integrity.Groups[1].Value -ge 12288) {
        Write-Host "Error: This script must NOT be run as Administrator!" -ForegroundColor Red
        exit 1
    }
} else {
    $isAdmin = ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(`
        [Security.Principal.WindowsBuiltInRole]::Administrator)

    if ($isAdmin) {
        Write-Host "Error: This script must NOT be run as Administrator!" -ForegroundColor Red
        exit 1
    }
}

Write-Host "PowerShell language mode: $languageMode"

# Check not running in Azure Cloud Shell (unsupported environment)
if ($env:AZUREPS_HOST_ENVIRONMENT -match 'cloud-shell' -or $env:ACC_CLOUD -eq 'true') {
    Write-Host "Error: This script must not be executed within Azure Cloud Shell." -ForegroundColor Red
    exit 1
}

$StartTime = Get-Date

foreach ($module in @('Az.Accounts','Az.ResourceGraph')) { $null=Import-EsaExportModule $module }

if ($All) {
    $configurationPaths = @('MDC_Params.json', 'MCSB_Params.json', 'MDC_RiskBased_Params.json') | ForEach-Object { Join-Path $PSScriptRoot $_ }
    $outputNames = @{}
    foreach ($configurationPath in $configurationPaths) {
        $configuration = Get-Content -LiteralPath $configurationPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if (-not $configuration.QueryFile) { throw "Missing query filename in $configurationPath" }
        $expectedMode = if ((Get-ExportFileName $configurationPath) -eq 'MDC_RiskBased_Params.json') { 'RiskBased' } else { 'Findings' }
        $configuredMode = if ($configuration.Mode) { [string]$configuration.Mode } else { 'Findings' }
        if ($configuredMode -ine $expectedMode) { throw "Expected $expectedMode mode in $configurationPath" }
        $queryFiles = @($configuration.QueryFile)
        $fixedNames = Get-EsaExportOutputNames $configuration
        $csvNames = @($fixedNames.Primary)
        if ($configuredMode -ieq 'RiskBased') {
            $queryFiles += $(if ($configuration.AttackPathsQueryFile) { $configuration.AttackPathsQueryFile } else { 'MDC_AttackPaths.kql' })
            $csvNames += $fixedNames.AttackPaths
        }
        foreach ($queryFile in $queryFiles) {
            $queryPath = if (Test-ExportPathRooted $queryFile) { $queryFile } else { Join-Path (Split-Path $configurationPath -Parent) $queryFile }
            if (-not (Test-Path -LiteralPath $queryPath -PathType Leaf)) { throw "Query file not found: $queryPath" }
        }
        foreach ($csvName in $csvNames) {
            $outputName = Get-ExportBaseName $csvName
            if ($outputNames.ContainsKey($outputName)) { throw 'All export output filenames must have different base names.' }
            $outputNames[$outputName] = $true
        }
    }
    $batchState = @{ Context=$null; Timestamp=$null; OutputDirectory=(Get-Location).ProviderPath; Step=0; Total=$configurationPaths.Count }
    $previousErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Stop'
        foreach ($configurationPath in $configurationPaths) {
            $batchState.Step++
            $global:LASTEXITCODE = 0
            & $PSCommandPath -ParameterFile $configurationPath -CloudEnvironment $CloudEnvironment -AllRunState $batchState
            if ($LASTEXITCODE -ne 0) { throw "Export failed for $configurationPath (exit code $LASTEXITCODE)." }
        }
    } finally {
        $ErrorActionPreference = $previousErrorAction
    }
    return
}

# Ensure parameter file exists
if (-Not (Test-Path $ParameterFile)) {
    Write-Host "Error: Parameter file '$ParameterFile' not found!" -ForegroundColor Red
    exit 1
}

# Read parameters from JSON file
$parameters = Get-Content -Path $ParameterFile | ConvertFrom-Json
$fixedOutputNames = Get-EsaExportOutputNames $parameters
$retiredOutputSettings = @('CSVFileName','AttackPathsCSVFileName','DefenderPlansCSVFileName','LicenseInventoryCSVFileName' | Where-Object { $_ -in $parameters.PSObject.Properties.Name })
if ($retiredOutputSettings.Count) {
    Write-Warning ("Output filenames are fixed by the exporter. Ignoring obsolete setting(s) in '{0}': {1}" -f $ParameterFile, ($retiredOutputSettings -join ', '))
}

# ----------------------------------------------------------------------------
# Export mode. The default is the findings pipeline (MDC / MCSB recommendations).
# A parameter file may instead set "Mode": "Entitlements" to run the licensing
# export path (Defender for Cloud plans via Azure Resource Graph + Microsoft 365
# license inventory via Microsoft Graph). The entitlements path reuses the same
# authentication and subscription-resolution logic below, then branches BEFORE
# the MCSB pre-flight and the per-subscription findings loop.
# ----------------------------------------------------------------------------
$Mode = if ($parameters.Mode) { [string]$parameters.Mode } else { 'Findings' }
$IsEntitlements = $Mode -match '(?i)^entitlement'
$IsRiskBased = $Mode -ieq 'RiskBased'
$riskExportColumns = $null
if ($IsRiskBased) {
    $riskExportColumns = @(
        'assessmentId', 'maturityLevel', 'statusChangeDate', 'riskLevel', 'isContextualRisk',
        'riskFactors', 'attackPaths', 'statusCode', 'displayName', 'resourceId', 'assessmentKey',
        'resourceType', 'resourceName', 'severity', 'assessmentTypeSkimmed', 'isSubAssessment',
        'isPreview', 'recommendationCategory', 'recommendationStatusTags', 'recommendationManagementSources',
        'dueDate', 'owner', 'governanceStatus', 'completionStatusNumber', 'completionStatus',
        'subscriptionId', 'subscriptionName', 'azurePortalRecommendationLink', 'description', 'remediationSteps', 'attackPathIds'
    )
}

# Validate query configuration for the findings pipeline.
if (-not $IsEntitlements) {
    if (-Not $parameters.QueryFile) {
        Write-Host "Error: No QueryFile specified in '$ParameterFile'" -ForegroundColor Red
        exit 1
    }
}

# Parse parallel-mode configuration.
#   * 'Parallel' (bool, default false) - simple opt-in. When true, the script
#     auto-sizes the worker pool from the subscription count using:
#       subscriptions <= 4 -> workers = subscriptions (1 worker per sub)
#       subscriptions > 4  -> workers = ceil(subscriptions / 2), capped at 20
# (No manual override; the auto-size rule above is the only knob.)
$Parallel = $false
if ($null -ne $parameters.Parallel) {
    try {
        $Parallel = [bool]::Parse([string]$parameters.Parallel)
    } catch {
        Write-Host "Error: 'Parallel' must be true or false (got: $($parameters.Parallel))." -ForegroundColor Red
        exit 1
    }
}
# $ParallelWorkers is computed later (after sub list is built). Default = 1 (serial).
$ParallelWorkers = 1

if ($Parallel -and $languageMode -eq 'ConstrainedLanguage') {
    throw 'Parallel export requires FullLanguage mode. Set Parallel to false for ConstrainedLanguage mode.'
}

# PS7 + ThreadJob prerequisites. Run when parallel mode is requested.
# Parallel mode applies only to the findings pipeline; the entitlements export
# is a couple of batched queries and never needs the worker pool.
if ($Parallel -and -not $IsEntitlements) {
    # Parallel mode is an EXPERIMENTAL feature and requires PowerShell 7+.
    # On Windows PowerShell 5.1 the parallel code path is intentionally blocked
    # because the ARG REST + ThreadJob combination is only validated on PS 7+.
    if ($PSVersionTable.PSVersion.Major -lt 7) {
        Write-Host "Error: Parallel mode requires PowerShell 7 or later (current: $($PSVersionTable.PSVersion))." -ForegroundColor Red
        Write-Host "  Install PowerShell 7+: https://aka.ms/powershell" -ForegroundColor Green
        Write-Host "  Or set 'Parallel': false in the JSON to use the supported serial path." -ForegroundColor Green
        exit 1
    }
    # Check whether Start-ThreadJob is available. It can be provided by either:
    #   * 'ThreadJob' (PSGallery, required on Windows PowerShell 5.1)
    #   * 'Microsoft.PowerShell.ThreadJob' (built-in starting with PowerShell 7)
    # Get-Command works for both, since the cmdlet name is the same.
    if (-not (Get-Command -Name Start-ThreadJob -ErrorAction SilentlyContinue)) {
        $null=Import-EsaExportModule ThreadJob
        if(-not(Get-Command -Name Start-ThreadJob -ErrorAction SilentlyContinue)){throw 'The installed ThreadJob component did not provide Start-ThreadJob.'}
    }
}

# Read the KQL Query (findings pipeline only; the entitlements path has no KQL file)
$kqlQuery = $null
if (-not $IsEntitlements) {
    $queryPath = $parameters.QueryFile
    if (($IsRiskBased -or $AllRunState) -and -not (Test-ExportPathRooted $queryPath)) {
        $queryPath = Join-Path (Split-Path (Get-Item -LiteralPath $ParameterFile).FullName -Parent) $queryPath
    }
    $kqlQuery = Get-Content -LiteralPath $queryPath -Raw -Encoding UTF8
}

$attackPathQuery = $null
if ($IsRiskBased) {
    $attackPathQueryFile = if ($parameters.AttackPathsQueryFile) { [string]$parameters.AttackPathsQueryFile } else { Join-Path $PSScriptRoot 'MDC_AttackPaths.kql' }
    if (-not (Test-ExportPathRooted $attackPathQueryFile)) {
        $attackPathQueryFile = Join-Path (Split-Path (Get-Item -LiteralPath $ParameterFile).FullName -Parent) $attackPathQueryFile
    }
    $attackPathQuery = Get-Content -LiteralPath $attackPathQueryFile -Raw -Encoding UTF8 -ErrorAction Stop
    $attackPathCSVFileName = $fixedOutputNames.AttackPaths
}

# Suppress warnings and errors during authentication
# https://learn.microsoft.com/en-us/powershell/azure/authenticate-interactive
Update-AzConfig -LoginExperienceV2 Off -DisplayBreakingChangeWarning $false -WarningAction SilentlyContinue -ErrorAction SilentlyContinue *>$null

# Check if user is already authenticated
$existingContext = Get-AzContext

if ($AllRunState -and $AllRunState.Context) {
    $expectedContext = $AllRunState.Context
    if (-not $existingContext -or [string]$existingContext.Account -ine $expectedContext.Account -or [string]$existingContext.Tenant.Id -ine $expectedContext.TenantId -or [string]$existingContext.Environment.ResourceManagerUrl -ine $expectedContext.ResourceManagerUrl) {
        throw 'Azure context changed during the all-export run. No further export was started.'
    }
}

if ($existingContext) {
    Write-Host "You are currently authenticated as: $($existingContext.Account) | Tenant: $(Get-AzTenant | Where-Object { $_.Id -eq $existingContext.Tenant.Id } | Select-Object -ExpandProperty Name) ($($existingContext.Tenant.Id))" -ForegroundColor Cyan

    $response = if ($AllRunState -and $AllRunState.Context) { 'Y' } else { Read-Host "Do you want to continue with this session? (Y/N)" }

    if ($response -match "^[Nn]$") {
        Disconnect-AzAccount -ErrorAction SilentlyContinue *>$null  
        Clear-AzContext -Scope Process -Force -ErrorAction SilentlyContinue *>$null
        $azContext = $null  # Force re-authentication
    } else {
        # Test if the session is valid by checking authentication against the specified tenant
        $sessionValid = $true
        $currentTenantId = $existingContext.Tenant.Id

        try {
            if (-not $existingContext) {
                throw "No valid session available."
            }

            # Request an Azure access token for tenant validation
            $resourceUrl = (Get-AzContext).Environment.ResourceManagerUrl
            $token = Get-AzAccessToken -ResourceUrl $resourceUrl -TenantId $currentTenantId -ErrorAction Stop

            if (-not $token) {
                throw "Session is invalid."
            }
        } catch {
            Write-Host "Existing session is invalid or expired. Re-authentication required." -ForegroundColor Yellow
            $sessionValid = $false
        }

        if ($sessionValid) {
            Write-Host "Proceeding with the existing session..." -ForegroundColor Green
            $azContext = $existingContext
        } else {
            # Force re-authentication
            Write-Host "Please log in to Azure..." -ForegroundColor Cyan
            try {
                $azContext = Connect-AzAccount -Environment $CloudEnvironment -TenantId $currentTenantId -ErrorAction Stop -WarningAction SilentlyContinue
                Write-Host "Re-authentication successful." -ForegroundColor Green
            } catch {
                Write-Host "Authentication failed. Exiting." -ForegroundColor Red
                exit 1
            }
        }
    }
}

# If no valid authentication context, log in first and select tenant
if (-not $azContext) {
    Write-Host "Please log in to Azure..." -ForegroundColor Cyan
    try {
        $azContext = Connect-AzAccount -Environment $CloudEnvironment -ErrorAction Stop -WarningAction SilentlyContinue
    } catch {
        Write-Host "Authentication failed. Exiting." -ForegroundColor Red
        exit 1
    }

    # Fetch available tenants after authentication
    try {
        $tenants = Get-AzTenant -WarningAction SilentlyContinue | Select-Object Id, Name
    } catch {
        Write-Host "Error retrieving tenant list. Please check your permissions." -ForegroundColor Red
        exit 1
    }

    if ($tenants.Count -eq 0) {
        Write-Host "No tenants found. Exiting." -ForegroundColor Red
        exit 1
    }

    # If only one tenant is available, automatically select it
    if ($tenants.Count -eq 1) {
        $tenantId = $tenants[0].Id
    } else {
        # Display available tenants for selection
        Write-Host "`nAvailable Tenants:" -ForegroundColor Cyan
        for ($i = 0; $i -lt $tenants.Count; $i++) {
            Write-Host ("[{0}] {1} ({2})" -f ($i + 1), $tenants[$i].Name, $tenants[$i].Id)
        }

        # Ask user to select a tenant
        $selectedTenantIndex = Read-Host "`nEnter the number of the tenant you want to use"

        # Validate selection. Cast to [int] before range checks so the comparison is numeric,
        # not lexicographic — otherwise "2" -le "12" is False and valid input is rejected when
        # there are 10+ tenants (issue #5).
        if ($selectedTenantIndex -notmatch '^\d+$') {
            Write-Host "Invalid selection. Exiting." -ForegroundColor Red
            exit 1
        }
        $selectedTenantIndex = [int]$selectedTenantIndex
        if ($selectedTenantIndex -lt 1 -or $selectedTenantIndex -gt $tenants.Count) {
            Write-Host "Invalid selection. Exiting." -ForegroundColor Red
            exit 1
        }
        $tenantId   = $tenants[$selectedTenantIndex - 1].Id
        $tenantName = $tenants[$selectedTenantIndex - 1].Name

        if ($existingContext -and $tenantId -ne $existingContext.Tenant.Id) {
            Write-Host "Re-authenticating to selected tenant: $tenantName ($tenantId) | Current Tenant $($existingContext.Tenant.Name) ($($existingContext.Tenant.Id))" -ForegroundColor Yellow
            try {
                Disconnect-AzAccount -ErrorAction SilentlyContinue *>$null  # Ensure clean logout
                $azContext = Connect-AzAccount -Environment $CloudEnvironment -TenantId $tenantId -ErrorAction Stop -WarningAction SilentlyContinue
            } catch {
                Write-Host "Authentication to selected tenant failed. Exiting." -ForegroundColor Red
                exit 1
            }
            Write-Host "Successfully authenticated to: $tenantName ($tenantId)" -ForegroundColor Green
        } else {
            Write-Host "No re-authentication required. Proceeding with current session...$tenantName ($tenantId)" -ForegroundColor Cyan
        }
    }
}
else {
    $tenantId = $existingContext.Tenant.Id
}

# Display Tenant Information
$tenantName = (Get-AzTenant -WarningAction SilentlyContinue | Where-Object { $_.Id -eq $tenantId } | Select-Object -ExpandProperty Name)

Write-Host "Current tenant: $tenantName ($tenantId)" -ForegroundColor Cyan

if ($AllRunState) {
    $currentContext = Get-AzContext
    $currentIdentity = [ordered]@{
        Account=[string]$currentContext.Account
        TenantId=[string]$currentContext.Tenant.Id
        ResourceManagerUrl=[string]$currentContext.Environment.ResourceManagerUrl
    }
    if ($AllRunState.Context -and ($currentIdentity.Account -ine $AllRunState.Context.Account -or $currentIdentity.TenantId -ine $AllRunState.Context.TenantId -or $currentIdentity.ResourceManagerUrl -ine $AllRunState.Context.ResourceManagerUrl)) {
        throw 'Azure identity changed during authentication. No further export was started.'
    }
    $AllRunState.Context = $currentIdentity
}

# Retrieve subscriptions for the selected tenant
if ($parameters.SubscriptionIds -contains '*') {
    Write-Host "Retrieving available subscriptions for the selected tenant ($tenantId)..."
    try {
        $SubscriptionIds = (Get-AzSubscription -TenantId $tenantId -WarningAction SilentlyContinue | Select-Object -ExpandProperty Id)
        if (-Not $SubscriptionIds) {
            Write-Host "Error: No available subscriptions found for tenant $tenantId." -ForegroundColor Red
            exit 1
        }
    } catch {
        Write-Host "Error retrieving subscriptions for tenant $tenantId. Please check your access permissions." -ForegroundColor Red
        exit 1
    }
} else {
    $SubscriptionIds = $parameters.SubscriptionIds
}

# ============================================================================
# Pre-flight: classify subscriptions to avoid querying ones that can't return
# MCSB-aligned data. Three batched ARG queries (~3s) bucket each subscription:
#   - MCSB enabled (ascScore present)              -> queryable, goes through the per-sub loop
#   - MCSB not assigned                            -> Defender registered but MCSB compliance standard not assigned; skip
#   - Defender Foundational CSPM not enabled       -> no Microsoft.Security/* resources exist; skip
#   - No access (pre-flight)                       -> sub not visible at ARM at all (no RBAC); skip
# Failures are non-fatal: on any error we fall back to querying every input
# subscription (existing behavior).
# ============================================================================
$exportLabel = if ($IsRiskBased) { 'Risk-based recommendations + attack paths' }
    elseif ($IsEntitlements) { 'Entitlements' }
    elseif ((Get-ExportFileName ([string]$parameters.QueryFile)) -match '^MCSB') { 'Regulatory compliance - MCSB' }
    else { 'Classic recommendations' }
$exportStep = if ($AllRunState -and $AllRunState.Step) { ' {0}/{1}' -f $AllRunState.Step, $AllRunState.Total } else { '' }
Write-Host ''
Write-Host ('=== Export{0}: {1} ({2}) ===' -f $exportStep, $exportLabel, (Get-ExportFileName $ParameterFile)) -ForegroundColor Cyan
$AllInputSubscriptionIds  = @($SubscriptionIds)
$totalInputSubscriptions  = $AllInputSubscriptionIds.Count
if ($IsRiskBased) {
    foreach ($inputSubscriptionId in $AllInputSubscriptionIds) {
        try { $null = [guid][string]$inputSubscriptionId } catch {
            throw "Invalid subscription ID for risk-based export: $inputSubscriptionId"
        }
    }
    $portalBaseUrl = if ($CloudEnvironment -eq 'AzureUSGovernment') { 'https://portal.azure.us' } else { 'https://portal.azure.com' }
    $policyScope = [uri]::EscapeDataString((ConvertTo-Json -InputObject $AllInputSubscriptionIds -Compress))
    $kqlQuery = $kqlQuery.Replace('__ESA_PORTAL_BASE_URL__', $portalBaseUrl).Replace('__ESA_POLICY_SCOPE__', $policyScope)
    if ($attackPathQuery) { $attackPathQuery = $attackPathQuery.Replace('__ESA_PORTAL_BASE_URL__', $portalBaseUrl) }
    Write-Host "Risk-based export: querying requested subscriptions" -ForegroundColor Cyan
}


$subsDefenderCspm       = @()
$subsNoDefenderCspm     = @()
$subsUnknownCspm        = @()
$cspmPlanRows           = @()
$riskPreflightSucceeded = $false
if ($IsRiskBased -and $totalInputSubscriptions -gt 0) {
    Write-Host ("Pre-flight: checking Defender CSPM on {0} subscription(s)..." -f $totalInputSubscriptions) -ForegroundColor Cyan
    $cspmPlanRows = @(Get-EsaCspmSubscriptionPlans -SubscriptionIds $AllInputSubscriptionIds)
    $subsDefenderCspm = @($cspmPlanRows | Where-Object cspmPlanState -eq 'Enabled' | ForEach-Object subscriptionId)
    $subsNoDefenderCspm = @($cspmPlanRows | Where-Object cspmPlanState -eq 'Disabled' | ForEach-Object subscriptionId)
    $subsUnknownCspm = @($cspmPlanRows | Where-Object cspmPlanState -eq 'Unknown' | ForEach-Object subscriptionId)
    $riskPreflightSucceeded = @($cspmPlanRows | Where-Object planEvidence -eq 'QueryFailed').Count -eq 0
    Write-Host ("  Defender CSPM confirmed enabled:           {0}" -f $subsDefenderCspm.Count) -ForegroundColor Green
    if ($subsNoDefenderCspm.Count -gt 0) { Write-Host ("  Defender CSPM confirmed Free, still queried: {0}" -f $subsNoDefenderCspm.Count) -ForegroundColor Yellow }
    if ($subsUnknownCspm.Count -gt 0) { Write-Host ("  Defender CSPM status unknown, still queried: {0}" -f $subsUnknownCspm.Count) -ForegroundColor Yellow }
    Write-Host ""
}
$subsMcsbNotEnabled       = @()  # securityresources visible but no ascScore (MCSB compliance standard not assigned)
$subsNoSecurityVisibility = @()  # zero securityresources visible (Defender Foundational CSPM not enabled on the sub)
$subsNoSubscriptionAccess = @()  # subscription not visible at ARM at all (no RBAC)
$preflightSucceeded       = $false

# The MCSB pre-flight classifies subscriptions for the findings pipeline and
# restricts the query loop to MCSB-enabled subscriptions. It is intentionally
# SKIPPED in entitlements mode: the plans/licensing export wants every visible
# subscription (a Free-tier plan is exactly the data we are capturing).
if ($totalInputSubscriptions -gt 0 -and -not $IsEntitlements -and -not $IsRiskBased) {
    Write-Host ""
    Write-Host ("Pre-flight: classifying {0} subscription(s)..." -f $totalInputSubscriptions) -ForegroundColor Cyan
    $preflightStartTime = Get-Date
    try {
        # Probe 1: subs visible at ARM (Reader or higher)
        $r1 = Search-AzGraph -Subscription $AllInputSubscriptionIds -Query "resourcecontainers | where type == 'microsoft.resources/subscriptions' | distinct subscriptionId" -First 1000 -ErrorAction Stop
        $visibleArmIds = if ($r1.PSObject.Properties.Name -contains 'Data') { @(@($r1.Data).subscriptionId) } else { @(@($r1).subscriptionId) }

        # Probe 2: subs with at least one securityresources entry (Security Reader)
        $r2 = Search-AzGraph -Subscription $AllInputSubscriptionIds -Query "securityresources | distinct subscriptionId" -First 1000 -ErrorAction Stop
        $secVisibleIds = if ($r2.PSObject.Properties.Name -contains 'Data') { @(@($r2.Data).subscriptionId) } else { @(@($r2).subscriptionId) }

        # Probe 3: subs with the MCSB ascScore baseline
        $r3 = Search-AzGraph -Subscription $AllInputSubscriptionIds -Query "securityresources | where type == 'microsoft.security/securescores' and name == 'ascScore' | distinct subscriptionId" -First 1000 -ErrorAction Stop
        $mcsbReadyIds = if ($r3.PSObject.Properties.Name -contains 'Data') { @(@($r3.Data).subscriptionId) } else { @(@($r3).subscriptionId) }

        # Bucket every input sub. Order matters: ascScore set is the strictest
        # so we check it first; everything else falls through to the relevant
        # 'why was this skipped' bucket.
        $subsMcsbEnabled          = @($AllInputSubscriptionIds | Where-Object { $_ -in $mcsbReadyIds })
        $subsMcsbNotEnabled       = @($AllInputSubscriptionIds | Where-Object { $_ -in $secVisibleIds  -and $_ -notin $mcsbReadyIds })
        $subsNoSecurityVisibility = @($AllInputSubscriptionIds | Where-Object { $_ -in $visibleArmIds  -and $_ -notin $secVisibleIds })
        $subsNoSubscriptionAccess = @($AllInputSubscriptionIds | Where-Object { $_ -notin $visibleArmIds })

        $preflightDuration  = ((Get-Date) - $preflightStartTime).TotalSeconds
        $preflightSucceeded = $true
        Write-Host ("Pre-flight complete in {0:N1}s" -f $preflightDuration) -ForegroundColor DarkGray
        Write-Host ("  Subscriptions with Secure Score data, will query: {0}" -f $subsMcsbEnabled.Count) -ForegroundColor Green
        if ($subsMcsbNotEnabled.Count       -gt 0) { Write-Host ("  MCSB not assigned, skipped:                {0}" -f $subsMcsbNotEnabled.Count)       -ForegroundColor Yellow }
        if ($subsNoSecurityVisibility.Count -gt 0) { Write-Host ("  Defender Foundational CSPM not enabled:    {0}" -f $subsNoSecurityVisibility.Count) -ForegroundColor Yellow }
        if ($subsNoSubscriptionAccess.Count -gt 0) { Write-Host ("  No access (pre-flight), skipped:           {0}" -f $subsNoSubscriptionAccess.Count) -ForegroundColor Red }

        # Restrict the per-sub loop to MCSB-enabled subscriptions only.
        $SubscriptionIds = $subsMcsbEnabled
    } catch {
        Write-Host ("Pre-flight failed; will query all {0} input subscription(s). Reason: {1}" -f $totalInputSubscriptions, $_.Exception.Message) -ForegroundColor Yellow
    }
    Write-Host ""
}

# Define file names
if ($AllRunState -and -not $AllRunState.Timestamp) { $AllRunState.Timestamp = Get-Date -Format "yyyyMMdd_HHmmss" }
$Timestamp = if ($AllRunState) { $AllRunState.Timestamp } else { Get-Date -Format "yyyyMMdd_HHmmss" }
$BaseFileName = Get-ExportBaseName $fixedOutputNames.Primary
$FileExtension = '.csv'
$TempOutputFile = "$BaseFileName`_$Timestamp.incomplete"        # Temporary file used while the script is running
$FinalOutputFile = "$BaseFileName`_$Timestamp$FileExtension"    # Final output file for Power BI import
$FailedSubscriptionsFile = "$BaseFileName`_$Timestamp.failed"   # Log file containing failed subscriptions and errors
$ReportFile = "$BaseFileName`_$Timestamp.report.txt"            # Auto-generated end-of-run summary report

if ($IsRiskBased -or $AllRunState) {
    $outputDirectory = if ($AllRunState) { $AllRunState.OutputDirectory } else { (Get-Location).ProviderPath }
    $TempOutputFile = Join-Path $outputDirectory $TempOutputFile
    $FinalOutputFile = Join-Path $outputDirectory $FinalOutputFile
    $FailedSubscriptionsFile = Join-Path $outputDirectory $FailedSubscriptionsFile
    $ReportFile = Join-Path $outputDirectory $ReportFile
}
if ($IsRiskBased -and $cspmPlanRows.Count -gt 0) {
    $cspmPlanFile = Join-Path $outputDirectory ((Get-ExportBaseName $fixedOutputNames.CspmPlans) + "_$Timestamp.csv")
    $cspmPlanRows | Export-Csv -LiteralPath $cspmPlanFile -Encoding utf8 -ErrorAction Stop
    Write-Host "CSPM subscription-plan sidecar saved: $cspmPlanFile" -ForegroundColor Green
}

$PageSize = 1000 # Maximum allowed value is 1000. Do not change!
$SubscriptionCount = 0
$secureScoresList = @()  

# Subscription tracking for end-of-run summary statistics. Populated after the
# common aggregation step from each worker's per-subscription return object.
$subsSuccessful     = @()  # Returned data
$subsNoData         = @()  # Returned 0 records (DfC possibly not onboarded)
$subsPermissionFail = @()  # AuthorizationFailed / Forbidden / AccessDenied
$subsOtherFail      = @()  # Gateway timeout after retries, other errors

# Secure score sub-tracking. Distinguishes between subs that returned a score,
# subs that returned no securescores resource, and subs where the query errored.
$subsWithSecureScore    = @()
$subsNoSecureScore      = @()
$subsSecureScoreFailed  = @()

# Delete all .incomplete files before starting a new export
$incompleteFiles = if (-not $IsRiskBased -and -not $AllRunState) { Get-ChildItem -Path $PSScriptRoot -Filter "*.incomplete" } else { @() }

if ($incompleteFiles) {
    Write-Host "Deleting all previous .incomplete files..." -ForegroundColor Yellow
    $incompleteFiles | ForEach-Object { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
}

# ============================================================================
# Helper functions (used by the serial path; the parallel worker contains
# functionally equivalent inline copies because ThreadJobs run in isolated
# runspaces. Keep the two implementations in sync.)
# ============================================================================













# ============================================================================
# Entitlements export (Mode = "Entitlements")
#
# Two optional licensing exports that make the ESA roadmap's licensing guidance
# precise (owned vs. buy vs. enable-a-Defender-plan). Both are best-effort and
# independent: a failure in one still writes the other. The output CSV headers
# are the ones the ESA data-prep pipeline auto-detects by column name, so the
# customer can hand the files back with no further editing.
#   1. Defender for Cloud plans   -> Azure Resource Graph (Microsoft.Security/pricings)
#   2. Microsoft 365 licensing    -> Microsoft Graph (/v1.0/subscribedSkus)
# ============================================================================

# Best-effort friendly names for common Microsoft 365 / security SKUs. Microsoft
# Graph subscribedSkus returns only the skuPartNumber; this map adds a readable
# ProductName for the CSA. It is intentionally small and NON-authoritative -- any
# skuPartNumber not listed falls back to the skuPartNumber itself, which is the
# value the data-prep pipeline actually keys on, so an unmapped SKU is harmless.
$script:M365SkuFriendlyNames = @{
    'SPE_E5'                     = 'Microsoft 365 E5'
    'SPE_E3'                     = 'Microsoft 365 E3'
    'SPE_F1'                     = 'Microsoft 365 F3'
    'ENTERPRISEPREMIUM'          = 'Office 365 E5'
    'ENTERPRISEPACK'             = 'Office 365 E3'
    'STANDARDPACK'               = 'Office 365 E1'
    'DESKLESSPACK'               = 'Office 365 F3'
    'EMS'                        = 'Enterprise Mobility + Security E3'
    'EMSPREMIUM'                 = 'Enterprise Mobility + Security E5'
    'AAD_PREMIUM'                = 'Microsoft Entra ID P1'
    'AAD_PREMIUM_P2'             = 'Microsoft Entra ID P2'
    'IDENTITY_THREAT_PROTECTION' = 'Microsoft 365 E5 Security'
    'INFORMATION_PROTECTION_COMPLIANCE' = 'Microsoft 365 E5 Compliance'
    'ATP_ENTERPRISE'             = 'Microsoft Defender for Office 365 (Plan 1)'
    'THREAT_INTELLIGENCE'        = 'Microsoft Defender for Office 365 (Plan 2)'
    'ATA'                        = 'Microsoft Defender for Identity'
    'MDATP_XPLAT'                = 'Microsoft Defender for Endpoint'
    'WIN_DEF_ATP'                = 'Microsoft Defender for Endpoint (Plan 2)'
    'DEFENDER_ENDPOINT_P1'       = 'Microsoft Defender for Endpoint (Plan 1)'
    'MCAS'                       = 'Microsoft Defender for Cloud Apps'
    'ADALLOM_STANDALONE'         = 'Microsoft Defender for Cloud Apps'
    'M365_SECURITY_COMPLIANCE_FOR_FLW' = 'Microsoft 365 F5 Security + Compliance'
    'SPE_F5_SEC'                 = 'Microsoft 365 F5 Security'
    'SPE_E5_CALPACK'             = 'Microsoft 365 E5 Compliance and Security'
    'Microsoft_365_Copilot'      = 'Microsoft 365 Copilot'
    'FLOW_FREE'                  = 'Microsoft Power Automate Free'
    'POWER_BI_STANDARD'          = 'Power BI (free)'
    'POWER_BI_PRO'               = 'Power BI Pro'
    'MICROSOFT_BUSINESS_CENTER'  = 'Microsoft Business Center'
    'RIGHTSMANAGEMENT'           = 'Azure Information Protection Plan 1'
    'EXCHANGESTANDARD'           = 'Exchange Online (Plan 1)'
    'EXCHANGEENTERPRISE'         = 'Exchange Online (Plan 2)'
}







# ----------------------------------------------------------------------------
# Entitlements mode: run the two exports, write a report, and exit before the
# findings pipeline. All authentication, tenant selection, and subscription
# resolution above is shared with the findings path; only this branch differs.
# ----------------------------------------------------------------------------
if ($IsEntitlements) {
    $graphResource = if ($CloudEnvironment -eq 'AzureUSGovernment') { 'https://graph.microsoft.us' } else { 'https://graph.microsoft.com' }

    $plansBaseName   = Get-ExportBaseName $fixedOutputNames.DefenderPlans
    $licenseBaseName = Get-ExportBaseName $fixedOutputNames.LicenseInventory
    $plansOutputFile   = "$plansBaseName`_$Timestamp.csv"
    $licenseOutputFile = "$licenseBaseName`_$Timestamp.csv"
    $entReportFile     = "Entitlements_$Timestamp.report.txt"
    if ($AllRunState) {
        $plansOutputFile = Join-Path $AllRunState.OutputDirectory $plansOutputFile
        $licenseOutputFile = Join-Path $AllRunState.OutputDirectory $licenseOutputFile
        $entReportFile = Join-Path $AllRunState.OutputDirectory $entReportFile
    }

    # Which exports to run (default: both).
    $doPlans = $true
    if ($null -ne $parameters.ExportDefenderPlans) {
        try { $doPlans = [bool]::Parse([string]$parameters.ExportDefenderPlans) } catch { $doPlans = $true }
    }
    $doLicense = $true
    if ($null -ne $parameters.ExportLicenseInventory) {
        try { $doLicense = [bool]::Parse([string]$parameters.ExportLicenseInventory) } catch { $doLicense = $true }
    }

    Write-Host ""
    Write-Host ("Entitlements export mode. Tenant: {0} ({1})" -f $tenantName, $tenantId) -ForegroundColor Cyan
    Write-Host ("Subscriptions in scope: {0}" -f @($SubscriptionIds).Count) -ForegroundColor Cyan
    Write-Host ""

    $planRows    = $null
    $licenseRows = $null

    # --- 1. Defender for Cloud plans (Azure Resource Graph) ---
    if ($doPlans) {
        if (@($SubscriptionIds).Count -eq 0) {
            Write-Host "Skipping Defender for Cloud plans export: no subscriptions in scope." -ForegroundColor Yellow
        } else {
            Write-Host "Exporting Microsoft Defender for Cloud plans across all in-scope subscriptions..." -ForegroundColor Cyan
            try {
                $planRows = Export-EsaDefenderPlans -SubscriptionIds @($SubscriptionIds) -OutputFile $plansOutputFile
            } catch {
                Write-Host ("Warning: Defender for Cloud plans export failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
                $planRows = $null
            }
            if ($null -ne $planRows -and (Test-Path $plansOutputFile)) {
                $planSize = Get-FormattedFileSize -Bytes (Get-Item $plansOutputFile).Length
                Write-Host ("  Wrote {0} plan row(s) to {1} ({2})" -f @($planRows).Count, $plansOutputFile, $planSize) -ForegroundColor Green
            } else {
                Write-Host "  No Defender for Cloud plans were exported." -ForegroundColor Yellow
            }
        }
    } else {
        Write-Host "Defender for Cloud plans export disabled in the parameter file (ExportDefenderPlans: false)." -ForegroundColor DarkGray
    }

    Write-Host ""

    # --- 2. Microsoft 365 license inventory (Microsoft Graph) ---
    if ($doLicense) {
        Write-Host "Exporting Microsoft 365 license inventory (subscribedSkus) for the tenant..." -ForegroundColor Cyan
        try {
            $licenseRows = Export-EsaLicenseInventory -GraphResource $graphResource -TenantId $tenantId -OutputFile $licenseOutputFile
        } catch {
            Write-Host ("Warning: license inventory export failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
            $licenseRows = $null
        }
        if ($null -ne $licenseRows -and (Test-Path $licenseOutputFile)) {
            $licSize = Get-FormattedFileSize -Bytes (Get-Item $licenseOutputFile).Length
            Write-Host ("  Wrote {0} SKU row(s) to {1} ({2})" -f @($licenseRows).Count, $licenseOutputFile, $licSize) -ForegroundColor Green
        } else {
            Write-Host "  No license inventory was exported." -ForegroundColor Yellow
        }
    } else {
        Write-Host "License inventory export disabled in the parameter file (ExportLicenseInventory: false)." -ForegroundColor DarkGray
    }

    # --- Summary + report ---
    $EndTime = Get-Date
    $Duration = $EndTime - $StartTime
    $durationFormatted = "{0:D1}h {1:D2}m {2:D2}s" -f $Duration.Hours, $Duration.Minutes, $Duration.Seconds

    $planCount        = if ($planRows)    { @($planRows).Count }    else { 0 }
    $planSubsWithStd  = if ($planRows)    { @($planRows | Where-Object { $_.Enabled -eq 'Yes' } | ForEach-Object { $_.Scope } | Sort-Object -Unique).Count } else { 0 }
    $planSubsTotal    = if ($planRows)    { @($planRows | ForEach-Object { $_.Scope } | Sort-Object -Unique).Count } else { 0 }
    $licCount         = if ($licenseRows) { @($licenseRows).Count } else { 0 }
    $licOwned         = if ($licenseRows) { @($licenseRows | Where-Object { $_.Owned -eq 'Yes' }).Count } else { 0 }

    $separator = ('=' * 60)
    Write-Host ""
    Write-Host $separator -ForegroundColor Cyan
    Write-Host " ENTITLEMENTS EXPORT SUMMARY" -ForegroundColor Cyan
    Write-Host $separator -ForegroundColor Cyan
    Write-Host ("{0,-45}{1}" -f "Subscriptions in scope:", @($SubscriptionIds).Count)
    if ($doPlans) {
        Write-Host ("{0,-45}{1}" -f "Defender plan rows exported:", $planCount) -ForegroundColor Green
        Write-Host ("{0,-45}{1} of {2}" -f "Subscriptions with >=1 Standard plan:", $planSubsWithStd, $planSubsTotal)
    }
    if ($doLicense) {
        Write-Host ("{0,-45}{1}" -f "License SKUs exported:", $licCount) -ForegroundColor Green
        Write-Host ("{0,-45}{1}" -f "SKUs owned (units > 0):", $licOwned)
    }
    Write-Host ("{0,-45}{1}" -f "Script execution time:", $durationFormatted)
    Write-Host ""

    try {
        $r = @()
        $r += $separator
        $r += " Enterprise Security Assessment - Entitlements Export Report"
        $r += (" Generated: {0} UTC" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))
        $r += $separator
        $r += ""
        $r += "ENVIRONMENT"
        $r += ("  User:           {0}" -f (Get-AzContext).Account)
        $r += ("  Tenant:         {0} ({1})" -f $tenantName, $tenantId)
        $r += ("  Cloud:          {0}" -f $CloudEnvironment)
        $r += ("  Parameter File: {0}" -f $ParameterFile)
        $r += ("  Subscriptions:  {0} in scope" -f @($SubscriptionIds).Count)
        $r += ""
        $r += "OUTPUT FILES"
        if ($doPlans -and (Test-Path $plansOutputFile)) {
            $r += ("  Defender for Cloud plans:  {0} ({1} row(s))" -f $plansOutputFile, $planCount)
        } elseif ($doPlans) {
            $r += "  Defender for Cloud plans:  NOT WRITTEN (see warnings above)"
        }
        if ($doLicense -and (Test-Path $licenseOutputFile)) {
            $r += ("  M365 license inventory:    {0} ({1} row(s))" -f $licenseOutputFile, $licCount)
        } elseif ($doLicense) {
            $r += "  M365 license inventory:    NOT WRITTEN (see warnings above)"
        }
        $r += ("  Duration:                  {0}" -f $durationFormatted)
        $r += ""
        $r += "NOTES"
        $r += "  - These two files are OPTIONAL entitlement inputs for the ESA. They are"
        $r += "    auto-detected by their column headers, so you can rename them freely."
        $r += "  - Defender for Cloud plans are read per subscription; the Scope column holds"
        $r += "    each row's subscription ID. A plan enabled in N subscriptions appears on N rows."
        $r += "  - The M365 license inventory is tenant-wide (subscribedSkus)."
        $r += ""
        $r += "PERMISSIONS"
        $r += "  - Defender plans:      Reader or Security Reader on the subscriptions."
        $r += "  - License inventory:   directory read access (e.g. Global Reader or Directory.Read.All)."
        $r += ""
        $r += "REMINDER"
        $r += "  The entitlement files supplement, and do NOT replace, the required MDC and"
        $r += "  MCSB recommendation exports and the manual XDR / Purview exports."
        $r | Out-File -FilePath $entReportFile -Encoding UTF8
        Write-Host ("Entitlements report saved: {0}" -f $entReportFile) -ForegroundColor Green
    } catch {
        Write-Host ("Warning: failed to write entitlements report file: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }

    exit 0
}

# ============================================================================
# Shared queries and work items
# ============================================================================

$secureScoreQuery = @'
securityresources
| where type == "microsoft.security/securescores"
| where properties.environment == "Azure"
| extend subscriptionSecureScore = round(100 * bin((todouble(properties.score.current))/ todouble(properties.score.max), 0.001))
| where subscriptionSecureScore > 0
| project subscriptionSecureScore, subscriptionId
'@
if ($IsRiskBased) { $secureScoreQuery = $null }
$exportDefinitions = @([ordered]@{ Query=$kqlQuery; Columns=$riskExportColumns; IsAttackPath=$false })
if ($IsRiskBased) {
    $attackPathColumns = @(
        'attackPathId', 'attackPathResourceId', 'subscriptionId', 'subscriptionName', 'azurePortalAttackPathLink', 'displayName',
        'attackPathType', 'riskLevel', 'isPartialAttackPath', 'description',
        'entryPointId', 'entryPointName', 'entryPointType', 'entryPointResourceId',
        'targetId', 'targetName', 'targetType', 'targetResourceId',
        'attackStory', 'manualRemediationSteps', 'attackPathVersion', 'refreshInterval',
        'graphComponentJson', 'recommendationsJson', 'attackPathStepsJson',
        'mitreTacticsAndTechniquesJson', 'riskFactorsJson', 'entryPointJson', 'targetJson', 'recommendationCategoriesJson'
    )
    $exportDefinitions += [ordered]@{ Query=$attackPathQuery; Columns=$attackPathColumns; IsAttackPath=$true }
}

foreach ($exportDefinition in $exportDefinitions) {
$IsAttackPathExport = $exportDefinition.IsAttackPath
$kqlQuery = $exportDefinition.Query
$riskExportColumns = $exportDefinition.Columns
$exportStartTime = $StartTime
$queryOperationName = 'Recommendation query'
if ($IsAttackPathExport) {
    $exportStartTime = Get-Date
    $queryOperationName = 'Attack path query'
    $BaseFileName = Get-ExportBaseName $attackPathCSVFileName
    $FileExtension = (Get-ExportFileName $attackPathCSVFileName).Substring($BaseFileName.Length)
    $TempOutputFile = Join-Path $outputDirectory "$BaseFileName`_$Timestamp.incomplete"
    $FinalOutputFile = Join-Path $outputDirectory "$BaseFileName`_$Timestamp$FileExtension"
    $FailedSubscriptionsFile = Join-Path $outputDirectory "$BaseFileName`_$Timestamp.failed"
    $ReportFile = Join-Path $outputDirectory "$BaseFileName`_$Timestamp.report.txt"
    Write-Host 'Attack paths: querying requested subscriptions' -ForegroundColor Cyan
}
$subsSuccessful = @()
$subsNoData = @()
$subsPermissionFail = @()
$subsOtherFail = @()
$subsWithSecureScore = @()
$subsSecureScoreFailed = @()
$subsNoSecureScore = @()
$totalRecordsQuery = "$kqlQuery | summarize totalRecords = count()"

$workItems = @(for ($i = 0; $i -lt $SubscriptionIds.Count; $i++) {
    [ordered]@{
        Index          = $i + 1
        SubscriptionId = $SubscriptionIds[$i]
    }
})
$TotalSubscriptions = $workItems.Count
# Auto-size the worker pool when Parallel=true:
#   subscriptions <= 4 -> workers = subscriptions
#   subscriptions > 4  -> workers = ceil(subscriptions / 2), capped at 20
if ($Parallel -and $TotalSubscriptions -gt 0) {
    if ($TotalSubscriptions -le 4) {
        $ParallelWorkers = $TotalSubscriptions
    } else {
        $ParallelWorkers = [int][Math]::Min(20, [Math]::Ceiling($TotalSubscriptions / 2.0))
    }
}
$workerResults     = @()
$RunTempDirectory  = $null
$cleanupRunTempDirectory = $false

# ============================================================================
# Main execution: serial path (default) or parallel path (opt-in)
# ============================================================================
try {
    if ($ParallelWorkers -gt 1) {
        # ------------------------------------------------------------
        # Parallel execution path (ThreadJob + Search-AzGraph)
        #
        # ThreadJob workers run in separate runspaces inside the SAME process,
        # so they share Az session state. We force in-memory (process-scope)
        # context to avoid any disk autosave races, then explicitly Set-AzContext
        # in each worker as belt-and-suspenders. No bearer token capture, no
        # REST endpoint - the Az SDK handles auth, refresh, and pagination.
        # ------------------------------------------------------------

        $RunTempDirectory = Join-Path -Path (Get-Location).Path -ChildPath "$BaseFileName`_$Timestamp.parts"
        New-Item -ItemType Directory -Path $RunTempDirectory -Force | Out-Null

        # Make Az context process-scoped (in-memory only). Idempotent and safe.
        Disable-AzContextAutosave -Scope Process -ErrorAction SilentlyContinue | Out-Null
        $sharedContext = Get-AzContext
        if (-not $sharedContext) {
            throw "No Az context available; cannot proceed with parallel mode."
        }

        # Synchronized progress + live output queue.
        # EXPERIMENTAL: workers enqueue each output line into LiveQueue as it
        # happens; the main loop drains the queue every tick and prints lines
        # immediately. Lines from different subs may interleave, but each line
        # carries the subscription ID so output stays parseable. CSV merge
        # still happens in submission order (separate concern).
        # WorkerStatus carries a short live-progress label per in-flight sub
        # (e.g. "page 3/14"); the main thread folds it into Write-Progress.
        $progressState = [hashtable]::Synchronized(@{
            Completed    = 0
            Total        = $TotalSubscriptions
            LiveQueue    = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
            WorkerStatus = @{}   # int Index -> string  (short live label)
        })

        # Auto-detect which ThreadJob module to import (Start-ThreadJob may be
        # provided by either the gallery 'ThreadJob' module or the built-in
        # 'Microsoft.PowerShell.ThreadJob' module that ships with PowerShell 7).
        $threadJobModuleName = if (Get-Module -ListAvailable -Name 'ThreadJob' -ErrorAction SilentlyContinue) {
            'ThreadJob'
        } elseif (Get-Module -ListAvailable -Name 'Microsoft.PowerShell.ThreadJob' -ErrorAction SilentlyContinue) {
            'Microsoft.PowerShell.ThreadJob'
        } else {
            $null
        }
        if ($threadJobModuleName) {
            Import-Module $threadJobModuleName -ErrorAction Stop | Out-Null
        } elseif (-not (Get-Command -Name Start-ThreadJob -ErrorAction SilentlyContinue)) {
            throw "Start-ThreadJob cmdlet is not available and no ThreadJob module was found."
        }

        Write-Host "Starting parallel export with $ParallelWorkers workers across $TotalSubscriptions subscriptions..." -ForegroundColor Cyan
        Write-Host "Informational: parallel mode is an EXPERIMENTAL feature." -ForegroundColor DarkGray

        # InitializationScript runs once per worker runspace. We use it to import
        # the Az modules (so Search-AzGraph is available) and to define a small
        # retry helper that mirrors the serial path's Invoke-SearchAzGraphWithRetry.
        # Function names are kept distinct ('Worker*') so they can't collide with
        # the parent's helpers if PS happens to share scope.
        $initScript = {
            Import-Module Az.Accounts -ErrorAction Stop | Out-Null
            Import-Module Az.ResourceGraph -ErrorAction Stop | Out-Null

            function Get-WorkerRGErrorCode {
                param([Parameter(Mandatory)] $ErrorRecord)
                $rawContent = $null
                if ($ErrorRecord.Exception -and $ErrorRecord.Exception.PSObject.Properties['Response'] `
                    -and $ErrorRecord.Exception.Response -and $ErrorRecord.Exception.Response.PSObject.Properties['Content']) {
                    $rawContent = $ErrorRecord.Exception.Response.Content
                }
                if (-not $rawContent) { return "Unknown" }
                try {
                    $details = $rawContent | ConvertFrom-Json -ErrorAction Stop
                    if ($details -and $details.error -and $details.error.code) {
                        return [string]$details.error.code
                    }
                } catch { }
                return "Unknown"
            }

            function Test-WorkerRetriableRGError {
                param(
                    [Parameter(Mandatory)] $ErrorRecord,
                    [string] $ErrorCode = "Unknown"
                )
                if ($ErrorCode -in @("GatewayTimeout", "InternalServerError", "ServiceUnavailable", "RateLimiting", "TooManyRequests")) {
                    return $true
                }
                $errorText = $ErrorRecord | Out-String
                if ($errorText -match "RateLimiting|TooManyRequests|throttled") { return $true }
                $exception = $ErrorRecord.Exception
                while ($exception) {
                    if ($exception -is [System.TimeoutException] -or
                        $exception -is [System.Threading.Tasks.TaskCanceledException] -or
                        $exception -is [System.OperationCanceledException] -or
                        $exception -is [System.Net.Http.HttpRequestException] -or
                        $exception -is [System.IO.IOException]) {
                        return $true
                    }
                    $exception = $exception.InnerException
                }
                return ($errorText -match "task was canceled|timed out|connection reset by peer|ssl connection could not be established|error while copying content to a stream")
            }

            function Invoke-WorkerSearchAzGraph {
                param(
                    [Parameter(Mandatory)] [string] $SubscriptionId,
                    [Parameter(Mandatory)] [string] $Query,
                    [Parameter(Mandatory)] [int]    $First,
                    [int]    $Skip = 0,
                    [string] $OperationName = "Resource Graph query",
                    [System.Collections.Generic.List[string]] $OutputBuffer
                )
                $maxRetries                 = 3
                $retryDelaySeconds          = 2
                $rateLimitMaxRetries        = 10
                $rateLimitRetryDelaySeconds = 5
                $retryCount                 = 0

                while ($true) {
                    try {
                        if ($Skip -gt 0) {
                            $response = Search-AzGraph -Query $Query -Subscription $SubscriptionId -First $First -Skip $Skip -ErrorAction Stop
                        } else {
                            $response = Search-AzGraph -Query $Query -Subscription $SubscriptionId -First $First -ErrorAction Stop
                        }
                        # Search-AzGraph (Az.ResourceGraph >= 0.10.0) returns a PSResourceGraphResponse<PSObject>
                        # wrapper with rows under .Data; older versions returned a flat PSObject[].
                        # Normalize so callers always see an array of rows.
                        $result = if ($null -eq $response) {
                            @()
                        } elseif ($response.PSObject.Properties.Name -contains 'Data') {
                            @($response.Data)
                        } else {
                            @($response)
                        }
                        return [pscustomobject]@{
                            Succeeded    = $true
                            Result       = $result
                            ErrorMessage = $null
                            ErrorCode    = $null
                        }
                    } catch {
                        $errorRecord  = $_
                        $errorMessage = $errorRecord | Format-List -Force | Out-String
                        $errorCode    = Get-WorkerRGErrorCode -ErrorRecord $errorRecord
                        $isRetriable  = Test-WorkerRetriableRGError -ErrorRecord $errorRecord -ErrorCode $errorCode
                        $isRateLimited = ($errorCode -in @("RateLimiting", "TooManyRequests")) -or
                                         (($errorRecord | Out-String) -match "RateLimiting|TooManyRequests|throttled")
                        $retryLimit   = if ($isRateLimited) { $rateLimitMaxRetries } else { $maxRetries }

                        if (-not $isRetriable -or $retryCount -ge $retryLimit) {
                            return [pscustomobject]@{
                                Succeeded    = $false
                                Result       = @()
                                ErrorMessage = $errorMessage
                                ErrorCode    = $errorCode
                            }
                        }

                        $retryCount++
                        $backoffDelay = if ($isRateLimited) {
                            $rateLimitRetryDelaySeconds * $retryCount
                        } else {
                            [math]::Pow(2, $retryCount) * $retryDelaySeconds
                        }
                        $reason = if ([string]::IsNullOrWhiteSpace($errorCode)) { "Unknown" } else { $errorCode }
                        # Skip the first rate-limit warning (the first retry almost
                        # always succeeds). Surface it only from attempt 2 onwards.
                        if (-not ($isRateLimited -and $retryCount -eq 1)) {
                            $msg = "Warning: $OperationName for subscription $SubscriptionId hit $reason. Retrying in $backoffDelay seconds... (Attempt $retryCount of $retryLimit)"
                            if ($OutputBuffer) { $OutputBuffer.Add($msg) | Out-Null } else { Write-Host $msg -ForegroundColor Yellow }
                        }
                        Start-Sleep -Seconds $backoffDelay
                    }
                }
            }
        }

        $workerScript = {
            param(
                $work, $sharedContext, $kql, $ssQuery, $countQuery,
                $pageSize, $runTempDir, $progress, $exportColumns, $queryOperationName
            )

            # Belt-and-suspenders: explicitly set the Az context in this worker's
            # runspace. Disable-AzContextAutosave -Scope Process in the parent
            # already shares context, but Set-AzContext makes it deterministic.
            Set-AzContext -Context $sharedContext -ErrorAction Stop | Out-Null

            $subscriptionId    = $work.SubscriptionId
            $subscriptionIndex = $work.Index
            $csvFragment       = Join-Path $runTempDir ("{0:D6}_{1}.csv"    -f $subscriptionIndex, $subscriptionId)
            $failedFragment    = Join-Path $runTempDir ("{0:D6}_{1}.failed" -f $subscriptionIndex, $subscriptionId)
            $secureScore        = $null
            $retrievedRecords   = 0
            $totalRecords       = 0
            $subscriptionFailed = $false
            $failureMessage     = $null

            # EXPERIMENTAL live-output mode: workers enqueue each line into a
            # shared ConcurrentQueue as it happens, and the main loop prints
            # them out interleaved. We retain a local list ($outputBuffer) only
            # because Invoke-WorkerSearchAzGraph still expects a List[string]
            # for retry warnings - we drain it into the queue after each call.
            $outputBuffer = New-Object 'System.Collections.Generic.List[string]'
            $emitLine = {
                param($line)
                $progress.LiveQueue.Enqueue($line)
            }
            $drainBuffer = {
                if ($outputBuffer.Count -gt 0) {
                    foreach ($l in $outputBuffer) { $progress.LiveQueue.Enqueue($l) }
                    $outputBuffer.Clear()
                }
            }
            & $emitLine ("[{0}/{1}] Querying subscription: {2}" -f $subscriptionIndex, $progress.Total, $subscriptionId)

            # Tiny helper: update this sub's live status in the shared progress
            # dict. Main thread reads this and renders it into Write-Progress.
            $setStatus = {
                param($label)
                [System.Threading.Monitor]::Enter($progress.SyncRoot)
                try { $progress.WorkerStatus[$subscriptionIndex] = $label }
                finally { [System.Threading.Monitor]::Exit($progress.SyncRoot) }
            }
            if ($ssQuery) { & $setStatus 'secscore' }

            # Secure score (best-effort). Track outcome so the end-of-run
            # summary can distinguish 'no securescores resource' from 'query
            # failed' - both leave $secureScore = $null otherwise.
            $secureScoreError = $null
            try {
                if ($ssQuery) {
                    $ssResult = Invoke-WorkerSearchAzGraph -SubscriptionId $subscriptionId -Query $ssQuery -First 1 -OperationName "Secure score query" -OutputBuffer $outputBuffer
                    if ($ssResult.Succeeded -and $ssResult.Result.Count -gt 0 -and $ssResult.Result[0].subscriptionSecureScore) {
                        $secureScore = [double]$ssResult.Result[0].subscriptionSecureScore
                    } elseif (-not $ssResult.Succeeded) {
                        $secureScoreError = $ssResult.ErrorMessage
                    }
                }
            } catch {
                $secureScoreError = $_.Exception.Message
            }
            & $drainBuffer

            & $setStatus 'count'

            # Total records (best-effort)
            $countResult = Invoke-WorkerSearchAzGraph -SubscriptionId $subscriptionId -Query $countQuery -First 1 -OperationName "Record count query" -OutputBuffer $outputBuffer
            if ($countResult.Succeeded -and $countResult.Result.Count -gt 0 -and $countResult.Result[0].totalRecords) {
                $totalRecords = [int64]$countResult.Result[0].totalRecords
            }
            & $drainBuffer
            $totalPages = if ($totalRecords -gt 0) { [int][Math]::Ceiling($totalRecords / [double]$pageSize) } else { 1 }
            $currentPage = 0

            # Page through results
            $skip = 0
            while ($true) {
                $currentPage++
                & $setStatus ("page {0}/{1}" -f $currentPage, $totalPages)
                $pageResult = Invoke-WorkerSearchAzGraph -SubscriptionId $subscriptionId -Query $kql -First $pageSize -Skip $skip -OperationName $queryOperationName -OutputBuffer $outputBuffer
                & $drainBuffer
                if (-not $pageResult.Succeeded) {
                    & $emitLine "Warning: Error executing query for subscription $subscriptionId"
                    Add-Content -Path $failedFragment -Value "Subscription ID: $subscriptionId - Error: $($pageResult.ErrorMessage)" -Encoding UTF8
                    $subscriptionFailed = $true
                    $failureMessage = $pageResult.ErrorMessage
                    break
                }

                $batch = $pageResult.Result
                $batchCount = $batch.Count
                if ($batchCount -eq 0) {
                    & $emitLine "Subscription $subscriptionId - Retrieved 0 records"
                    break
                }

                $batch | ForEach-Object {
                    $exportRow = [ordered]@{}
                    $columns = if ($exportColumns) { $exportColumns } else { @($_.PSObject.Properties.Name) }
                    foreach ($column in $columns) {
                        $value = $_.$column
                        $exportRow[$column] = if ($value -is [datetime]) { $value.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ") } else { $value }
                    }
                    $exportRow
                } | Export-Csv -Path $csvFragment -Append

                $retrievedRecords += $batchCount
                $skip += $pageSize
                $remainingRecords = $totalRecords - $retrievedRecords
                if ($remainingRecords -lt 0) { $remainingRecords = 0 }
                & $emitLine "Subscription $subscriptionId - Retrieved $batchCount records, remaining: $remainingRecords"

                if ($batchCount -lt $pageSize) { break }
            }

            # Mark this sub complete and clear its WorkerStatus entry. No
            # buffered block to hand off in live-output mode.
            [System.Threading.Monitor]::Enter($progress.SyncRoot)
            try {
                $progress.Completed++
                [void]$progress.WorkerStatus.Remove($subscriptionIndex)
            } finally {
                [System.Threading.Monitor]::Exit($progress.SyncRoot)
            }

            [pscustomobject]@{
                SubscriptionId    = $subscriptionId
                Index             = $subscriptionIndex
                SecureScore       = $secureScore
                SecureScoreError  = $secureScoreError
                RetrievedRecords  = $retrievedRecords
                Failed            = $subscriptionFailed
                FailureMessage    = $failureMessage
                CsvPath           = if (Test-Path $csvFragment) { $csvFragment } else { $null }
                FailedPath        = if (Test-Path $failedFragment) { $failedFragment } else { $null }
            }
        }

        # Submit all jobs
        $jobs = foreach ($work in $workItems) {
            Start-ThreadJob -ThrottleLimit $ParallelWorkers `
                -InitializationScript $initScript `
                -ScriptBlock $workerScript `
                -ArgumentList @($work, $sharedContext, $kqlQuery, $secureScoreQuery, $totalRecordsQuery, $PageSize, $RunTempDirectory, $progressState, $riskExportColumns, $queryOperationName)
        }

        # Drain output live while jobs run.
        #
        # EXPERIMENTAL live-output mode: workers enqueue each output line into
        # $progressState.LiveQueue as it happens. This loop drains the queue
        # every tick and prints lines immediately. Lines from different subs
        # may interleave, but each line carries the subscription ID so output
        # stays parseable. CSV merge still happens in submission order.
        $workerResults    = @()
        $progressActivity = "Querying $TotalSubscriptions subscriptions"

        $printLine = {
            param($line)
            if ($line -match '^Warning:') {
                Write-Host $line -ForegroundColor Yellow
            } elseif ($line -match '- Retrieved 0 records') {
                Write-Host $line -ForegroundColor Yellow
            } elseif ($line -match '- Retrieved') {
                Write-Host $line -ForegroundColor Green
            } else {
                Write-Host $line
            }
        }

        while ($true) {
            $workerResults += @($jobs | Receive-Job)

            # Drain the live queue.
            $line = $null
            while ($progressState.LiveQueue.TryDequeue([ref]$line)) {
                & $printLine $line
            }

            # Update progress bar. WorkerStatus is read under lock and folded
            # into the status string so the user sees live per-worker page
            # progress (e.g. "in-flight: #2(3/14), #3(5/12)").
            $running   = @($jobs | Where-Object { $_.State -in @('Running','NotStarted') })
            $inFlight  = @($jobs | Where-Object { $_.State -eq 'Running' }).Count
            $done      = $progressState.Completed
            $pct       = if ($TotalSubscriptions -gt 0) { [int](($done / $TotalSubscriptions) * 100) } else { 0 }

            $inFlightDetail = ""
            [System.Threading.Monitor]::Enter($progressState.SyncRoot)
            try {
                if ($progressState.WorkerStatus.Count -gt 0) {
                    $parts = foreach ($k in ($progressState.WorkerStatus.Keys | Sort-Object)) {
                        "#$k($($progressState.WorkerStatus[$k]))"
                    }
                    $inFlightDetail = ": " + ($parts -join ', ')
                }
            } finally { [System.Threading.Monitor]::Exit($progressState.SyncRoot) }

            Write-Progress -Activity $progressActivity `
                           -Status ("{0}/{1} done; {2} in-flight{3}" -f $done, $TotalSubscriptions, $inFlight, $inFlightDetail) `
                           -PercentComplete $pct

            if ($running.Count -eq 0) { break }
            Start-Sleep -Milliseconds 250
        }

        # Final drain: capture any remaining return values + any lines workers
        # enqueued between the last poll and job completion.
        $workerResults += @($jobs | Receive-Job)
        $line = $null
        while ($progressState.LiveQueue.TryDequeue([ref]$line)) {
            & $printLine $line
        }
        Write-Progress -Activity $progressActivity -Completed

        $jobs | Remove-Job -Force -ErrorAction SilentlyContinue

        # Merge fragments in original subscription order
        $orderedResults = @($workerResults | Sort-Object Index)
        $csvFragments    = @($orderedResults | Where-Object { $_.CsvPath }    | Select-Object -ExpandProperty CsvPath)
        $failedFragments = @($orderedResults | Where-Object { $_.FailedPath } | Select-Object -ExpandProperty FailedPath)

        if ($csvFragments.Count -gt 0) {
            Merge-CsvFile -SourceFiles $csvFragments -DestinationFile $TempOutputFile | Out-Null
        }
        if ($failedFragments.Count -gt 0) {
            Merge-TextFile -SourceFiles $failedFragments -DestinationFile $FailedSubscriptionsFile | Out-Null
        }

        $cleanupRunTempDirectory = $true

    } else {
        # ------------------------------------------------------------
        # Serial execution path (default; PS5.1-compatible; uses Search-AzGraph)
        # ------------------------------------------------------------

        $workerResults = foreach ($work in $workItems) {
            $SubscriptionId   = $work.SubscriptionId
            $subscriptionIndex = $work.Index
            $secureScore      = $null
            $retrievedRecords = 0
            $totalRecords     = 0
            $subscriptionFailed = $false
            $failureMessage   = $null

            # Print the per-subscription header FIRST so the user sees activity
            # immediately. The secure-score query below can take several seconds
            # and previously made the console appear stuck between subs.
            Write-Host ("[{0}/{1}] Querying subscription: {2}" -f $subscriptionIndex, $TotalSubscriptions, $SubscriptionId)

            # Secure score (best-effort). Track outcome so the end-of-run
            # summary can distinguish 'no securescores resource' from 'query
            # failed' - both leave $secureScore = $null otherwise.
            $secureScoreError = $null
            try {
                if ($secureScoreQuery) {
                    $ssResult = Invoke-SearchAzGraphWithRetry -SubscriptionId $SubscriptionId -Query $secureScoreQuery -First 1 -OperationName "Secure score query"
                    if ($ssResult.Succeeded -and $ssResult.Result.Count -gt 0 -and $ssResult.Result[0].subscriptionSecureScore) {
                        $secureScore = [double]$ssResult.Result[0].subscriptionSecureScore
                    } elseif (-not $ssResult.Succeeded) {
                        $secureScoreError = $ssResult.ErrorMessage
                    }
                }
            } catch {
                $secureScoreError = $_.Exception.Message
                Write-Verbose "Secure score query failed for $SubscriptionId"
            }

            # Total records (best-effort)
            $countResult = Invoke-SearchAzGraphWithRetry -SubscriptionId $SubscriptionId -Query $totalRecordsQuery -First 1 -OperationName "Record count query"
            if ($countResult.Succeeded -and $countResult.Result.Count -gt 0 -and $countResult.Result[0].totalRecords) {
                $totalRecords = [int64]$countResult.Result[0].totalRecords
            }

            # Page through results
            $Skip = 0
            while ($true) {
                $pageResult = Invoke-SearchAzGraphWithRetry -SubscriptionId $SubscriptionId -Query $kqlQuery -First $PageSize -Skip $Skip -OperationName $queryOperationName
                if (-not $pageResult.Succeeded) {
                    Write-Host "Warning: Error executing query for subscription $SubscriptionId" -ForegroundColor Yellow
                    Add-Content -Path $FailedSubscriptionsFile -Value "Subscription ID: $SubscriptionId - Error: $($pageResult.ErrorMessage)"
                    $subscriptionFailed = $true
                    $failureMessage = $pageResult.ErrorMessage
                    break
                }

                $batch = $pageResult.Result
                $batchCount = $batch.Count
                if ($batchCount -eq 0) {
                    Write-Host "Subscription $SubscriptionId - Retrieved 0 records" -ForegroundColor Yellow
                    break
                }

                $batch | ForEach-Object {
                    $exportRow = [ordered]@{}
                    $columns = if ($riskExportColumns) { $riskExportColumns } else { @($_.PSObject.Properties.Name) }
                    foreach ($column in $columns) {
                        $value = $_.$column
                        $exportRow[$column] = if ($value -is [datetime]) { $value.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ") } else { $value }
                    }
                    $exportRow
                } | Export-Csv -Path $TempOutputFile -Append

                $retrievedRecords += $batchCount
                $Skip += $PageSize
                $remainingRecords = $totalRecords - $retrievedRecords
                if ($remainingRecords -lt 0) { $remainingRecords = 0 }
                Write-Host "Subscription $SubscriptionId - Retrieved $batchCount records, remaining: $remainingRecords" -ForegroundColor Green

                if ($batchCount -lt $PageSize) { break }
            }

            [ordered]@{
                SubscriptionId   = $SubscriptionId
                Index            = $subscriptionIndex
                SecureScore      = $secureScore
                SecureScoreError = $secureScoreError
                RetrievedRecords = $retrievedRecords
                Failed           = $subscriptionFailed
                FailureMessage   = $failureMessage
            }
        }
        $workerResults = @($workerResults)
    }

    # ------------------------------------------------------------
    # Common: aggregate results, finalize files
    # ------------------------------------------------------------

    $SubscriptionCount = $workerResults.Count
    $secureScoresList  = @(foreach ($result in $workerResults) { if ($null -ne $result.SecureScore) { $result.SecureScore } })

    # Categorize each subscription's outcome for the end-of-run summary.
    # Permission errors are detected by pattern-matching the failure message;
    # everything else that failed is grouped as 'other'.
    foreach ($r in $workerResults) {
        if ($r.Failed) {
            if ($r.FailureMessage -match 'AuthorizationFailed|does not have authorization|Forbidden|AccessDenied') {
                $subsPermissionFail += $r.SubscriptionId
            } else {
                $subsOtherFail += $r.SubscriptionId
            }
        } elseif ($r.RetrievedRecords -gt 0) {
            $subsSuccessful += $r.SubscriptionId
        } else {
            $subsNoData += $r.SubscriptionId
        }

        # Secure score categorization (independent of recommendation outcome).
        if (-not $IsRiskBased) {
            if ($null -ne $r.SecureScore) {
                $subsWithSecureScore += $r.SubscriptionId
            } elseif ($r.SecureScoreError) {
                $subsSecureScoreFailed += $r.SubscriptionId
            } else {
                $subsNoSecureScore += $r.SubscriptionId
            }
        }
    }

    Write-Host ""
    if ($secureScoresList.Count -gt 0) {
        $averageScore = [double]($secureScoresList | Measure-Object -Average).Average
        $overallSecureScore = [double]$averageScore.ToString('F2', [Globalization.CultureInfo]::InvariantCulture)
        Write-Host ("Overall Secure Score across {0} subscriptions: {1}" -f $secureScoresList.Count, $overallSecureScore) -ForegroundColor Green
    } elseif (-not $IsRiskBased) {
        Write-Host "No Secure Score data found across subscriptions." -ForegroundColor Yellow
    }
    Write-Host ""

    if ($IsRiskBased -and -not (Test-Path $TempOutputFile) -and $subsPermissionFail.Count -eq 0 -and $subsOtherFail.Count -eq 0) {
        $emptyExportRow = [ordered]@{}
        foreach ($columnName in $riskExportColumns) { $emptyExportRow[$columnName] = $null }
        ($riskExportColumns | ForEach-Object { '"' + $_.Replace('"', '""') + '"' }) -join ',' | Set-Content -LiteralPath $TempOutputFile -Encoding UTF8
    }

    if (Test-Path $TempOutputFile) {
        Move-Item -Path $TempOutputFile -Destination $FinalOutputFile -Force

        $fileSizeBytes     = (Get-Item $FinalOutputFile).Length
        $fileSizeFormatted = Get-FormattedFileSize -Bytes $fileSizeBytes

        Write-Host "Data export completed: $FinalOutputFile ($fileSizeFormatted)" -ForegroundColor Green
    } else {
        Write-Host "Warning: No data was exported." -ForegroundColor Red
    }

    if (Test-Path $FailedSubscriptionsFile) {
        Write-Host "Some subscriptions failed. See log file: $FailedSubscriptionsFile" -ForegroundColor Yellow
    }
} catch {
    $errorMessage = $Error[0] | Format-List -Force | Out-String
    Write-Host "Error encountered during execution: $errorMessage" -ForegroundColor Red
    exit 1
} finally {
    if ($cleanupRunTempDirectory -and $RunTempDirectory -and (Test-Path $RunTempDirectory)) {
        Remove-Item -Path $RunTempDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$EndTime = Get-Date
$Duration = $EndTime - $exportStartTime
$durationFormatted = "{0:D1}h {1:D2}m {2:D2}s" -f $Duration.Hours, $Duration.Minutes, $Duration.Seconds

# ----------------------------------------------------------------------------
# EXPORT SUMMARY
# ----------------------------------------------------------------------------
$separator = ('=' * 60)
$summaryRows = @()
if ($preflightSucceeded -and $totalInputSubscriptions -gt 0) {
    $summaryRows += [ordered]@{ Label='Total input subscriptions:'; Value=$totalInputSubscriptions; Color='White' }
    $summaryRows += [ordered]@{ Label='Subscriptions queried (Secure Score data):'; Value=$SubscriptionCount; Color='White' }
} else {
    $summaryRows += [ordered]@{ Label='Total subscriptions queried:'; Value=$SubscriptionCount; Color='White' }
}
$summaryRows += [ordered]@{ Label='Subscriptions with data:'; Value=$subsSuccessful.Count; Color='Green' }
$summaryRows += [ordered]@{ Label='Subscriptions with no data:'; Value=$subsNoData.Count; Color=$(if ($subsNoData.Count) { 'Yellow' } else { 'Gray' }) }
$summaryRows += [ordered]@{ Label='Failed - access denied (per-query):'; Value=$subsPermissionFail.Count; Color=$(if ($subsPermissionFail.Count) { 'Red' } else { 'Gray' }) }
$summaryRows += [ordered]@{ Label='Subscriptions failed (other errors):'; Value=$subsOtherFail.Count; Color=$(if ($subsOtherFail.Count) { 'Red' } else { 'Gray' }) }
if ($preflightSucceeded) {
    $summaryRows += [ordered]@{ Label='Skipped - MCSB not assigned:'; Value=$subsMcsbNotEnabled.Count; Color=$(if ($subsMcsbNotEnabled.Count) { 'Yellow' } else { 'Gray' }) }
    $summaryRows += [ordered]@{ Label='Skipped - Defender Foundational CSPM not enabled:'; Value=$subsNoSecurityVisibility.Count; Color=$(if ($subsNoSecurityVisibility.Count) { 'Yellow' } else { 'Gray' }) }
    $summaryRows += [ordered]@{ Label='Skipped - no access (pre-flight):'; Value=$subsNoSubscriptionAccess.Count; Color=$(if ($subsNoSubscriptionAccess.Count) { 'Red' } else { 'Gray' }) }
}
if ($riskPreflightSucceeded) {
    $summaryRows += [ordered]@{ Label='Defender CSPM not enabled (still queried):'; Value=$subsNoDefenderCspm.Count; Color=$(if ($subsNoDefenderCspm.Count) { 'Yellow' } else { 'Gray' }) }
}
if ($IsRiskBased) {
    $summaryRows += [ordered]@{ Label='Defender CSPM confirmed enabled:'; Value=$subsDefenderCspm.Count; Color='Green' }
    $summaryRows += [ordered]@{ Label='Defender CSPM plan evidence unknown:'; Value=$subsUnknownCspm.Count; Color=$(if ($subsUnknownCspm.Count) { 'Yellow' } else { 'Gray' }) }
}
# Secure-score visibility: surface the X-of-Y rate explicitly so a 1-of-87 case
# does not get presented as a tenant-wide average.
$ssReturnedCount = $subsWithSecureScore.Count
$ssColor = if ($ssReturnedCount -eq $SubscriptionCount -and $SubscriptionCount -gt 0) { 'Green' }
           elseif ($ssReturnedCount -gt 0) { 'Yellow' }
           else { 'Red' }
if (-not $IsRiskBased) {
    $summaryRows += [ordered]@{ Label='Secure score returned:'; Value=("{0} of {1} subscriptions" -f $ssReturnedCount, $SubscriptionCount); Color=$ssColor }
}
if ($subsSecureScoreFailed.Count -gt 0) {
    $summaryRows += [ordered]@{ Label='Secure score query failed:'; Value=$subsSecureScoreFailed.Count; Color='Red' }
}
if (Test-Path $FinalOutputFile) {
    $summaryRows += [ordered]@{ Label='Output file:'; Value=$FinalOutputFile; Color='White' }
    $summaryRows += [ordered]@{ Label='Output size:'; Value=(Get-FormattedFileSize -Bytes (Get-Item $FinalOutputFile).Length); Color='White' }
}
$summaryRows += [ordered]@{ Label='Script execution time:'; Value=$durationFormatted; Color='White' }
Write-Host ""
Write-Host $separator -ForegroundColor Cyan
Write-Host " EXPORT SUMMARY" -ForegroundColor Cyan
Write-Host $separator -ForegroundColor Cyan
Write-Host ""
foreach ($summaryRow in $summaryRows) {
    Write-Host ("{0,-50}{1}" -f $summaryRow.Label, $summaryRow.Value) -ForegroundColor $summaryRow.Color
}
Write-Host ""

# ----------------------------------------------------------------------------
# Generate Report File ({BaseFileName}_{Timestamp}.report.txt)
# ----------------------------------------------------------------------------
try {
    $reportLines = @()
    $reportLines += $separator
    $reportLines += " Enterprise Security Assessment - Export Report"
    $reportLines += (" Generated: {0} UTC" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))
    $reportLines += $separator
    $reportLines += ""
    $reportLines += "ENVIRONMENT"
    $reportLines += ("  User:           {0}" -f (Get-AzContext).Account)
    $reportLines += ("  Tenant:         {0} ({1})" -f $tenantName, $tenantId)
    $reportLines += ("  Parameter File: {0}" -f $ParameterFile)
    if ($IsAttackPathExport) {
        $reportLines += '  Export mode:    AttackPaths'
    } elseif ($IsRiskBased) {
        $reportLines += "  Export mode:    RiskBased"
        $reportLines += "  Contextual risk requires Defender CSPM; Not evaluated is not Low risk."
        $reportLines += "  Secure Score is not collected for this export."
    }
    $reportLines += ""
    $reportLines += "EXPORT SUMMARY"
    foreach ($summaryRow in $summaryRows) {
        $reportLines += ("  {0,-50}{1}" -f $summaryRow.Label, $summaryRow.Value)
    }
    $reportLines += ""
    if ($secureScoresList.Count -gt 0) {
        $reportLines += "SECURE SCORE"
        $reportLines += ("  Defender for Cloud Secure Score:    {0}% (avg across {1} of {2} subscription(s) that reported a score)" -f $overallSecureScore, $secureScoresList.Count, $SubscriptionCount)
        if ($subsNoSecureScore.Count -gt 0 -or $subsSecureScoreFailed.Count -gt 0) {
            $reportLines += ("  Note: {0} subscription(s) did not have a 'microsoft.security/securescores' resource (MDC likely not enabled or no Azure resources to evaluate)." -f $subsNoSecureScore.Count)
            if ($subsSecureScoreFailed.Count -gt 0) {
                $reportLines += ("        {0} subscription(s) had a query error during secure-score retrieval (see SUBSCRIPTIONS WITH SECURE SCORE QUERY FAILURE below)." -f $subsSecureScoreFailed.Count)
            }
        }
        $reportLines += ""
    } elseif ($SubscriptionCount -gt 0 -and -not $IsRiskBased) {
        $reportLines += "SECURE SCORE"
        $reportLines += ("  No subscription returned a Defender for Cloud secure score (0 of {0})." -f $SubscriptionCount)
        $reportLines += "  This typically means MDC is not enabled on the queried subscriptions."
        $reportLines += ""
    }
    if ($subsSuccessful.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS WITH DATA"
        foreach ($subId in $subsSuccessful) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($subsSecureScoreFailed.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS WITH SECURE SCORE QUERY FAILURE"
        foreach ($subId in $subsSecureScoreFailed) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($subsNoData.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS WITH NO DATA"
        if ($IsAttackPathExport) {
            $reportLines += '  No attack paths returned.'
        } elseif ($IsRiskBased) {
            $reportLines += "  No portal-supported assessments matched the query. This alone does not"
            $reportLines += "  establish whether Defender CSPM is enabled or whether resources are healthy."
        } else {
            $reportLines += "  No 'microsoft.security/assessments' rows returned. Typically MDC is not"
            $reportLines += "  enabled on these subscriptions, or there are no Azure resources to evaluate."
        }
        foreach ($subId in $subsNoData) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    # Only enumerate the secure-score gap separately when it diverges from
    # the no-data list (the two normally collapse to the same root cause).
    $noScoreOnly = @($subsNoSecureScore | Where-Object { $subsNoData -notcontains $_ })
    if ($noScoreOnly.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS WITHOUT SECURE SCORE (but returned recommendations)"
        $reportLines += "  These returned 'microsoft.security/assessments' rows but no 'securescores' resource."
        foreach ($subId in $noScoreOnly) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($subsPermissionFail.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS FAILED - ACCESS DENIED (PER-QUERY)"
        if ($IsRiskBased) {
            $reportLines += "  Search-AzGraph returned AuthorizationFailed / Forbidden / AccessDenied"
            $reportLines += "  for a requested subscription. The classic pre-flight gate was not used."
        } else {
            $reportLines += "  These subscriptions passed pre-flight (visible at ARM) but the per-sub"
            $reportLines += "  Search-AzGraph call returned AuthorizationFailed / Forbidden / AccessDenied."
            $reportLines += "  This is rare. Likely causes: RBAC removed mid-run, token refresh failure"
            $reportLines += "  during a long run, or the subscription state changed (disabled / moved"
            $reportLines += "  to another tenant) between pre-flight and the per-sub query."
        }
        $reportLines += "  Action: re-run the export. If it persists, verify the running identity"
        $reportLines += "  still has Reader on these subs."
        foreach ($subId in $subsPermissionFail) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($subsOtherFail.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS FAILED - OTHER ERRORS"
        foreach ($subId in $subsOtherFail) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($preflightSucceeded -and $subsMcsbNotEnabled.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS SKIPPED - MCSB NOT ASSIGNED"
        $reportLines += "  These subscriptions ARE registered with Defender for Cloud (a"
        $reportLines += "  'Microsoft.Security/pricings' resource exists) but the Microsoft cloud"
        $reportLines += "  security benchmark (MCSB) compliance standard is not assigned, so no"
        $reportLines += "  ascScore baseline is produced and no MCSB-aligned recommendations exist."
        $reportLines += "  Action: assign the 'Microsoft cloud security benchmark' policy initiative"
        $reportLines += "  to these subscriptions (or to a parent management group)."
        foreach ($subId in $subsMcsbNotEnabled) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($preflightSucceeded -and $subsNoSecurityVisibility.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS SKIPPED - DEFENDER FOUNDATIONAL CSPM NOT ENABLED"
        $reportLines += "  These subscriptions returned zero rows from the 'securityresources' table,"
        $reportLines += "  meaning Defender for Cloud Foundational CSPM is not enabled on them"
        $reportLines += "  (no 'Microsoft.Security/pricings' resource, and the 'Microsoft.Security'"
        $reportLines += "  resource provider may also be unregistered)."
        $reportLines += "  Action: enable Defender for Cloud Foundational CSPM (free) on each"
        $reportLines += "  subscription, or assign the built-in policy 'Enable Microsoft Defender for"
        $reportLines += "  Cloud on your subscription' at a parent management group to onboard them"
        $reportLines += "  in bulk. See https://learn.microsoft.com/azure/defender-for-cloud/onboard-management-group"
        foreach ($subId in $subsNoSecurityVisibility) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($preflightSucceeded -and $subsNoSubscriptionAccess.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS SKIPPED - NO ACCESS (PRE-FLIGHT)"
        $reportLines += "  These subscription IDs were not visible at ARM at all (Azure Resource Graph"
        $reportLines += "  reported no 'microsoft.resources/subscriptions' container for them), which"
        $reportLines += "  means the running identity has no RBAC on the subscription."
        $reportLines += "  Action: confirm the subscription IDs are correct and that the running"
        $reportLines += "  identity has at least Reader role on each subscription (or a parent"
        $reportLines += "  management group). If a sub was deleted or moved to a different tenant,"
        $reportLines += "  remove it from the input list."
        foreach ($subId in $subsNoSubscriptionAccess) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($riskPreflightSucceeded -and $subsNoDefenderCspm.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS WITHOUT DEFENDER CSPM (STILL QUERIED)"
        $reportLines += "  These subscriptions have an explicit CloudPosture Free pricing record."
        if ($IsAttackPathExport) {
            $reportLines += "  Attack path analysis requires Defender CSPM, so no attack paths are"
            $reportLines += "  expected for them."
        } else {
            $reportLines += "  Their recommendations are exported with risk level 'Not evaluated',"
            $reportLines += "  which is not Low risk: contextual risk requires Defender CSPM."
        }
        $reportLines += "  Action: enable the Defender CSPM plan on these subscriptions to get risk"
        $reportLines += "  levels and attack paths. See https://learn.microsoft.com/azure/defender-for-cloud/tutorial-enable-cspm-plan"
        foreach ($subId in $subsNoDefenderCspm) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    if ($IsRiskBased -and $subsUnknownCspm.Count -gt 0) {
        $reportLines += "SUBSCRIPTIONS WITH UNKNOWN DEFENDER CSPM PLAN EVIDENCE"
        $reportLines += "  The pricing read failed, returned no visible CloudPosture record or an"
        $reportLines += "  unrecognized tier. These subscriptions are not classified as enabled"
        $reportLines += "  or disabled. Recommendations are still queried without changing scope."
        foreach ($subId in $subsUnknownCspm) { $reportLines += "  - $subId" }
        $reportLines += ""
    }
    $hasPreflightGap = $preflightSucceeded -and ($subsMcsbNotEnabled.Count -gt 0 -or $subsNoSecurityVisibility.Count -gt 0 -or $subsNoSubscriptionAccess.Count -gt 0)
    if ($riskPreflightSucceeded -and $subsNoDefenderCspm.Count -gt 0) { $hasPreflightGap = $true }
    if ($IsRiskBased -and $subsUnknownCspm.Count -gt 0) { $hasPreflightGap = $true }
    if (($subsNoData.Count -gt 0 -and -not $IsAttackPathExport) -or $subsPermissionFail.Count -gt 0 -or $hasPreflightGap) {
        $reportLines += "NEXT STEPS"
        $reportLines += "  - Engage the CSA to remediate the gaps listed above before continuing."
        $reportLines += "  - Or proceed with the ESA based on the current data quality."
        if ($parameters.RemediationUrls -and @($parameters.RemediationUrls).Count -gt 0) {
            $reportLines += "  Remediation references:"
            foreach ($entry in $parameters.RemediationUrls) {
                if ($entry.Label -and $entry.Url) {
                    $reportLines += ("    - {0}: {1}" -f $entry.Label, $entry.Url)
                }
            }
        }
        $reportLines += ""
    }
    $reportLines += "REMINDER"
    $reportLines += "  XDR and Purview data must be exported manually."
    $reportLines | Out-File -FilePath $ReportFile -Encoding UTF8
    Write-Host ("Export report saved: {0}" -f $ReportFile) -ForegroundColor Green
    if (($subsNoData.Count -gt 0 -and -not $IsAttackPathExport) -or $subsPermissionFail.Count -gt 0 -or $subsOtherFail.Count -gt 0 -or $subsSecureScoreFailed.Count -gt 0 -or $hasPreflightGap) {
        Write-Host ("ATTENTION: Data quality gaps detected. See report file {0} for details." -f $ReportFile) -ForegroundColor Yellow
    }
} catch {
    Write-Host ("Warning: failed to write report file: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
}
}
}

function Get-EsaExportSelection {
    param([scriptblock] $ReadChoice = { Read-Host 'Selection' })
    Write-Host ''
    Write-Host 'What would you like to export?' -ForegroundColor Cyan
    Write-Host '[1] MDC   - Defender for Cloud Secure Score recommendations'
    Write-Host '[2] MCSB  - Regulatory compliance recommendations'
    Write-Host '[3] RISK  - Risk-based recommendations, attack paths and CSPM plans'
    Write-Host '[4] ALL   - MDC + MCSB + RISK + Entitlements'
    Write-Host '[Q] Cancel'
    while ($true) {
        try { $choice = & $ReadChoice } catch { throw 'Export selection is unavailable. Use an explicit export switch in a noninteractive terminal.' }
        if ($null -eq $choice) { throw 'Export selection is unavailable. No export was started.' }
        switch (([string]$choice).Trim().ToUpperInvariant()) {
            { $_ -in @('1', 'MDC') } { return ,@('MDC') }
            { $_ -in @('2', 'MCSB') } { return ,@('MCSB') }
            { $_ -in @('3', 'RISK') } { return ,@('RISK') }
            { $_ -in @('4', 'ALL') } { return ,@('MDC', 'MCSB', 'RISK', 'ENTITLEMENTS') }
            'Q' { return ,@() }
        }
        Write-Host 'Enter 1, 2, 3, 4 or Q.' -ForegroundColor Yellow
    }
}

function Get-EsaExportPlan {
    param([string[]] $Exports, [string] $Root = $PSScriptRoot)
    $configurations = @{ MDC='MDC_Params.json'; MCSB='MCSB_Params.json'; RISK='MDC_RiskBased_Params.json'; ENTITLEMENTS='Entitlements_Params.json' }
    $names = @{}
    $plan = @()
    foreach ($name in @('MDC', 'MCSB', 'RISK', 'ENTITLEMENTS') | Where-Object { $_ -in $Exports }) {
        $path = Join-Path $Root $configurations[$name]
        $configuration = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $expectedMode = if ($name -eq 'RISK') { 'RiskBased' } elseif ($name -eq 'ENTITLEMENTS') { 'Entitlements' } else { 'Findings' }
        $modeValue = Get-EsaExportProperty $configuration 'Mode'
        $configuredMode = if ($modeValue) { [string]$modeValue } else { 'Findings' }
        if ($configuredMode -ine $expectedMode -or ($name -ne 'ENTITLEMENTS' -and -not $configuration.QueryFile)) { throw "Invalid $name export configuration: $path" }
        $queries = @(if ($name -ne 'ENTITLEMENTS') { $configuration.QueryFile })
        $fixedNames = Get-EsaExportOutputNames $configuration
        $outputs = @(if ($name -eq 'ENTITLEMENTS') { $fixedNames.DefenderPlans; $fixedNames.LicenseInventory } else { $fixedNames.Primary })
        if ($name -eq 'RISK') {
            $attackQuery = Get-EsaExportProperty $configuration 'AttackPathsQueryFile'
            $queries += $(if ($attackQuery) { $attackQuery } else { 'MDC_AttackPaths.kql' })
            $outputs += $fixedNames.AttackPaths
        }
        foreach ($query in $queries) {
            $queryPath = if (Test-ExportPathRooted $query) { $query } else { Join-Path $Root $query }
            if (-not (Test-Path -LiteralPath $queryPath -PathType Leaf)) { throw "Query file not found: $queryPath" }
        }
        foreach ($output in $outputs) {
            $base = Get-ExportBaseName $output
            if ($names.ContainsKey($base) -or $base -ieq 'Export_MDC_CSPMPlans') { throw 'Selected export output filenames must have different nonreserved base names.' }
            $names[$base] = $true
        }
        $scope = @($configuration.SubscriptionIds) -join ', '
        if ($name -eq 'ENTITLEMENTS') { $scope += '; M365 licenses: tenant-wide' }
        $plan += New-Object -TypeName PSObject -Property @{ Name=$name; ParameterFile=$path; SubscriptionScope=$scope; Status='Not run'; Reason='' }
    }
    if ($plan.Count -eq 0) { throw 'No recognized export was selected.' }
    return ,$plan
}

function Connect-EsaExportAccount {
    param([string] $CloudEnvironment, [string] $TenantId)
    Write-Host 'Signing out. Please log in to Azure...' -ForegroundColor Cyan
    Disconnect-AzAccount -ErrorAction SilentlyContinue *>$null
    Clear-AzContext -Scope Process -Force -ErrorAction SilentlyContinue *>$null
    $connect = @{ Environment=$CloudEnvironment; ErrorAction='Stop'; WarningAction='SilentlyContinue' }
    if ($TenantId) { $connect.TenantId=$TenantId }
    $null = Connect-AzAccount @connect
    if (-not $TenantId) {
        $tenants = @(Get-AzTenant -WarningAction SilentlyContinue -ErrorAction Stop | Select-Object Id, Name)
        if ($tenants.Count -eq 0) { throw 'No tenants found for the signed-in account; no export started.' }
        if ($tenants.Count -gt 1) {
            Write-Host "`nAvailable Tenants:" -ForegroundColor Cyan
            for ($i = 0; $i -lt $tenants.Count; $i++) { Write-Host ("[{0}] {1} ({2})" -f ($i + 1), $tenants[$i].Name, $tenants[$i].Id) }
            $choice = Read-Host "`nEnter the number of the tenant you want to use"
            if ($choice -notmatch '^\d+$' -or [int]$choice -lt 1 -or [int]$choice -gt $tenants.Count) { throw 'Invalid tenant selection; no export started.' }
            $selectedTenant = [string]$tenants[[int]$choice - 1].Id
            $current = Get-AzContext -ErrorAction Stop
            if (-not $current -or [string]$current.Tenant.Id -ine $selectedTenant) {
                Disconnect-AzAccount -ErrorAction SilentlyContinue *>$null
                $null = Connect-AzAccount -Environment $CloudEnvironment -TenantId $selectedTenant -ErrorAction Stop -WarningAction SilentlyContinue
            }
        }
    }
    return Get-AzContext -ErrorAction Stop
}

function Get-EsaExportIdentity {
    param([string] $CloudEnvironment, [string] $TenantId, [string] $ExpectedAccount, [string[]] $Exports)
    if ($env:AZUREPS_HOST_ENVIRONMENT -match 'cloud-shell' -or $env:ACC_CLOUD -eq 'true') { throw 'This script must not be executed within Azure Cloud Shell.' }
    if ($IsLinux -or $IsMacOS) {
        if ([int](id -u) -eq 0) { throw 'This script must not be run as root.' }
    } elseif ($ExecutionContext.SessionState.LanguageMode -eq 'ConstrainedLanguage') {
        $groups = & (Join-Path $env:SystemRoot 'System32\whoami.exe') /groups /fo csv /nh
        if ($LASTEXITCODE -ne 0) { throw 'Unable to determine Windows elevation status.' }
        $integrity = [regex]::Match(($groups -join "`n"), 'S-1-16-(\d+)')
        if (-not $integrity.Success -or [int]$integrity.Groups[1].Value -ge 12288) { throw 'Run the exporter from a non-administrator terminal.' }
    } else {
        $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'This script must not be run as Administrator.' }
    }
    foreach ($module in 'Az.Accounts', 'Az.ResourceGraph') { $null=Import-EsaExportModule $module }
    $context = Get-AzContext -ErrorAction Stop
    if (-not $context) {
        $connect = @{ Environment=$CloudEnvironment; ErrorAction='Stop' }
        if ($TenantId) { $connect.TenantId=$TenantId }
        $null = Connect-AzAccount @connect
        $context = Get-AzContext -ErrorAction Stop
    }
    while ($true) {
        if (-not $context) { throw 'No Azure context is available; no export started.' }
        $contextTenant = [string]$context.Tenant.Id
        $contextResource = [string](Get-EsaExportProperty $context 'Environment.ResourceManagerUrl')
        if (-not $contextResource) { $contextResource = if ($CloudEnvironment -eq 'AzureUSGovernment') { 'https://management.usgovcloudapi.net/' } else { 'https://management.azure.com/' } }
        try {
            $sessionToken = Get-AzAccessToken -ResourceUrl $contextResource -TenantId $contextTenant -ErrorAction Stop
            if (-not $sessionToken) { throw 'No Azure token was returned.' }
        } catch {
            Write-Warning 'The existing Azure session could not be validated. Sign in again before collection.'
            $null = Connect-AzAccount -Environment $CloudEnvironment -TenantId $contextTenant -ErrorAction Stop
            $context = Get-AzContext -ErrorAction Stop
            if (-not $context) { throw 'No Azure context is available after sign-in; no export started.' }
        } finally {
            Remove-Variable sessionToken -ErrorAction SilentlyContinue
        }
        $account = [string](Get-EsaExportProperty $context 'Account.Id')
        if (-not $account) { $account = [string]$context.Account }
        $tenant = [string]$context.Tenant.Id
        if (-not $tenant -or -not $account -or ($TenantId -and $tenant -ine $TenantId) -or ($ExpectedAccount -and $account -ine $ExpectedAccount)) { throw 'The Azure account/tenant does not match the requested identity.' }
        $environment = [string](Get-EsaExportProperty $context 'Environment.Name')
        if ($environment -and $environment -ine $CloudEnvironment) { throw 'The existing session uses a different Azure cloud.' }
        $resourceUrl = [string](Get-EsaExportProperty $context 'Environment.ResourceManagerUrl')
        if (-not $resourceUrl) { $resourceUrl = if ($CloudEnvironment -eq 'AzureUSGovernment') { 'https://management.usgovcloudapi.net/' } else { 'https://management.azure.com/' } }
        Write-Host ''
        Write-Host "Account: $account"
        Write-Host "Tenant:  $tenant"
        Write-Host ('Exports: ' + ($Exports -join ', '))
        Write-Host 'Y = continue, n = sign in with another account or tenant, q = cancel'
        $answer = Read-Host 'Continue with this account and tenant? [Y/n]'
        if ($null -eq $answer) { throw 'Identity confirmation is unavailable; no export started.' }
        if ([string]::IsNullOrWhiteSpace($answer) -or $answer -match '^(y|yes)$') {
            return @{ Account=$account; TenantId=$tenant; ResourceManagerUrl=$resourceUrl; CloudEnvironment=$CloudEnvironment }
        }
        if ($answer -notmatch '^(n|no)$') { return $null }
        $context = Connect-EsaExportAccount -CloudEnvironment $CloudEnvironment -TenantId $TenantId
    }
}

function Assert-EsaExportIdentity {
    param([System.Collections.IDictionary] $Identity)
    $current = Get-AzContext -ErrorAction Stop
    $account = [string](Get-EsaExportProperty $current 'Account.Id')
    if (-not $account) { $account = [string](Get-EsaExportProperty $current 'Account') }
    $tenant = [string](Get-EsaExportProperty $current 'Tenant.Id')
    $environment = [string](Get-EsaExportProperty $current 'Environment.Name')
    $resourceUrl = [string](Get-EsaExportProperty $current 'Environment.ResourceManagerUrl')
    if (-not $current -or $account -ine $Identity.Account -or $tenant -ine $Identity.TenantId -or ($environment -and $environment -ine $Identity.CloudEnvironment) -or ($resourceUrl -and $resourceUrl.TrimEnd('/') -ine $Identity.ResourceManagerUrl.TrimEnd('/'))) {
        throw 'Azure context changed during the export run. No further export was started.'
    }
}

function Invoke-EsaPlannedMdcExports {
    param([System.Collections.IDictionary] $State)
    foreach ($stage in $State.Plan) {
        Assert-EsaExportIdentity $State.Identity
        $State.Batch.Step++
        Write-Host ("[{0}/{1}] Exporting {2}..." -f $State.Batch.Step, $State.Plan.Count, $stage.Name) -ForegroundColor Cyan
        $stage.Status = 'Running'
        try {
            $global:LASTEXITCODE = 0
            $null = & $PSCommandPath -ParameterFile $stage.ParameterFile -CloudEnvironment $State.Identity.CloudEnvironment -AllRunState $State.Batch
            if ($LASTEXITCODE -ne 0) { throw "Export exited with code $LASTEXITCODE." }
            $configuration = Get-Content -LiteralPath $stage.ParameterFile -Raw | ConvertFrom-Json
            $fixedNames = Get-EsaExportOutputNames $configuration
            $outputs = @(if ($stage.Name -ne 'ENTITLEMENTS') { $fixedNames.Primary })
            if ($stage.Name -eq 'RISK') {
                $outputs += $fixedNames.AttackPaths
            }
            $hasGaps = $false
            if ($stage.Name -eq 'ENTITLEMENTS') {
                $reportPath = Join-Path $State.Folder ('Entitlements_' + $State.Batch.Timestamp + '.report.txt')
                if (-not (Test-Path -LiteralPath $reportPath)) { throw "Expected entitlements report is missing: $reportPath" }
                foreach ($entry in @(
                    @{ Option='ExportDefenderPlans'; Output=$fixedNames.DefenderPlans },
                    @{ Option='ExportLicenseInventory'; Output=$fixedNames.LicenseInventory }
                )) {
                    $enabled = Get-EsaExportProperty $configuration $entry.Option
                    if ($null -ne $enabled -and [string]$enabled -ieq 'False') { continue }
                    $csvPath = Join-Path $State.Folder ((Get-ExportBaseName $entry.Output) + '_' + $State.Batch.Timestamp + '.csv')
                    if (-not (Test-Path -LiteralPath $csvPath)) {
                        $hasGaps = $true
                        $stage.Reason += "Requested output not written: $($entry.Output). "
                    }
                }
            }
            foreach ($output in $outputs) {
                $base = Get-ExportBaseName $output
                $reportPath = Join-Path $State.Folder ($base + '_' + $State.Batch.Timestamp + '.report.txt')
                if (-not (Test-Path -LiteralPath $reportPath)) { throw "Expected detailed export report is missing: $reportPath" }
                $failurePath = Join-Path $State.Folder ($base + '_' + $State.Batch.Timestamp + '.failed')
                $reportText = Get-Content -LiteralPath $reportPath -Raw -ErrorAction Stop
                $noDataIsGap = $output -ne $fixedNames.AttackPaths -and $reportText -match '(?m)^SUBSCRIPTIONS WITH NO DATA'
                if ($noDataIsGap -or (Test-Path -LiteralPath $failurePath) -or $reportText -match '(?m)^SUBSCRIPTIONS (?:FAILED|SKIPPED|WITH SECURE SCORE QUERY FAILURE|WITH UNKNOWN DEFENDER CSPM PLAN EVIDENCE|WITHOUT DEFENDER CSPM)') { $hasGaps = $true }
            }
            $stage.Status = if ($hasGaps) { 'Completed with gaps' } else { 'Completed' }
        } catch {
            $stage.Status = 'Failed'
            $stage.Reason = $_.Exception.Message
            Write-Warning ("{0} export failed: {1}" -f $stage.Name, $stage.Reason)
        }
        Assert-EsaExportIdentity $State.Identity
    }
}

function Invoke-EsaUnifiedExport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string[]] $Exports,
        [string] $CloudEnvironment = 'AzureCloud',
        [string] $TenantId,
        [string] $ExpectedAccount,
        [string] $OutputFolder
    )
    $plan = Get-EsaExportPlan $Exports
    foreach ($stage in $plan) { Write-Host ("{0} scope: {1}" -f $stage.Name, $stage.SubscriptionScope) }
    $now = Get-Date
    if (-not $OutputFolder) { $OutputFolder = Join-Path $PSScriptRoot ('exports\' + $now.ToString('yyyy-MM-dd_HH-mm-ss')) }
    if (Test-Path -LiteralPath $OutputFolder) { throw 'Export run folder already exists. Use a new folder; nothing was overwritten.' }
    $identity = Get-EsaExportIdentity -CloudEnvironment $CloudEnvironment -TenantId $TenantId -ExpectedAccount $ExpectedAccount -Exports @($plan.Name)
    if (-not $identity) { Write-Host 'Export cancelled. No collection started.'; return }
    New-Item -ItemType Directory -Path $OutputFolder -Force -ErrorAction Stop | Out-Null
    $folder = (Resolve-Path -LiteralPath $OutputFolder -ErrorAction Stop).Path
    $batch = @{ Context=$identity; Timestamp=$now.ToString('yyyyMMdd_HHmmss'); OutputDirectory=$folder; Step=0; Total=$plan.Count }
    $orchestrationState = @{ Plan=$plan; Identity=$identity; Folder=$folder; Batch=$batch }
    Write-Host "Output folder: $folder" -ForegroundColor Cyan
    try {
        Invoke-EsaPlannedMdcExports $orchestrationState
    } finally {
        $summary = @('EXPORT RUN SUMMARY', "Output folder: $folder")
        foreach ($stage in $plan) {
            if ($stage.Status -eq 'Running') { $stage.Status='Aborted' }
            $line = '{0,-6} {1}' -f $stage.Name, $stage.Status
            if ($stage.Reason) { $line += ' - ' + $stage.Reason }
            Write-Host $line
            $summary += $line
        }
        $summary | Add-Content -LiteralPath (Join-Path $folder 'export_run.log') -Encoding utf8 -ErrorAction Stop
        Write-Host "Output folder: $folder" -ForegroundColor Cyan
    }
    return (New-Object -TypeName PSObject -Property @{ OutputFolder=$folder; Stages=@($plan) })
}

if ($MyInvocation.InvocationName -eq '.') { return }

if ($All -and ($ParameterFile -or $AllRunState)) { throw '-All cannot be combined with a single parameter file or internal run state.' }
$selection = @()
foreach ($name in @('MDC', 'MCSB', 'RISK')) { if ($name -in $PSBoundParameters.Keys -and $PSBoundParameters[$name]) { $selection += $name } }
if ($ParameterFile -or $AllRunState) {
    if ($All -or $selection.Count -gt 0) { throw 'ParameterFile/internal run state cannot be combined with export-selection switches.' }
    Invoke-EsaMdcExportStage -ParameterFile $ParameterFile -CloudEnvironment $CloudEnvironment -AllRunState $AllRunState
    return
}
if ($All) {
    if ($selection.Count) { throw '-All cannot be combined with individual export-selection switches.' }
    $selection = @('MDC','MCSB','RISK','ENTITLEMENTS')
} elseif ($selection.Count -eq 0) {
    $selection = Get-EsaExportSelection
    if ($selection.Count -eq 0) { Write-Host 'Export cancelled. No collection started.'; return }
}
$null = Invoke-EsaUnifiedExport -Exports $selection -CloudEnvironment $CloudEnvironment -TenantId $TenantId -ExpectedAccount $ExpectedAccount -OutputFolder $OutputFolder
