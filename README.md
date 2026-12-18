# Enterprise Security Assessment – Data Gathering Script

This repository contains the necessary files for collecting security and compliance data as part of an Enterprise Security Assessment (ESA). The included scripts and configuration files are used to extract Defender for Cloud recommendations for:

- **MDC (Microsoft Defender for Cloud Secure Score Recommendations)**
- **MDC risk-based recommendations and attack paths (Defender CSPM)**
- **MCSB (Microsoft Cloud Security Benchmark – Regulatory Compliance)**

## Contents

| Filename                | Purpose                                                                 |
|-------------------------|-------------------------------------------------------------------------|
| ESA_MDC_DataExport.ps1  | PowerShell script that downloads Defender for Cloud recommendations (MCSB regulatory compliance, MDC Secure Score recommendations and MDC risk-based recommendations.) |
| MDC_Params.json         | Parameter file containing export settings for MDC.                      |
| MDC_RiskBased_Params.json | Parameter file containing export settings for the MDC risk-based recommendations and attack paths. |
| MCSB_Params.json        | Parameter file containing export settings for MCSB.                     |
| Entitlements_Params.json| Parameter file for the optional entitlements export (Defender for Cloud plans + Microsoft 365 license inventory). |
| MDC.kql                 | The KQL (Kusto Query Language) query executed by the script for MDC.    |
| MDC_RiskBased.kql       | The KQL query executed by the script for the MDC risk-based recommendations. |
| MDC_AttackPaths.kql     | The KQL query executed by the script for the MDC attack paths.          |
| MCSB.kql                | The KQL (Kusto Query Language) query executed by the script for MCSB.   |



## Required PowerShell Modules

> ⚠️ The script requires PowerShell 7 or later.


This script requires the following Azure PowerShell modules:

- `Az.Accounts`  
- `Az.ResourceGraph`

The script checks for the required modules at startup. If any are missing, it downloads them automatically (no admin rights required). You can also install them manually:
```powershell
Install-Module Az.Accounts, Az.ResourceGraph -Scope CurrentUser -Force
```

> **Optional (parallel mode only):** If you enable `"Parallel": true` (see below), the script also needs the `ThreadJob` module. If it is missing, the script downloads it automatically - no manual setup required.

**Language modes:** Constrained Language Mode (CLM) is supported for serial exports, including `-All`, on PowerShell 7 or later. **Only parallel execution requires FullLanguage Mode (FLM).** Keep `"Parallel": false` when using CLM.

## Usage

Run the script without parameters and choose what to export from the menu, or select the exports directly:

```powershell
.\ESA_MDC_DataExport.ps1
.\ESA_MDC_DataExport.ps1 -All
.\ESA_MDC_DataExport.ps1 -MDC
.\ESA_MDC_DataExport.ps1 -MCSB
.\ESA_MDC_DataExport.ps1 -RISK
.\ESA_MDC_DataExport.ps1 -All -CloudEnvironment AzureUSGovernment
```

`-All` runs the MDC, MCSB, risk-based and entitlements exports one after the other with a single sign-in. All files get the same timestamp and are written to a new folder `exports\<yyyy-MM-dd_HH-mm-ss>` next to the script, together with a summary of the run in `export_run.log`. Use `-OutputFolder <path>` to write to a different new folder.

You can still run a single export by passing the path to a JSON parameter file. The files are then written to the current folder:

```powershell
.\ESA_MDC_DataExport.ps1 <ParameterFile>

.\ESA_MDC_DataExport.ps1 MDC_Params.json
.\ESA_MDC_DataExport.ps1 MDC_RiskBased_Params.json
.\ESA_MDC_DataExport.ps1 MCSB_Params.json
.\ESA_MDC_DataExport.ps1 Entitlements_Params.json
.\ESA_MDC_DataExport.ps1 -CloudEnvironment AzureUSGovernment MDC_Params.json
.\ESA_MDC_DataExport.ps1 -CloudEnvironment AzureUSGovernment MCSB_Params.json
```

**Output files:** The file names are set by the script and can no longer be changed in the parameter files. A timestamp is added automatically:

| Export | File |
|--------|------|
| MDC | `Export_MDC_Recommendations_<timestamp>.csv` |
| MCSB | `Export_MCSB_Compliance_<timestamp>.csv` |
| Risk-based recommendations | `Export_MDC_RiskBased_Recommendations_<timestamp>.csv` |
| Attack paths | `Export_MDC_AttackPaths_<timestamp>.csv` |
| Defender CSPM plan per subscription | `Export_MDC_CSPMPlans_<timestamp>.csv` |
| Defender for Cloud plans (entitlements) | `Export_Defender_Plans_<timestamp>.csv` |
| License inventory (entitlements) | `Export_License_Inventory_<timestamp>.csv` |

**Risk-based export:** `MDC_RiskBased_Params.json` exports the Defender for Cloud risk-based recommendations (`Export_MDC_RiskBased_Recommendations_<timestamp>.csv`) and the related attack paths (`Export_MDC_AttackPaths_<timestamp>.csv`). Risk levels and attack paths require the **Defender CSPM** plan; recommendations of subscriptions without it are exported with the risk level `Not evaluated`. Before querying, the script checks which subscriptions have Defender CSPM enabled. All subscriptions are queried; those without Defender CSPM are listed in the summary and the report. The result of this check is also written to `Export_MDC_CSPMPlans_<timestamp>.csv`; keep this file together with the two risk-based files.

**Entitlements export:** Included in `-All`. To export only the entitlements, run the script with `Entitlements_Params.json`. It captures licensing context in two CSV files:

- **Defender for Cloud plans** (`Export_Defender_Plans_<timestamp>.csv`) - which Microsoft Defender for Cloud plans are enabled in every in-scope subscription, read in one pass from Azure Resource Graph. Columns: `PlanName, SubPlan, PricingTier, Enabled, Scope` (the `Scope` column holds the subscription ID, so a plan enabled in *N* subscriptions appears on *N* rows).
- **Microsoft 365 license inventory** (`Export_License_Inventory_<timestamp>.csv`) - the SKUs the tenant already owns, read from Microsoft Graph (`/v1.0/subscribedSkus`). Columns: `SkuPartNumber, ProductName, AssignedUnits, Owned`.

Both exports are **optional and best-effort**: they are independent (if one is not permitted, the other still runs) and they never block the required recommendation exports. The two files are auto-detected by their column headers in the ESA data-prep pipeline, so they can be renamed freely. Permissions: the Defender plans export needs **Reader** or **Security Reader** on the subscriptions; the license inventory needs **directory read access** (e.g. Microsoft Entra **Global Reader** or `Directory.Read.All`). No extra PowerShell modules are required - the license export reuses the existing Azure sign-in to obtain a Microsoft Graph token.

**Retry Logic:** The script retries transient Azure Resource Graph failures automatically. General transient failures (`GatewayTimeout`, `InternalServerError`, `ServiceUnavailable`, network errors, TLS resets) use *exponential backoff* with up to 3 retries (delays of 4 / 8 / 16 seconds). Resource Graph throttling (`RateLimiting`, `TooManyRequests`) uses a more patient *linear* policy with up to 10 retries (delays of 5, 10, 15, … seconds) before a subscription is marked as failed. Status messages are shown during retries.

**Parallel Execution (opt-in, EXPERIMENTAL):** By default the script processes subscriptions one at a time using the supported serial path (PowerShell 7 or later, including CLM). To speed up large tenants, set `"Parallel": true` in the JSON parameter file - the script auto-sizes the worker pool based on the number of subscriptions. The parallel path is **experimental** and requires **PowerShell 7 or later**, **FullLanguage Mode (FLM)** and the `ThreadJob` module (downloaded automatically if missing). **Parallel execution is not supported in CLM.** Each worker writes its own temporary CSV fragment; the script merges them into the final CSV in original subscription order after all workers finish. Per-subscription console output is **streamed live** as workers emit it, so lines from different subscriptions may interleave - each line carries the subscription ID so the output stays parseable. A `Write-Progress` bar shows live `done / in-flight` counts together with a per-worker label (e.g. `#2(page 8/14)`) so forward motion is visible across all in-flight workers.

**Error Logging:** If any errors occur during the execution of the KQL query, they will be logged in a file with the `.failed` extension.

**Pre-flight categorization:** Before running per-subscription queries, three batched Azure Resource Graph probes (~3s) classify each input subscription into one of: `MCSB enabled` (queryable, has the `ascScore` baseline), `MCSB not assigned` (Defender for Cloud is registered but the MCSB compliance standard is not assigned), `Defender Foundational CSPM not enabled` (no `Microsoft.Security/pricings` resource exists on the sub), or `no access (pre-flight)` (sub not visible at ARM at all - no RBAC). Only `MCSB enabled` subs go through the per-sub loop; the others are skipped and listed in the report with targeted remediation guidance. If pre-flight itself fails (network, throttling), the script falls back to querying every input subscription.

**Subscription categorization:** After the per-sub loop, each queried subscription is classified as **with data**, **no data** (no `microsoft.security/assessments` rows returned), **Failed - access denied (per-query)** (passed pre-flight but the per-sub Search-AzGraph call returned `AuthorizationFailed` / `Forbidden` / `AccessDenied` - rare; usually mid-run RBAC change or token refresh failure), or **Failed - other errors**. Counts are shown in an `EXPORT SUMMARY` block at the end of the run, and the per-subscription IDs are written to the report file (see below).

**CSA remediation guidance:** When data quality gaps are detected (no-data, per-query failures, or any pre-flight skip bucket), the script prints a guidance block listing the affected subscription IDs, the root cause, and the configurable `RemediationUrls` from the JSON parameter file.

**Auto-generated report file:** After every run a `{BaseFileName}_{Timestamp}.report.txt` file is written next to the CSV. It includes environment info (user, tenant, parameter file), the export summary, secure score, per-category subscription ID lists, and next steps when gaps are present.

**Secure-score visibility:** The `EXPORT SUMMARY` block shows `Secure score returned: X of Y subscriptions` so a partial result (e.g., only 1 of 87 subs has a `microsoft.security/securescores` resource) is immediately obvious instead of being presented as a tenant-wide average. The report file lists the affected subscriptions in `SUBSCRIPTIONS WITHOUT SECURE SCORE` (no securescores resource) and `SUBSCRIPTIONS WITH SECURE SCORE QUERY FAILURE` (query errored) sections.


## Execution

If there is an existing Azure session you may proceed with it or select ‘N’ to re-authenticate:

![alt text](images/session.png)

If you have access to multiple tenants, you will be prompted to select the desired tenant.
![alt text](images/tenants.png)



In the following example, 5 subscriptions were queried, and data was exported for 4 of them.  
The missing subscription (Yellow) was likely due to lack of access or other reasons.  
**This is not an error.**  
Depending on the number of subscriptions and the size of the data sets, the script may run for multiple hours.  
**The script calculates the overall secure score across the subscriptions at the end.**
![alt text](images/execution.png)



# Script Parameter File: `MDC_Params.json`

This JSON file defines input parameters for the `ESA_MDC_DataExport.ps1` script when exporting **MDC secure score recommendations**.

```json
{
  "QueryFile": "MDC.kql",
  "SubscriptionIds": ["*"],
  "Parallel": false,
  "RemediationUrls": [
    { "Label": "Onboard Defender for Cloud at management group level", "Url": "https://learn.microsoft.com/en-us/azure/defender-for-cloud/enable-defender-for-cloud-management-groups" },
    { "Label": "Microsoft Cloud Security Benchmark overview",          "Url": "https://learn.microsoft.com/en-us/security/benchmark/azure/overview" }
  ],
  "_comments": {
    "QueryFile": "KQL Query file. Do not change!",
    "SubscriptionIds": "Comma-separated subscription IDs or '*' for all available subscriptions. If you specify specific subscriptions, ensure you connect to the correct tenant (if you have access to multiple tenants) during script execution. If you don't have access to some subscriptions, the script will continue with the remaining ones.",
    "Parallel": "Default false. Set to true to query subscriptions in parallel for faster runs on large tenants - the script auto-sizes the worker pool. EXPERIMENTAL: requires PowerShell 7+ and the 'ThreadJob' module (downloaded automatically if missing).",
    "RemediationUrls": "Optional. Links shown in the CSA remediation guidance block (and the report file) when data quality gaps are detected. Each entry needs a Label and a Url. Leave the array empty to suppress the reference list."
  }
}
```

| **Parameter**     | **Description**                                                                                                                                                                                                                                                                            |
|-------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `QueryFile`       | The file containing the KQL query. **Do not modify.**                                                                                                                                                                                                                                      |
| `SubscriptionIds` | To export data for all available subscriptions, keep the default value `'*'`. Otherwise, specify the subscription IDs to be exported. Example: `["09b43e75...", "4fc2c46b...", ...]`<br>If you don’t have access to some subscriptions, the script will continue with the remaining ones. |
| `Parallel`       | Default `false` (serial). Set to `true` to query subscriptions in parallel for faster runs on large tenants - the script auto-sizes the worker pool. **EXPERIMENTAL** and requires **PowerShell 7+** plus the `ThreadJob` module (downloaded automatically if missing).      |
| `RemediationUrls` | Optional. Array of `{Label, Url}` entries shown in the CSA remediation guidance block (and the report file) when data quality gaps are detected. Leave empty to suppress the reference list.                                                                                              |



# Script Parameter File: `MCSB_Params.json`

This JSON file defines input parameters for the `ESA_MDC_DataExport.ps1` script when exporting **MCSB regulatory compliance** data.

---



```json
{
  "QueryFile": "MCSB.kql",
  "SubscriptionIds": ["*"],
  "Parallel": false,
  "RemediationUrls": [
    { "Label": "Onboard Defender for Cloud at management group level", "Url": "https://learn.microsoft.com/en-us/azure/defender-for-cloud/enable-defender-for-cloud-management-groups" },
    { "Label": "Microsoft Cloud Security Benchmark overview",          "Url": "https://learn.microsoft.com/en-us/security/benchmark/azure/overview" }
  ],
  "_comments": {
    "QueryFile": "KQL Query file. Do not change!",
    "SubscriptionIds": "Comma-separated subscription IDs or '*' for all available subscriptions. If you specify specific subscriptions, ensure you connect to the correct tenant (if you have access to multiple tenants) during script execution. If you don't have access to some subscriptions, the script will continue with the remaining ones.",
    "Parallel": "Default false. Set to true to query subscriptions in parallel for faster runs on large tenants - the script auto-sizes the worker pool. EXPERIMENTAL: requires PowerShell 7+ and the 'ThreadJob' module (downloaded automatically if missing).",
    "RemediationUrls": "Optional. Links shown in the CSA remediation guidance block (and the report file) when data quality gaps are detected. Each entry needs a Label and a Url. Leave the array empty to suppress the reference list."
  }
}
```

## Parameter Descriptions

| **Parameter**      | **Description**                                                                                                                                                                                                                                                                            |
|--------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `QueryFile`        | The file containing the KQL query. **Do not modify.**                                                                                                                                                                                                                                      |
| `SubscriptionIds`  | To export data for all available subscriptions, keep the default value `'*'`. Otherwise, specify the subscription IDs to be exported. Example: `["09b43e75...", "4fc2c46b...", ...]`<br>If you don’t have access to some subscriptions, the script will continue with the remaining ones. |
| `Parallel`         | Default `false` (serial). Set to `true` to query subscriptions in parallel for faster runs on large tenants - the script auto-sizes the worker pool. **EXPERIMENTAL** and requires **PowerShell 7+** plus the `ThreadJob` module (downloaded automatically if missing).      |
| `RemediationUrls`  | Optional. Array of `{Label, Url}` entries shown in the CSA remediation guidance block (and the report file) when data quality gaps are detected. Leave empty to suppress the reference list.                                                                                              |

# Script Parameter File: `MDC_RiskBased_Params.json`

This JSON file defines input parameters for the `ESA_MDC_DataExport.ps1` script when exporting **MDC risk-based recommendations and attack paths**.

```json
{
    "Mode": "RiskBased",
    "QueryFile": "MDC_RiskBased.kql",
    "AttackPathsQueryFile": "MDC_AttackPaths.kql",
    "SubscriptionIds": ["*"],
    "Parallel": false,
    "RemediationUrls": [
        { "Label": "Defender for Cloud risk prioritization", "Url": "https://learn.microsoft.com/azure/defender-for-cloud/risk-prioritization" }
    ],
    "_comments": {
        "Mode": "RiskBased. Do not change!",
        "QueryFile": "KQL Query file. Do not change!",
        "AttackPathsQueryFile": "KQL Query file for the attack paths. Do not change!",
        "SubscriptionIds": "Comma-separated subscription IDs or '*' for all available subscriptions. If you specify specific subscriptions, ensure you connect to the correct tenant (if you have access to multiple tenants) during script execution. If you don't have access to some subscriptions, the script will continue with the remaining ones.",
        "Parallel": "Default false. Set to true to query subscriptions in parallel for faster runs on large tenants - the script auto-sizes the worker pool. EXPERIMENTAL: requires PowerShell 7+ and the 'ThreadJob' module (downloaded automatically if missing).",
        "RemediationUrls": "Optional. Links shown in the CSA remediation guidance block (and the report file) when data quality gaps are detected. Each entry needs a Label and a Url. Leave the array empty to suppress the reference list."
    }
}
```

| **Parameter**            | **Description**                                                                                                                                       |
|--------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| `Mode`                   | Must be `"RiskBased"` to run this export.                                                                                                             |
| `QueryFile`              | The file containing the KQL query for the recommendations. **Do not modify.**                                                                         |
| `AttackPathsQueryFile`   | The file containing the KQL query for the attack paths. **Do not modify.**                                                                            |
| `SubscriptionIds`        | Same as for `MDC_Params.json`.                                                                                                                         |
| `Parallel`               | Same as for `MDC_Params.json`.                                                                                                                         |
| `RemediationUrls`        | Same as for `MDC_Params.json`.                                                                                                                         |

# Script Parameter File: `Entitlements_Params.json`

This JSON file drives the **optional entitlements export** (`"Mode": "Entitlements"`). Instead of the recommendation-findings pipeline, the script exports two licensing files that make the ESA roadmap's licensing guidance precise (owned vs. buy vs. enable-a-Defender-plan).

```json
{
  "Mode": "Entitlements",
  "SubscriptionIds": ["*"],
  "ExportDefenderPlans": true,
  "ExportLicenseInventory": true
}
```

| **Parameter**                 | **Description**                                                                                                                                                                             |
|-------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `Mode`                        | Must be `"Entitlements"` to run this export path. Omitting it runs the standard MDC/MCSB findings export.                                                                                  |
| `SubscriptionIds`             | `'*'` for all subscriptions in the selected tenant, or an explicit list. Defender plans are read from every listed subscription; the license inventory is tenant-wide regardless.          |
| `ExportDefenderPlans`         | Default `true`. Set to `false` to skip the Defender for Cloud plans export.                                                                                                                |
| `ExportLicenseInventory`      | Default `true`. Set to `false` to skip the Microsoft 365 license inventory export.                                                                                                         |

**Permissions:** the Defender plans export needs **Reader** or **Security Reader** on the subscriptions; the license inventory needs **directory read access** (e.g. Microsoft Entra **Global Reader** or `Directory.Read.All`). Each export is best-effort and independent - if one is not permitted, the other still runs. No extra modules are required (the license export reuses the current Azure sign-in to mint a Microsoft Graph token). Both files are auto-detected by their column headers in the ESA data-prep pipeline.

## 📦 Downloads

- [ESA_MDC_DataExport.ps1](https://github.com/microsoft/ESA/blob/main/src/ESA_MDC_DataExport.ps1)
- [MCSB.kql](https://github.com/microsoft/ESA/blob/main/src/MCSB.kql)
- [MCSB_Params.json](https://github.com/microsoft/ESA/blob/main/src/MCSB_Params.json)
- [MDC.kql](https://github.com/microsoft/ESA/blob/main/src/MDC.kql)
- [MDC_Params.json](https://github.com/microsoft/ESA/blob/main/src/MDC_Params.json)
- [MDC_RiskBased.kql](https://github.com/microsoft/ESA/blob/main/src/MDC_RiskBased.kql)
- [MDC_AttackPaths.kql](https://github.com/microsoft/ESA/blob/main/src/MDC_AttackPaths.kql)
- [MDC_RiskBased_Params.json](https://github.com/microsoft/ESA/blob/main/src/MDC_RiskBased_Params.json)
- [Entitlements_Params.json](https://github.com/microsoft/ESA/blob/main/src/Entitlements_Params.json)
- [README.md](https://github.com/microsoft/ESA/blob/main/README.md)

### 📥 Download All Files via PowerShell

To download all files listed above into the current folder, paste the following line into a PowerShell terminal:

```powershell
$b='https://raw.githubusercontent.com/microsoft/ESA/main'; (Invoke-RestMethod "$b/src/files-list.txt") -split '\r?\n' | Where-Object { $_ } | ForEach-Object { Invoke-WebRequest "$b/src/$_" -OutFile $_ -UseBasicParsing }; Invoke-WebRequest "$b/README.md" -OutFile README.md -UseBasicParsing
```

# Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft 
trademarks or logos is subject to and must follow 
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship.
Any use of third-party trademarks or logos are subject to those third-party's policies.
