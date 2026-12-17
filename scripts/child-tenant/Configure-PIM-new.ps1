# CVLT cross-tenant child onboarding: Microsoft Entra Global Administrator PIM.
# Replaces scripts/child-tenant/Configure-PIM.ps1 after review/merge.
# Read-only by default. -ApplyEligibility and -ApplyApprovers are explicit, independent writes.
# Microsoft Graph PowerShell (Connect-MgGraph, Invoke-MgGraphRequest) required.
# Example read-only login:
# Connect-MgGraph -TenantId '<child-tenant-guid>' -Scopes 'Directory.Read.All','RoleManagement.Read.Directory','RoleEligibilitySchedule.Read.Directory','RoleManagementPolicy.Read.Directory'
# For -ApplyEligibility add RoleEligibilitySchedule.ReadWrite.Directory, and for
# -ApplyApprovers add RoleManagementPolicy.ReadWrite.Directory; privileged
# admin consent and a suitable Entra privileged role may also be required.
# Per-tenant object IDs MUST be discovered in the target tenant; do not reuse IDs from another tenant.
# The 8-person approver cohort reflects approved CVLT-synced approvers; the four
# other names in the 12-person GUI reference are intentionally NOT provisioned.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()][string]$TenantId,

    [string]$TenantName = 'ChildTenant',

    [switch]$ApplyEligibility,
    [switch]$ApplyApprovers,

    [string]$ReportPath = './PIM-Audit.csv'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$GraphBase = 'https://graph.microsoft.com/v1.0'

# 18 individually synchronized CVLT identities (includes Gaurav Gurjar).
# Display-name [A] decoration is NOT a reliable identifier.
$GaAliases = @(
    'ak', 'avedhanayakis', 'cd', 'cpfiester', 'DavidL', 'gautamk',
    'jgorodetsky', 'kpratt', 'kisaacp', 'kkisicki', 'MikeM', 'priyanshu',
    'rajeshwari', 'rg', 'RobO', 'rperaza', 'tedward', 'ggurjar'
)

# CVLT identities approved as primary approvers in the established 8-person tenant baseline.
# They must ALSO be GA PIM eligible. The 4 additional GUI-reference names are
# deferred and must not be silently added to child tenants.
$ApproverAliases = @(
    'avedhanayakis', 'cpfiester', 'jgorodetsky', 'kisaacp',
    'ggurjar', 'gautamk', 'kkisicki', 'DavidL'
)

function Get-GraphCollection {
    param([Parameter(Mandatory)][string]$Uri)
    $Items = [System.Collections.Generic.List[object]]::new()
    $Next = $Uri
    $Visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    while ($Next) {
        if (-not $Visited.Add($Next)) { throw "Graph pagination loop: $Next" }
        $Page = Invoke-MgGraphRequest -Method GET -Uri $Next -ErrorAction Stop
        foreach ($Item in @($Page.value)) { if ($null -ne $Item) { $Items.Add($Item) } }
        $Next = $null
        if ($Page -is [System.Collections.IDictionary]) {
            if ($Page.Contains('@odata.nextLink')) { $Next = $Page['@odata.nextLink'] }
        }
        elseif ($Page.PSObject.Properties['@odata.nextLink']) {
            $Next = $Page.'@odata.nextLink'
        }
    }
    return $Items.ToArray()
}

function Resolve-CvltUser {
    param([Parameter(Mandatory)][string]$Alias, [Parameter(Mandatory)][object[]]$Users)
    $ExpectedMail = "$Alias@cvlt.onmicrosoft.com"
    $Prefix = "${Alias}_cvlt.onmicrosoft.com#EXT#@"
    $Matches = @($Users | Where-Object {
        $_.userPrincipalName -and $_.userPrincipalName.StartsWith($Prefix, [System.StringComparison]::OrdinalIgnoreCase)
    })
    if ($Matches.Count -ne 1) {
        return [pscustomobject]@{ Status = $(if ($Matches.Count -eq 0) { 'NOT_FOUND' } else { 'AMBIGUOUS' }); User = $null }
    }
    $User = $Matches[0]
    $Mails = @($User.mail) + @($User.otherMails)
    if (-not @($Mails | Where-Object { $_ -and $_.Equals($ExpectedMail, [System.StringComparison]::OrdinalIgnoreCase) }).Count) {
        return [pscustomobject]@{ Status = 'MAIL_MISMATCH'; User = $User }
    }
    return [pscustomobject]@{ Status = 'RESOLVED'; User = $User }
}

function Test-CurrentEligibility {
    param([Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$RoleId, [Parameter(Mandatory)][object[]]$Instances)
    $Now = [DateTimeOffset]::UtcNow
    foreach ($Instance in $Instances) {
        if ($Instance.principalId -ne $PrincipalId -or $Instance.roleDefinitionId -ne $RoleId) { continue }
        if ($Instance.directoryScopeId -ne '/') { continue }
        if ($Instance.startDateTime -and [DateTimeOffset]::Parse($Instance.startDateTime) -gt $Now) { continue }
        if ($Instance.endDateTime -and [DateTimeOffset]::Parse($Instance.endDateTime) -le $Now) { continue }
        return $true
    }
    return $false
}

if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
    throw 'Microsoft.Graph.Authentication module not loaded. Install/Import it, then Connect-MgGraph.'
}
$Context = Get-MgContext
if (-not $Context) { throw 'Not connected to Microsoft Graph. STOP.' }
if ($Context.TenantId -ne $TenantId) {
    throw "Wrong Graph tenant: expected $TenantId; got '$($Context.TenantId)'. STOP."
}
if (@($GaAliases | Sort-Object -Unique).Count -ne 18) { throw 'Internal error: expected 18 unique CVLT identities.' }
if (@($ApproverAliases | Sort-Object -Unique).Count -ne 8) { throw 'Internal error: expected 8 unique approvers.' }
foreach ($Alias in $ApproverAliases) {
    if ($Alias -notin $GaAliases) { throw "Approver outside the 18-person PIM baseline: $Alias" }
}

Write-Host "Auditing Global Administrator PIM for $TenantName ($TenantId)"
# Fetch tenant-local objects; never use IDs copied from the source or another child.
$Users = @(Get-GraphCollection "$GraphBase/users?`$select=id,displayName,userPrincipalName,mail,otherMails&`$top=999")
$Roles = @(Get-GraphCollection "$GraphBase/roleManagement/directory/roleDefinitions?`$select=id,displayName&`$top=999")
$GaRole = @($Roles | Where-Object { $_.displayName -eq 'Global Administrator' })
if ($GaRole.Count -ne 1) { throw 'Global Administrator role could not be resolved uniquely. STOP.' }
$RoleId = $GaRole[0].id
$Instances = @(Get-GraphCollection "$GraphBase/roleManagement/directory/roleEligibilityScheduleInstances?`$top=999")

$Audit = [System.Collections.Generic.List[object]]::new()
foreach ($Alias in $GaAliases) {
    $Match = Resolve-CvltUser -Alias $Alias -Users $Users
    $Eligible = $false
    if ($Match.Status -eq 'RESOLVED') {
        $Eligible = Test-CurrentEligibility -PrincipalId $Match.User.id -RoleId $RoleId -Instances $Instances
    }
    $Audit.Add([pscustomobject]@{
        Alias = $Alias
        ExpectedCvltEmail = "$Alias@cvlt.onmicrosoft.com"
        TenantUPN = $(if ($Match.User) { $Match.User.userPrincipalName } else { '' })
        ObjectId = $(if ($Match.User) { $Match.User.id } else { '' })
        Identity = $Match.Status
        GAEligibility = $(if ($Match.Status -ne 'RESOLVED') { 'UNKNOWN' } elseif ($Eligible) { 'ELIGIBLE' } else { 'MISSING' })
        IsApprover = ($Alias -in $ApproverAliases)
        ApproverConfigured = 'NOT_CHECKED'
    })
}

# Resolve PIM policy assigned to Global Administrator for the tenant scope.
$PolicyFilter = [uri]::EscapeDataString("scopeId eq '/' and scopeType eq 'DirectoryRole'")
$Policies = @(Get-GraphCollection "$GraphBase/policies/roleManagementPolicyAssignments?`$filter=$PolicyFilter&`$top=999")
$Matches = @($Policies | Where-Object { $_.roleDefinitionId -eq $RoleId -and $_.scopeId -eq '/' -and $_.scopeType -eq 'DirectoryRole' })
if ($Matches.Count -ne 1) { throw "Expected one tenant GA PIM policy assignment; found $($Matches.Count). STOP." }
$PolicyId = $Matches[0].policyId
$Rules = @(Get-GraphCollection "$GraphBase/policies/roleManagementPolicies/$PolicyId/rules?`$top=999")
$ApprovalRules = @($Rules | Where-Object { $_.id -eq 'Approval_EndUser_Assignment' })
if ($ApprovalRules.Count -ne 1) { throw 'GA activation approval rule not found uniquely. STOP.' }
$ApprovalRule = $ApprovalRules[0]
$Stages = @($ApprovalRule.setting.approvalStages)
$ConfiguredIds = @()
foreach ($Stage in $Stages) {
    foreach ($Person in @($Stage.primaryApprovers)) {
        if ($Person.'@odata.type' -eq '#microsoft.graph.singleUser' -and $Person.userId) {
            $ConfiguredIds += $Person.userId
        }
    }
}
foreach ($Row in $Audit) {
    if ($Row.IsApprover) {
        $Row.ApproverConfigured = $(if ($Row.Identity -ne 'RESOLVED') { 'UNKNOWN' } elseif ($Row.ObjectId -in $ConfiguredIds) { 'CONFIGURED' } else { 'MISSING' })
    }
}

if ($ApplyEligibility) {
    foreach ($Row in $Audit) {
        if ($Row.Identity -ne 'RESOLVED' -or $Row.GAEligibility -ne 'MISSING') { continue }
        if ($PSCmdlet.ShouldProcess("$($Row.Alias) ($($Row.ObjectId))", 'Create tenant-wide GA PIM eligible assignment')) {
            $Body = @{
                action = 'adminAssign'
                principalId = $Row.ObjectId
                roleDefinitionId = $RoleId
                directoryScopeId = '/'
                justification = 'Approved cross-tenant onboarding GA eligibility'
                scheduleInfo = @{
                    startDateTime = [DateTimeOffset]::UtcNow.ToString('o')
                    expiration = @{ type = 'noExpiration' }
                }
            } | ConvertTo-Json -Depth 12
            try {
                $null = Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/roleManagement/directory/roleEligibilityScheduleRequests" -Body $Body -ContentType 'application/json' -ErrorAction Stop
                $Row.GAEligibility = 'REQUEST_SUBMITTED'
            }
            catch {
                $Row.GAEligibility = 'REQUEST_FAILED'
                Write-Warning "Eligibility request failed for $($Row.Alias): $_"
            }
        }
    }
    # Re-read actual instances; submitting requests does NOT mean eligibility is effective.
    $Instances = @(Get-GraphCollection "$GraphBase/roleManagement/directory/roleEligibilityScheduleInstances?`$top=999")
    foreach ($Row in $Audit) {
        if ($Row.Identity -eq 'RESOLVED' -and (Test-CurrentEligibility -PrincipalId $Row.ObjectId -RoleId $RoleId -Instances $Instances)) {
            $Row.GAEligibility = 'ELIGIBLE'
        }
    }
}

if ($ApplyApprovers) {
    # Prevent a misconfigured GA activation policy: every approved approver must
    # resolve uniquely and have EFFECTIVE GA PIM eligibility before policy update.
    $Invalid = @($Audit | Where-Object { $_.IsApprover -and ($_.Identity -ne 'RESOLVED' -or $_.GAEligibility -ne 'ELIGIBLE') })
    if ($Invalid.Count) {
        Write-Warning "Approver policy unchanged: identities not currently PIM eligible: $($Invalid.Alias -join ', ')"
    }
    elseif ($Stages.Count -ne 1 -or $ApprovalRule.setting.approvalMode -notin @('SingleStage', 'NoApproval')) {
        Write-Warning 'Approver policy unchanged: not a single-stage approval policy.'
    }
    else {
        # Preserve current primary approvers and stage settings, never replace
        # with just the desired eight or overwrite unrelated policy rules.
        $CurrentStage = $Stages[0]
        $OtherApproverTypes = @(@($CurrentStage.primaryApprovers) | Where-Object { $_ -and $_.'@odata.type' -ne '#microsoft.graph.singleUser' })
        $OtherEscalationTypes = @(@($CurrentStage.escalationApprovers) | Where-Object { $_ -and $_.'@odata.type' -ne '#microsoft.graph.singleUser' })
        if ($OtherApproverTypes.Count -gt 0 -or $OtherEscalationTypes.Count -gt 0) {
            Write-Warning 'Approver policy unchanged: policy contains unsupported approver identity types; review in portal.'
        }
        else {
            $Primary = @(
                foreach ($Person in @($CurrentStage.primaryApprovers)) {
                    @{ '@odata.type' = '#microsoft.graph.singleUser'; userId = $Person.userId }
                }
            )
            $Escalation = @(
                foreach ($Person in @($CurrentStage.escalationApprovers)) {
                    @{ '@odata.type' = '#microsoft.graph.singleUser'; userId = $Person.userId }
                }
            )
            $Adds = @($Audit | Where-Object { $_.IsApprover -and $_.ObjectId -notin $ConfiguredIds })
            foreach ($Row in $Adds) {
                $Primary += @{ '@odata.type' = '#microsoft.graph.singleUser'; userId = $Row.ObjectId }
            }
            if (-not $ApprovalRule.setting.isApprovalRequired -or $Adds.Count -gt 0) {
                $StageSettings = @{
                    '@odata.type' = '#microsoft.graph.unifiedApprovalStage'
                    approvalStageTimeOutInDays = $CurrentStage.approvalStageTimeOutInDays
                    isApproverJustificationRequired = $CurrentStage.isApproverJustificationRequired
                    escalationTimeInMinutes = $CurrentStage.escalationTimeInMinutes
                    isEscalationEnabled = $CurrentStage.isEscalationEnabled
                    primaryApprovers = @($Primary)
                    escalationApprovers = @($Escalation)
                }
                $Settings = @{
                    '@odata.type' = '#microsoft.graph.approvalSettings'
                    approvalMode = 'SingleStage'
                    isApprovalRequired = $true
                    isApprovalRequiredForExtension = $ApprovalRule.setting.isApprovalRequiredForExtension
                    isRequestorJustificationRequired = $ApprovalRule.setting.isRequestorJustificationRequired
                    approvalStages = @($StageSettings)
                }
                $Body = @{
                    '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyApprovalRule'
                    setting = $Settings
                } | ConvertTo-Json -Depth 25
                if ($PSCmdlet.ShouldProcess("GA role activation policy $PolicyId", "Enable approval and add $($Adds.Count) missing CVLT approver(s)")) {
                    $null = Invoke-MgGraphRequest -Method PATCH -Uri "$GraphBase/policies/roleManagementPolicies/$PolicyId/rules/$($ApprovalRule.id)" -Body $Body -ContentType 'application/json' -ErrorAction Stop
                    Write-Host "Approver policy PATCH submitted; $($Adds.Count) missing CVLT approver(s) added."
                }
            } else { Write-Host 'GA approval enabled and all 8 approved CVLT approvers already configured.' }
        }
    }
    # Read back effective PIM approval policy rather than assume PATCH succeeded.
    $ApprovalRule = Invoke-MgGraphRequest -Method GET -Uri "$GraphBase/policies/roleManagementPolicies/$PolicyId/rules/$($ApprovalRule.id)" -ErrorAction Stop
    $ConfiguredIds = @(
        foreach ($Stage in @($ApprovalRule.setting.approvalStages)) {
            foreach ($Person in @($Stage.primaryApprovers)) {
                if ($Person.'@odata.type' -eq '#microsoft.graph.singleUser' -and $Person.userId) { $Person.userId }
            }
        }
    )
    foreach ($Row in $Audit) {
        if ($Row.IsApprover -and $Row.Identity -eq 'RESOLVED') {
            $Row.ApproverConfigured = $(if ($Row.ObjectId -in $ConfiguredIds) { 'CONFIGURED' } else { 'MISSING' })
        }
    }
}

$Audit | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding utf8
$Audit | Format-Table Alias, Identity, GAEligibility, IsApprover, ApproverConfigured -AutoSize
$EligibleCount = @($Audit | Where-Object GAEligibility -eq 'ELIGIBLE').Count
$ApproverCount = @($Audit | Where-Object { $_.IsApprover -and $_.ApproverConfigured -eq 'CONFIGURED' }).Count
$EligibleApproverCount = @($Audit | Where-Object { $_.IsApprover -and $_.GAEligibility -eq 'ELIGIBLE' }).Count
Write-Host "Confirmed GA PIM eligible: $EligibleCount / 18; approvers GA eligible: $EligibleApproverCount / 8; approvers configured: $ApproverCount / 8"
Write-Host "PIM approval required: $($ApprovalRule.setting.isApprovalRequired); report: $ReportPath"
Write-Host 'Note: request-submitted is not proof of eligibility. Resolve pending records and rerun read-only audit.'
