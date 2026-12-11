# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
#
# Creates the single-tenant, read-only Entra app for the Tallyward Microsoft connector.
# Run it yourself as a Global Administrator or Privileged Role Administrator (admin consent for
# application permissions). It creates NO client secret. Choose one credential:
#   -FederatedIssuer/-FederatedSubject  workload identity federation (AKS, GitHub OIDC, any OIDC issuer)
#   -CertificatePath                    public certificate (.cer/.pem) whose private key the collector holds
# Permission ids are looked up by name from the Microsoft Graph service principal; none are hard-coded.
# Requires the Microsoft.Graph PowerShell modules. NOT YET TESTED AGAINST A LIVE TENANT.
#
#   ./entra-setup.ps1 -FederatedIssuer https://token.actions.githubusercontent.com `
#                     -FederatedSubject repo:ORG/REPO:environment:tallyward [-Defender] [-Agent365]
param(
    [string]$DisplayName = "tallyward-readonly",
    [string]$FederatedIssuer,
    [string]$FederatedSubject,
    [string]$CertificatePath,
    [switch]$Defender,
    [switch]$Agent365
)
$ErrorActionPreference = "Stop"

# Must match the "core" permissions in the connector's access manifest (`tallyward connect manifest microsoft`).
$Permissions = @("AgentIdentity.Read.All", "AgentIdentityBlueprint.Read.All", "Application.Read.All",
                 "User.Read.All", "AuditLog.Read.All")
if ($Defender) { $Permissions += "ThreatHunting.Read.All" }
if ($Agent365) { $Permissions += "CopilotPackages.Read.All" }

if (-not $FederatedIssuer -and -not $CertificatePath) {
    throw "Give -FederatedIssuer/-FederatedSubject or -CertificatePath. Client secrets are not supported."
}

Connect-MgGraph -Scopes "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All" -NoWelcome
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"

$access = @()
foreach ($p in $Permissions) {
    $role = $graph.AppRoles | Where-Object { $_.Value -eq $p -and $_.AllowedMemberTypes -contains "Application" }
    if (-not $role) { throw "Microsoft Graph has no application permission named $p in this cloud" }
    $access += @{ Id = $role.Id; Type = "Role" }
}

$app = New-MgApplication -DisplayName $DisplayName -SignInAudience "AzureADMyOrg" `
    -RequiredResourceAccess @(@{ ResourceAppId = $graph.AppId; ResourceAccess = $access }) `
    -Tags @("tallyward-readonly-connector")
$sp = New-MgServicePrincipal -AppId $app.AppId

# Admin consent for application permissions = one app role assignment per permission.
foreach ($a in $access) {
    New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id `
        -ResourceId $graph.Id -AppRoleId $a.Id | Out-Null
}

if ($FederatedIssuer) {
    if (-not $FederatedSubject) { throw "-FederatedSubject is required with -FederatedIssuer" }
    New-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id -Name "tallyward-collector" `
        -Issuer $FederatedIssuer -Subject $FederatedSubject -Audiences @("api://AzureADTokenExchange") | Out-Null
}
if ($CertificatePath) {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertificatePath)
    Update-MgApplication -ApplicationId $app.Id -KeyCredentials @(@{
        Type = "AsymmetricX509Cert"; Usage = "Verify"; Key = $cert.RawData; DisplayName = "tallyward-collector" })
}

Write-Output "Created $DisplayName"
Write-Output "  AZURE_TENANT_ID=$((Get-MgContext).TenantId)"
Write-Output "  AZURE_CLIENT_ID=$($app.AppId)"
Write-Output "  permissions: $($Permissions -join ', ')"
Write-Output "Rollback: Remove-MgApplication -ApplicationId $($app.Id)"
