#!/usr/bin/env sh
# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
#
# Azure CLI version of entra-setup.ps1: creates the single-tenant, read-only Entra app for the
# Tallyward Microsoft connector. Run it yourself, signed in with `az login` as a Global Administrator.
# No client secret is created. Permission ids are looked up by name, never hard-coded.
# NOT YET TESTED AGAINST A LIVE TENANT.
#
#   FED_ISSUER=https://token.actions.githubusercontent.com FED_SUBJECT=repo:ORG/REPO:environment:tallyward \
#     sh entra-setup.sh            # or CERT_FILE=collector.pem sh entra-setup.sh
#   MODULES="defender agent365"   adds ThreatHunting.Read.All / CopilotPackages.Read.All
set -eu
NAME="${NAME:-tallyward-readonly}"
GRAPH=00000003-0000-0000-c000-000000000000
# Must match the "core" permissions in the connector's access manifest (`tallyward connect manifest microsoft`).
PERMS="AgentIdentity.Read.All AgentIdentityBlueprint.Read.All Application.Read.All User.Read.All AuditLog.Read.All"
for m in ${MODULES:-}; do
  case "$m" in
    defender) PERMS="$PERMS ThreatHunting.Read.All" ;;
    agent365) PERMS="$PERMS CopilotPackages.Read.All" ;;
    *) echo "unknown module $m" >&2; exit 2 ;;
  esac
done
if [ -z "${FED_ISSUER:-}" ] && [ -z "${CERT_FILE:-}" ]; then
  echo "set FED_ISSUER and FED_SUBJECT, or CERT_FILE; client secrets are not supported" >&2; exit 2
fi

APP_ID=$(az ad app create --display-name "$NAME" --sign-in-audience AzureADMyOrg --query appId -o tsv)
az ad sp create --id "$APP_ID" >/dev/null
for p in $PERMS; do
  ROLE=$(az ad sp show --id "$GRAPH" --query "appRoles[?value=='$p' && contains(allowedMemberTypes, 'Application')].id" -o tsv)
  [ -n "$ROLE" ] || { echo "no application permission named $p" >&2; exit 3; }
  az ad app permission add --id "$APP_ID" --api "$GRAPH" --api-permissions "$ROLE=Role" >/dev/null
done
az ad app permission admin-consent --id "$APP_ID"

if [ -n "${FED_ISSUER:-}" ]; then
  : "${FED_SUBJECT:?FED_SUBJECT is required with FED_ISSUER}"
  az ad app federated-credential create --id "$APP_ID" --parameters \
    "{\"name\":\"tallyward-collector\",\"issuer\":\"$FED_ISSUER\",\"subject\":\"$FED_SUBJECT\",\"audiences\":[\"api://AzureADTokenExchange\"]}" >/dev/null
fi
if [ -n "${CERT_FILE:-}" ]; then
  # --append keeps any existing credentials (without it the reset clears them)
  az ad app credential reset --id "$APP_ID" --cert "@$CERT_FILE" --append >/dev/null
fi

echo "Created $NAME"
echo "  AZURE_TENANT_ID=$(az account show --query tenantId -o tsv)"
echo "  AZURE_CLIENT_ID=$APP_ID"
echo "  permissions: $PERMS"
echo "Rollback: az ad app delete --id $APP_ID"
