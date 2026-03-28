"""
azure_security.py
Simulates Azure security governance utilities:
- Azure Policy definition and assignment validation
- Defender for Cloud posture assessment
- Key Vault access policy and RBAC validation
- Private Endpoint configuration checker
- Microsoft Sentinel alert rule structure
- RBAC role assignment validation
- NSG rule analysis
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# Azure Policy
# ---------------------------------------------------------------------------

VALID_POLICY_EFFECTS = {
    "Audit", "AuditIfNotExists", "Deny", "DeployIfNotExists",
    "Disabled", "Modify", "Append",
}


def validate_policy_definition(definition: dict) -> tuple[bool, list[str]]:
    """Validate an Azure Policy definition structure."""
    errors = []
    if not definition.get("name"):
        errors.append("Policy definition must have a name")
    props = definition.get("properties", {})
    if not props.get("displayName"):
        errors.append("Policy must have a displayName")
    if not props.get("description"):
        errors.append("Policy must have a description")
    rule = props.get("policyRule", {})
    then = rule.get("then", {})
    effect = then.get("effect", "")
    if effect not in VALID_POLICY_EFFECTS:
        errors.append(f"Invalid policy effect: '{effect}'")
    return len(errors) == 0, errors


def build_deny_public_ip_policy() -> dict:
    """Build a policy definition that denies public IP creation."""
    return {
        "name": "deny-public-ip",
        "properties": {
            "displayName": "Deny creation of public IP addresses",
            "description": "Prevents creation of public IP addresses to enforce network isolation",
            "policyRule": {
                "if": {
                    "field": "type",
                    "equals": "Microsoft.Network/publicIPAddresses",
                },
                "then": {"effect": "Deny"},
            },
            "mode": "All",
        },
    }


def build_require_encryption_policy() -> dict:
    """Build a policy requiring encryption at rest."""
    return {
        "name": "require-storage-encryption",
        "properties": {
            "displayName": "Require encryption at rest for storage accounts",
            "description": "All storage accounts must have encryption enabled",
            "policyRule": {
                "if": {
                    "allOf": [
                        {"field": "type", "equals": "Microsoft.Storage/storageAccounts"},
                        {
                            "field": "Microsoft.Storage/storageAccounts/encryption.keySource",
                            "notEquals": "Microsoft.Keyvault",
                        },
                    ]
                },
                "then": {"effect": "AuditIfNotExists"},
            },
            "mode": "All",
        },
    }


def validate_policy_assignment(assignment: dict) -> tuple[bool, list[str]]:
    """Validate an Azure Policy assignment."""
    errors = []
    if not assignment.get("name"):
        errors.append("Assignment must have a name")
    if not assignment.get("scope"):
        errors.append("Assignment must specify a scope (subscription or resource group)")
    if not assignment.get("policyDefinitionId"):
        errors.append("Assignment must reference a policyDefinitionId")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Defender for Cloud
# ---------------------------------------------------------------------------

SECURE_SCORE_THRESHOLD = 70.0  # Minimum acceptable score for SC-cleared environments


def evaluate_secure_score(score: float) -> tuple[bool, str]:
    """Evaluate if the Defender for Cloud secure score meets the threshold."""
    if score >= SECURE_SCORE_THRESHOLD:
        return True, f"Secure score {score}% meets threshold ({SECURE_SCORE_THRESHOLD}%)"
    return False, f"Secure score {score}% is below required threshold ({SECURE_SCORE_THRESHOLD}%)"


def build_remediation_plan(recommendations: list[dict]) -> list[dict]:
    """Build a prioritised remediation plan from Defender recommendations."""
    severity_order = {"High": 0, "Medium": 1, "Low": 2}
    return sorted(
        recommendations,
        key=lambda r: (severity_order.get(r.get("severity", "Low"), 3), r.get("resource", "")),
    )


def count_recommendations_by_severity(recommendations: list[dict]) -> dict[str, int]:
    """Count Defender recommendations grouped by severity."""
    counts: dict[str, int] = {"High": 0, "Medium": 0, "Low": 0}
    for rec in recommendations:
        sev = rec.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1
    return counts


# ---------------------------------------------------------------------------
# Key Vault
# ---------------------------------------------------------------------------

KV_NAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9\-]{1,22}[a-zA-Z0-9]$")
VALID_KV_SKU = {"standard", "premium"}


def validate_key_vault_config(config: dict) -> tuple[bool, list[str]]:
    """Validate Azure Key Vault configuration."""
    errors = []
    name = config.get("name", "")
    if not KV_NAME_PATTERN.match(name):
        errors.append(f"Key Vault name '{name}' does not meet Azure naming requirements")
    if not config.get("soft_delete_enabled", False):
        errors.append("Soft delete must be enabled on Key Vault")
    if not config.get("purge_protection_enabled", False):
        errors.append("Purge protection must be enabled on Key Vault")
    if config.get("public_network_access", "Enabled") == "Enabled":
        errors.append("Public network access should be disabled (use Private Endpoints)")
    sku = config.get("sku", "")
    if sku not in VALID_KV_SKU:
        errors.append(f"Invalid Key Vault SKU: '{sku}'")
    return len(errors) == 0, errors


def build_key_vault_rbac_assignment(principal_id: str, role: str, kv_resource_id: str) -> dict:
    """Build an RBAC role assignment for Key Vault access."""
    valid_kv_roles = {
        "Key Vault Secrets User",
        "Key Vault Secrets Officer",
        "Key Vault Administrator",
        "Key Vault Reader",
    }
    if role not in valid_kv_roles:
        raise ValueError(f"Role '{role}' is not a valid Key Vault RBAC role")
    return {
        "principalId": principal_id,
        "roleDefinitionName": role,
        "scope": kv_resource_id,
    }


# ---------------------------------------------------------------------------
# Private Endpoints
# ---------------------------------------------------------------------------

VALID_PRIVATE_LINK_SERVICES = {
    "Microsoft.Storage/storageAccounts",
    "Microsoft.KeyVault/vaults",
    "Microsoft.Sql/servers",
    "Microsoft.ContainerRegistry/registries",
    "Microsoft.ServiceBus/namespaces",
}


def validate_private_endpoint_config(config: dict) -> tuple[bool, list[str]]:
    """Validate a Private Endpoint configuration."""
    errors = []
    resource_type = config.get("private_service_connection", {}).get("resource_type", "")
    if resource_type not in VALID_PRIVATE_LINK_SERVICES:
        errors.append(f"Resource type '{resource_type}' does not support Private Link")
    if not config.get("subnet_id"):
        errors.append("Private Endpoint must specify a subnet_id")
    if not config.get("private_dns_zone_group"):
        errors.append("Private Endpoint should have a private DNS zone group configured")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Microsoft Sentinel
# ---------------------------------------------------------------------------

VALID_ALERT_SEVERITIES = {"High", "Medium", "Low", "Informational"}
VALID_QUERY_FREQUENCIES = {"PT5M", "PT15M", "PT30M", "PT1H", "PT4H", "PT12H", "P1D"}


def validate_sentinel_alert_rule(rule: dict) -> tuple[bool, list[str]]:
    """Validate a Microsoft Sentinel scheduled alert rule."""
    errors = []
    if not rule.get("displayName"):
        errors.append("Alert rule must have a displayName")
    if not rule.get("query"):
        errors.append("Alert rule must have a KQL query")
    severity = rule.get("severity", "")
    if severity not in VALID_ALERT_SEVERITIES:
        errors.append(f"Invalid alert severity: '{severity}'")
    frequency = rule.get("queryFrequency", "")
    if frequency not in VALID_QUERY_FREQUENCIES:
        errors.append(f"Invalid queryFrequency: '{frequency}'")
    return len(errors) == 0, errors


def build_failed_login_alert(workspace_id: str) -> dict:
    """Build a Sentinel alert rule for failed login detection."""
    return {
        "displayName": "Multiple Failed Login Attempts",
        "query": "SigninLogs | where ResultType != '0' | summarize count() by UserPrincipalName | where count_ > 10",
        "severity": "High",
        "queryFrequency": "PT1H",
        "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "workspaceId": workspace_id,
    }


# ---------------------------------------------------------------------------
# NSG rule analysis
# ---------------------------------------------------------------------------

def is_nsg_rule_overly_permissive(rule: dict) -> bool:
    """Return True if an NSG rule allows any-to-any or uses wildcard ranges."""
    source = rule.get("sourceAddressPrefix", "")
    dest = rule.get("destinationAddressPrefix", "")
    port = rule.get("destinationPortRange", "")
    action = rule.get("access", "")
    return action == "Allow" and (source == "*" or source == "Internet") and port == "*"


def analyse_nsg_rules(rules: list[dict]) -> list[str]:
    """Return list of warnings for overly permissive NSG rules."""
    warnings = []
    for i, rule in enumerate(rules):
        if is_nsg_rule_overly_permissive(rule):
            name = rule.get("name", f"rule[{i}]")
            warnings.append(f"NSG rule '{name}' is overly permissive (any source, any port, Allow)")
    return warnings
