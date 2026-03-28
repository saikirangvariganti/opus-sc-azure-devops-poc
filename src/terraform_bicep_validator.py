"""
terraform_bicep_validator.py
Simulates Terraform and Bicep IaC validation for Azure SC-cleared environments:
- Terraform Azure backend (Storage Account) validation
- Terraform Sentinel/OPA policy-as-code integration
- Bicep template structure validation
- Bicep parameter file validation
- Azure naming convention enforcement
- Module and template spec validation
- Remote state configuration
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# Terraform Azure backend
# ---------------------------------------------------------------------------

REQUIRED_AZURE_BACKEND_KEYS = {
    "resource_group_name",
    "storage_account_name",
    "container_name",
    "key",
    "use_azure_ad_auth",
}


def validate_azure_backend(config: dict) -> tuple[bool, list[str]]:
    """Validate Terraform Azure Storage remote state backend."""
    errors: list[str] = []
    missing = REQUIRED_AZURE_BACKEND_KEYS - set(config.keys())
    for key in sorted(missing):
        errors.append(f"Missing required Azure backend key: {key}")
    if not config.get("use_azure_ad_auth", False):
        errors.append("Azure backend must use Azure AD auth (use_azure_ad_auth = true)")
    sa_name = config.get("storage_account_name", "")
    if not re.match(r"^[a-z0-9]{3,24}$", sa_name):
        errors.append(f"Storage account name '{sa_name}' is invalid (3-24 lowercase alphanumeric)")
    return len(errors) == 0, errors


def validate_state_container(config: dict) -> tuple[bool, list[str]]:
    """Validate the state container configuration."""
    errors = []
    container = config.get("container_name", "")
    if not re.match(r"^[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]$", container):
        errors.append(f"Container name '{container}' does not meet Azure blob naming rules")
    key = config.get("key", "")
    if not key.endswith(".tfstate"):
        errors.append("State key should end with .tfstate")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Sentinel/OPA policy-as-code
# ---------------------------------------------------------------------------

def validate_sentinel_policy_rule(rule: dict) -> tuple[bool, list[str]]:
    """Validate a Terraform Sentinel policy rule structure."""
    errors = []
    if not rule.get("name"):
        errors.append("Sentinel policy rule must have a name")
    if rule.get("enforcement_level") not in ("advisory", "soft-mandatory", "hard-mandatory"):
        errors.append("enforcement_level must be advisory, soft-mandatory, or hard-mandatory")
    if not rule.get("source"):
        errors.append("Sentinel policy must have a source policy document")
    return len(errors) == 0, errors


def build_sentinel_deny_policy(name: str, description: str) -> dict:
    """Build a Terraform Sentinel policy dict."""
    return {
        "name": name,
        "description": description,
        "enforcement_level": "hard-mandatory",
        "source": f"# Policy: {name}\nmain = rule {{ true }}",
    }


# ---------------------------------------------------------------------------
# Bicep template validation
# ---------------------------------------------------------------------------

REQUIRED_BICEP_KEYS = {"targetScope", "parameters", "resources"}


def validate_bicep_template(template: dict) -> tuple[bool, list[str]]:
    """Validate a Bicep template represented as a Python dict."""
    errors = []
    missing = REQUIRED_BICEP_KEYS - set(template.keys())
    for key in sorted(missing):
        errors.append(f"Bicep template missing required key: '{key}'")
    target_scope = template.get("targetScope", "")
    valid_scopes = {"resourceGroup", "subscription", "managementGroup", "tenant"}
    if target_scope not in valid_scopes:
        errors.append(f"Invalid Bicep targetScope: '{target_scope}'")
    resources = template.get("resources", [])
    if not isinstance(resources, list) or len(resources) == 0:
        errors.append("Bicep template must define at least one resource")
    return len(errors) == 0, errors


def validate_bicep_parameter_file(param_file: dict, template: dict) -> list[str]:
    """Return list of undeclared parameter names in the parameter file."""
    declared = set(template.get("parameters", {}).keys())
    provided = set(param_file.get("parameters", {}).keys())
    undeclared = provided - declared
    return [f"Parameter '{p}' not declared in template" for p in sorted(undeclared)]


def build_bicep_resource(resource_type: str, api_version: str, name: str, location: str, properties: dict) -> dict:
    """Build a minimal Bicep resource dict."""
    return {
        "type": resource_type,
        "apiVersion": api_version,
        "name": name,
        "location": location,
        "properties": properties,
    }


# ---------------------------------------------------------------------------
# Azure naming conventions (CAF)
# ---------------------------------------------------------------------------

AZURE_ABBREVIATIONS = {
    "resource_group": "rg",
    "virtual_network": "vnet",
    "subnet": "snet",
    "storage_account": "st",
    "key_vault": "kv",
    "aks_cluster": "aks",
    "container_registry": "cr",
    "log_analytics": "log",
}

CAF_PATTERN = re.compile(r"^[a-z][a-z0-9\-]{1,60}[a-z0-9]$")


def validate_caf_resource_name(name: str, resource_type: str) -> tuple[bool, str]:
    """Validate a resource name against Cloud Adoption Framework (CAF) conventions."""
    abbrev = AZURE_ABBREVIATIONS.get(resource_type, "")
    if abbrev and not name.startswith(abbrev + "-"):
        return False, f"Resource name '{name}' should start with prefix '{abbrev}-' for type '{resource_type}'"
    if not CAF_PATTERN.match(name):
        return False, f"Resource name '{name}' does not match CAF pattern (lowercase kebab-case)"
    return True, "OK"


def generate_caf_name(resource_type: str, workload: str, env: str, region_short: str) -> str:
    """Generate a CAF-compliant Azure resource name."""
    abbrev = AZURE_ABBREVIATIONS.get(resource_type, resource_type)
    parts = [abbrev, workload.lower(), env.lower(), region_short.lower()]
    return "-".join(p for p in parts if p)


# ---------------------------------------------------------------------------
# Module and template spec
# ---------------------------------------------------------------------------

def validate_module_registry_source(source: str) -> bool:
    """Return True if source is a valid Terraform Registry path."""
    # Format: <namespace>/<module>/<provider>
    return bool(re.match(r"^[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+$", source))


def validate_template_spec(spec: dict) -> tuple[bool, list[str]]:
    """Validate a Bicep template spec structure."""
    errors = []
    if not spec.get("name"):
        errors.append("Template spec must have a name")
    if not spec.get("resourceGroup"):
        errors.append("Template spec must specify a resourceGroup")
    version = spec.get("version", "")
    if not re.match(r"^\d+\.\d+\.\d+$", version):
        errors.append(f"Template spec version '{version}' must be semver (X.Y.Z)")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Drift detection
# ---------------------------------------------------------------------------

def calculate_config_drift(expected: dict, actual: dict, path: str = "") -> list[str]:
    """
    Recursively compare two dicts and return list of drifted key paths.
    """
    drifts = []
    for key in expected:
        full_path = f"{path}.{key}" if path else key
        if key not in actual:
            drifts.append(f"Missing key: {full_path}")
        elif isinstance(expected[key], dict) and isinstance(actual[key], dict):
            drifts.extend(calculate_config_drift(expected[key], actual[key], full_path))
        elif expected[key] != actual[key]:
            drifts.append(f"Drift at {full_path}: expected '{expected[key]}', got '{actual[key]}'")
    return drifts
