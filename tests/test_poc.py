"""
test_poc.py — Opus Recruitment SC Azure DevOps POC
90+ standalone pytest tests covering Azure DevOps pipelines, AKS, Azure Security, and Terraform/Bicep.
No live API calls — all tests use local data and mocks.
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from azure_devops_pipeline import (
    validate_pipeline_structure,
    validate_stage,
    validate_pool_image,
    build_multistage_pipeline,
    get_stage_dependencies,
    detect_circular_dependency,
    build_deployment_environment,
    validate_deployment_environment,
    is_sensitive_variable,
    validate_variable_group,
    build_keyvault_variable_group,
    validate_artifact_feed,
    count_total_steps,
    list_all_stage_names,
)
from aks_manager import (
    validate_aks_cluster_config,
    build_private_cluster_config,
    build_default_deny_all_policy,
    build_allow_ingress_from_ns,
    validate_pod_security_standard,
    build_pss_namespace_labels,
    validate_managed_identity_name,
    build_workload_identity_config,
    validate_workload_identity_config,
    validate_node_pool_config,
    build_system_node_pool,
    build_helm_values_for_aks,
    validate_helm_values,
)
from azure_security import (
    validate_policy_definition,
    build_deny_public_ip_policy,
    build_require_encryption_policy,
    validate_policy_assignment,
    evaluate_secure_score,
    build_remediation_plan,
    count_recommendations_by_severity,
    validate_key_vault_config,
    build_key_vault_rbac_assignment,
    validate_private_endpoint_config,
    validate_sentinel_alert_rule,
    build_failed_login_alert,
    is_nsg_rule_overly_permissive,
    analyse_nsg_rules,
)
from terraform_bicep_validator import (
    validate_azure_backend,
    validate_state_container,
    validate_sentinel_policy_rule,
    build_sentinel_deny_policy,
    validate_bicep_template,
    validate_bicep_parameter_file,
    build_bicep_resource,
    validate_caf_resource_name,
    generate_caf_name,
    validate_module_registry_source,
    validate_template_spec,
    calculate_config_drift,
)


# ===========================================================================
# Azure DevOps Pipeline Tests
# ===========================================================================

def test_valid_pipeline_structure():
    pipeline = build_multistage_pipeline(["Build", "Test", "Deploy"], ["main"])
    valid, errors = validate_pipeline_structure(pipeline)
    assert valid is True
    assert errors == []


def test_pipeline_no_stages():
    pipeline = {"trigger": "none", "stages": []}
    valid, errors = validate_pipeline_structure(pipeline)
    assert valid is False


def test_pipeline_no_trigger():
    pipeline = {"stages": [{"stage": "Build", "jobs": [{"job": "j"}]}]}
    valid, errors = validate_pipeline_structure(pipeline)
    assert valid is False


def test_validate_stage_valid():
    stage = {"stage": "Build", "jobs": [{"job": "BuildJob", "steps": []}]}
    valid, errors = validate_stage(stage)
    assert valid is True


def test_validate_stage_no_jobs():
    stage = {"stage": "Build", "jobs": []}
    valid, errors = validate_stage(stage)
    assert valid is False


def test_validate_stage_missing_id():
    stage = {"jobs": [{"job": "x"}]}
    valid, errors = validate_stage(stage)
    assert valid is False


def test_validate_pool_image_valid():
    assert validate_pool_image({"vmImage": "ubuntu-latest"}) is True
    assert validate_pool_image({"vmImage": "ubuntu-22.04"}) is True


def test_validate_pool_image_invalid():
    assert validate_pool_image({"vmImage": "macos-latest"}) is False


def test_build_multistage_pipeline_stages():
    pipeline = build_multistage_pipeline(["Build", "Deploy"], ["main", "release/*"])
    stages = list_all_stage_names(pipeline)
    assert stages == ["Build", "Deploy"]


def test_build_multistage_pipeline_trigger():
    pipeline = build_multistage_pipeline(["Build"], ["main"])
    assert "main" in pipeline["trigger"]["branches"]["include"]


def test_get_stage_dependencies():
    stages = [
        {"stage": "Build"},
        {"stage": "Test", "dependsOn": "Build"},
        {"stage": "Deploy", "dependsOn": ["Test"]},
    ]
    deps = get_stage_dependencies(stages)
    assert deps["Build"] == []
    assert deps["Test"] == ["Build"]
    assert deps["Deploy"] == ["Test"]


def test_detect_circular_dependency_false():
    deps = {"A": [], "B": ["A"], "C": ["B"]}
    assert detect_circular_dependency(deps) is False


def test_detect_circular_dependency_true():
    deps = {"A": ["C"], "B": ["A"], "C": ["B"]}
    assert detect_circular_dependency(deps) is True


def test_build_deployment_environment():
    env = build_deployment_environment("production", ["alice", "bob"], 15)
    assert env["name"] == "production"
    assert "alice" in env["approvals"]["approvers"]
    assert env["approvals"]["timeout_minutes"] == 15


def test_validate_deployment_environment_valid():
    env = build_deployment_environment("prod", ["reviewer"])
    valid, errors = validate_deployment_environment(env)
    assert valid is True


def test_validate_deployment_environment_no_approvers():
    env = {
        "name": "prod",
        "approvals": {"approvers": [], "timeout_minutes": 10},
    }
    valid, errors = validate_deployment_environment(env)
    assert valid is False


def test_validate_deployment_environment_zero_timeout():
    env = {
        "name": "prod",
        "approvals": {"approvers": ["alice"], "timeout_minutes": 0},
    }
    valid, errors = validate_deployment_environment(env)
    assert valid is False


def test_is_sensitive_variable_password():
    assert is_sensitive_variable("DB_PASSWORD") is True
    assert is_sensitive_variable("API_KEY") is True
    assert is_sensitive_variable("SERVICE_TOKEN") is True


def test_is_sensitive_variable_normal():
    assert is_sensitive_variable("APP_NAME") is False
    assert is_sensitive_variable("ENVIRONMENT") is False


def test_validate_variable_group_clean():
    group = {"variables": {"APP_ENV": {"value": "prod", "isSecret": False}}}
    warnings = validate_variable_group(group)
    assert warnings == []


def test_validate_variable_group_unmasked_secret():
    group = {"variables": {"DB_PASSWORD": {"value": "secret123", "isSecret": False}}}
    warnings = validate_variable_group(group)
    assert len(warnings) > 0


def test_build_keyvault_variable_group():
    group = build_keyvault_variable_group("prod-secrets", "my-kv", ["db-password", "api-key"])
    assert group["type"] == "AzureKeyVault"
    assert group["keyVaultName"] == "my-kv"
    assert len(group["secrets"]) == 2


def test_validate_artifact_feed_valid():
    feed = {"name": "my-feed", "organization": "my-org", "view": "@release"}
    valid, errors = validate_artifact_feed(feed)
    assert valid is True


def test_validate_artifact_feed_missing_name():
    feed = {"organization": "my-org"}
    valid, errors = validate_artifact_feed(feed)
    assert valid is False


def test_validate_artifact_feed_bad_view():
    feed = {"name": "f", "organization": "o", "view": "@beta"}
    valid, errors = validate_artifact_feed(feed)
    assert valid is False


def test_count_total_steps():
    pipeline = {
        "stages": [
            {"stage": "Build", "jobs": [{"job": "j1", "steps": [{"task": "a"}, {"task": "b"}]}]},
            {"stage": "Test", "jobs": [{"job": "j2", "steps": [{"task": "c"}]}]},
        ]
    }
    assert count_total_steps(pipeline) == 3


def test_list_all_stage_names():
    pipeline = build_multistage_pipeline(["CI", "CD", "Verify"], ["main"])
    names = list_all_stage_names(pipeline)
    assert names == ["CI", "CD", "Verify"]


# ===========================================================================
# AKS Manager Tests
# ===========================================================================

def test_valid_aks_cluster_config():
    config = build_private_cluster_config("my-aks", "rg-prod", "uksouth", "1.29")
    valid, errors = validate_aks_cluster_config(config)
    assert valid is True
    assert errors == []


def test_aks_config_no_private_cluster():
    config = build_private_cluster_config("aks", "rg", "uksouth", "1.29")
    config["private_cluster_enabled"] = False
    valid, errors = validate_aks_cluster_config(config)
    assert valid is False


def test_aks_config_no_aad_rbac():
    config = build_private_cluster_config("aks", "rg", "uksouth", "1.29")
    config["azure_ad_rbac_enabled"] = False
    valid, errors = validate_aks_cluster_config(config)
    assert valid is False


def test_aks_config_unsupported_version():
    config = build_private_cluster_config("aks", "rg", "uksouth", "1.20")
    valid, errors = validate_aks_cluster_config(config)
    assert valid is False


def test_aks_config_no_disk_encryption():
    config = build_private_cluster_config("aks", "rg", "uksouth", "1.29")
    config["disk_encryption_enabled"] = False
    valid, errors = validate_aks_cluster_config(config)
    assert valid is False


def test_build_default_deny_all_policy():
    policy = build_default_deny_all_policy("production")
    assert policy["kind"] == "NetworkPolicy"
    assert policy["metadata"]["namespace"] == "production"
    assert "Egress" in policy["spec"]["policyTypes"]


def test_build_allow_ingress_from_ns():
    policy = build_allow_ingress_from_ns("backend", "frontend", 8080)
    assert "allow-from-frontend-8080" in policy["metadata"]["name"]
    assert policy["spec"]["ingress"][0]["ports"][0]["port"] == 8080


def test_validate_pod_security_standard_restricted():
    config = {"enforce": "restricted"}
    valid, errors = validate_pod_security_standard(config)
    assert valid is True


def test_validate_pod_security_standard_privileged_fails():
    config = {"enforce": "privileged"}
    valid, errors = validate_pod_security_standard(config)
    assert valid is False


def test_validate_pod_security_standard_invalid():
    config = {"enforce": "super-strict"}
    valid, errors = validate_pod_security_standard(config)
    assert valid is False


def test_build_pss_namespace_labels():
    labels = build_pss_namespace_labels("restricted")
    assert labels["pod-security.kubernetes.io/enforce"] == "restricted"
    assert "pod-security.kubernetes.io/audit" in labels


def test_validate_managed_identity_name_valid():
    assert validate_managed_identity_name("my-workload-identity") is True


def test_validate_managed_identity_name_invalid():
    assert validate_managed_identity_name("1bad-name") is False


def test_build_workload_identity_config():
    config = build_workload_identity_config("production", "my-sa", "a1b2c3d4-1234-5678-abcd-ef0123456789")
    assert config["serviceAccount"]["metadata"]["name"] == "my-sa"
    assert "azure.workload.identity/client-id" in config["serviceAccount"]["metadata"]["annotations"]


def test_validate_workload_identity_config_valid():
    config = build_workload_identity_config("ns", "sa", "a1b2c3d4-1234-5678-abcd-ef0123456789")
    valid, errors = validate_workload_identity_config(config)
    assert valid is True


def test_validate_workload_identity_config_bad_client_id():
    config = build_workload_identity_config("ns", "sa", "not-a-uuid")
    valid, errors = validate_workload_identity_config(config)
    assert valid is False


def test_validate_node_pool_config_valid():
    pool = {"vm_size": "Standard_D4s_v3", "min_count": 2, "max_count": 10, "enable_auto_scaling": True}
    valid, errors = validate_node_pool_config(pool)
    assert valid is True


def test_validate_node_pool_config_invalid_vm():
    pool = {"vm_size": "Standard_B2s", "min_count": 2, "max_count": 10, "enable_auto_scaling": True}
    valid, errors = validate_node_pool_config(pool)
    assert valid is False


def test_validate_node_pool_config_no_autoscaling():
    pool = {"vm_size": "Standard_D4s_v3", "min_count": 2, "max_count": 10, "enable_auto_scaling": False}
    valid, errors = validate_node_pool_config(pool)
    assert valid is False


def test_build_system_node_pool():
    pool = build_system_node_pool("system", "Standard_D2s_v3", 3)
    assert pool["mode"] == "System"
    assert pool["enable_auto_scaling"] is True
    assert pool["max_count"] == 9


def test_build_helm_values_for_aks():
    values = build_helm_values_for_aks("myrepo/myapp", "v1.2.3", 3, "production")
    assert values["replicaCount"] == 3
    assert values["podSecurityContext"]["runAsNonRoot"] is True


def test_validate_helm_values_valid():
    values = build_helm_values_for_aks("repo/app", "1.0", 2, "prod")
    valid, errors = validate_helm_values(values)
    assert valid is True


def test_validate_helm_values_not_non_root():
    values = build_helm_values_for_aks("repo/app", "1.0", 2, "prod")
    values["podSecurityContext"]["runAsNonRoot"] = False
    valid, errors = validate_helm_values(values)
    assert valid is False


# ===========================================================================
# Azure Security Tests
# ===========================================================================

def test_validate_policy_definition_valid():
    policy = build_deny_public_ip_policy()
    valid, errors = validate_policy_definition(policy)
    assert valid is True


def test_validate_policy_definition_missing_name():
    policy = {
        "properties": {
            "displayName": "Test",
            "description": "Test",
            "policyRule": {"if": {}, "then": {"effect": "Deny"}},
        }
    }
    valid, errors = validate_policy_definition(policy)
    assert valid is False


def test_validate_policy_definition_invalid_effect():
    policy = {
        "name": "test",
        "properties": {
            "displayName": "Test",
            "description": "Test",
            "policyRule": {"if": {}, "then": {"effect": "Block"}},
        },
    }
    valid, errors = validate_policy_definition(policy)
    assert valid is False


def test_build_require_encryption_policy_valid():
    policy = build_require_encryption_policy()
    valid, errors = validate_policy_definition(policy)
    assert valid is True


def test_validate_policy_assignment_valid():
    assignment = {
        "name": "deny-public-ip-assignment",
        "scope": "/subscriptions/abc123",
        "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/xyz",
    }
    valid, errors = validate_policy_assignment(assignment)
    assert valid is True


def test_validate_policy_assignment_missing_scope():
    assignment = {"name": "test", "policyDefinitionId": "xyz"}
    valid, errors = validate_policy_assignment(assignment)
    assert valid is False


def test_evaluate_secure_score_pass():
    passed, msg = evaluate_secure_score(75.0)
    assert passed is True


def test_evaluate_secure_score_fail():
    passed, msg = evaluate_secure_score(60.0)
    assert passed is False


def test_build_remediation_plan_sorted():
    recs = [
        {"severity": "Low", "resource": "storage1"},
        {"severity": "High", "resource": "vm1"},
        {"severity": "Medium", "resource": "nsg1"},
    ]
    plan = build_remediation_plan(recs)
    assert plan[0]["severity"] == "High"
    assert plan[-1]["severity"] == "Low"


def test_count_recommendations_by_severity():
    recs = [
        {"severity": "High"},
        {"severity": "High"},
        {"severity": "Medium"},
        {"severity": "Low"},
    ]
    counts = count_recommendations_by_severity(recs)
    assert counts["High"] == 2
    assert counts["Medium"] == 1
    assert counts["Low"] == 1


def test_validate_key_vault_config_valid():
    config = {
        "name": "kv-prod-secure",
        "soft_delete_enabled": True,
        "purge_protection_enabled": True,
        "public_network_access": "Disabled",
        "sku": "premium",
    }
    valid, errors = validate_key_vault_config(config)
    assert valid is True


def test_validate_key_vault_config_public_access():
    config = {
        "name": "kv-prod-secure",
        "soft_delete_enabled": True,
        "purge_protection_enabled": True,
        "public_network_access": "Enabled",
        "sku": "premium",
    }
    valid, errors = validate_key_vault_config(config)
    assert valid is False


def test_validate_key_vault_config_no_purge_protection():
    config = {
        "name": "kv-prod-ok",
        "soft_delete_enabled": True,
        "purge_protection_enabled": False,
        "public_network_access": "Disabled",
        "sku": "standard",
    }
    valid, errors = validate_key_vault_config(config)
    assert valid is False


def test_build_key_vault_rbac_assignment_valid():
    assignment = build_key_vault_rbac_assignment(
        "principal-abc",
        "Key Vault Secrets User",
        "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv",
    )
    assert assignment["roleDefinitionName"] == "Key Vault Secrets User"


def test_build_key_vault_rbac_assignment_invalid_role():
    try:
        build_key_vault_rbac_assignment("p", "Custom Role", "/scope")
        assert False, "Should have raised ValueError"
    except ValueError:
        pass


def test_validate_private_endpoint_config_valid():
    config = {
        "private_service_connection": {"resource_type": "Microsoft.KeyVault/vaults"},
        "subnet_id": "/subscriptions/sub/...",
        "private_dns_zone_group": {"name": "default"},
    }
    valid, errors = validate_private_endpoint_config(config)
    assert valid is True


def test_validate_private_endpoint_config_no_subnet():
    config = {
        "private_service_connection": {"resource_type": "Microsoft.KeyVault/vaults"},
        "private_dns_zone_group": {"name": "default"},
    }
    valid, errors = validate_private_endpoint_config(config)
    assert valid is False


def test_validate_sentinel_alert_rule_valid():
    rule = build_failed_login_alert("ws-123")
    valid, errors = validate_sentinel_alert_rule(rule)
    assert valid is True


def test_validate_sentinel_alert_rule_bad_severity():
    rule = build_failed_login_alert("ws-123")
    rule["severity"] = "Critical"
    valid, errors = validate_sentinel_alert_rule(rule)
    assert valid is False


def test_validate_sentinel_alert_rule_bad_frequency():
    rule = build_failed_login_alert("ws-123")
    rule["queryFrequency"] = "PT2M"
    valid, errors = validate_sentinel_alert_rule(rule)
    assert valid is False


def test_is_nsg_rule_overly_permissive_true():
    rule = {
        "name": "allow-all",
        "access": "Allow",
        "sourceAddressPrefix": "*",
        "destinationAddressPrefix": "*",
        "destinationPortRange": "*",
    }
    assert is_nsg_rule_overly_permissive(rule) is True


def test_is_nsg_rule_overly_permissive_specific_port():
    rule = {
        "name": "allow-https",
        "access": "Allow",
        "sourceAddressPrefix": "*",
        "destinationAddressPrefix": "*",
        "destinationPortRange": "443",
    }
    assert is_nsg_rule_overly_permissive(rule) is False


def test_analyse_nsg_rules_warns():
    rules = [
        {"name": "deny-all", "access": "Deny", "sourceAddressPrefix": "*", "destinationPortRange": "*"},
        {"name": "allow-all", "access": "Allow", "sourceAddressPrefix": "*", "destinationPortRange": "*"},
    ]
    warnings = analyse_nsg_rules(rules)
    assert len(warnings) == 1
    assert "allow-all" in warnings[0]


# ===========================================================================
# Terraform/Bicep Validator Tests
# ===========================================================================

def test_validate_azure_backend_valid():
    config = {
        "resource_group_name": "rg-tfstate",
        "storage_account_name": "sttfstateprod01",
        "container_name": "tfstate",
        "key": "prod/terraform.tfstate",
        "use_azure_ad_auth": True,
    }
    valid, errors = validate_azure_backend(config)
    assert valid is True


def test_validate_azure_backend_no_aad():
    config = {
        "resource_group_name": "rg",
        "storage_account_name": "staccount",
        "container_name": "tfstate",
        "key": "t.tfstate",
        "use_azure_ad_auth": False,
    }
    valid, errors = validate_azure_backend(config)
    assert valid is False


def test_validate_azure_backend_invalid_sa_name():
    config = {
        "resource_group_name": "rg",
        "storage_account_name": "SA-INVALID",
        "container_name": "tfstate",
        "key": "t.tfstate",
        "use_azure_ad_auth": True,
    }
    valid, errors = validate_azure_backend(config)
    assert valid is False


def test_validate_state_container_valid():
    config = {"container_name": "tfstate-prod", "key": "prod/terraform.tfstate"}
    valid, errors = validate_state_container(config)
    assert valid is True


def test_validate_state_container_bad_key():
    config = {"container_name": "tfstate", "key": "no-tfstate-extension"}
    valid, errors = validate_state_container(config)
    assert valid is False


def test_validate_sentinel_policy_rule_valid():
    rule = build_sentinel_deny_policy("no-public-ips", "Deny public IPs")
    valid, errors = validate_sentinel_policy_rule(rule)
    assert valid is True


def test_validate_sentinel_policy_rule_invalid_enforcement():
    rule = {"name": "test", "enforcement_level": "blocking", "source": "main = rule { true }"}
    valid, errors = validate_sentinel_policy_rule(rule)
    assert valid is False


def test_validate_bicep_template_valid():
    template = {
        "targetScope": "resourceGroup",
        "parameters": {"location": {"type": "string"}},
        "resources": [{"type": "Microsoft.Storage/storageAccounts"}],
    }
    valid, errors = validate_bicep_template(template)
    assert valid is True


def test_validate_bicep_template_invalid_scope():
    template = {
        "targetScope": "galaxy",
        "parameters": {},
        "resources": [{"type": "x"}],
    }
    valid, errors = validate_bicep_template(template)
    assert valid is False


def test_validate_bicep_template_empty_resources():
    template = {"targetScope": "resourceGroup", "parameters": {}, "resources": []}
    valid, errors = validate_bicep_template(template)
    assert valid is False


def test_validate_bicep_parameter_file_clean():
    template = {"parameters": {"location": {}, "env": {}}, "targetScope": "resourceGroup", "resources": [{"x": 1}]}
    param_file = {"parameters": {"location": {"value": "uksouth"}}}
    issues = validate_bicep_parameter_file(param_file, template)
    assert issues == []


def test_validate_bicep_parameter_file_undeclared():
    template = {"parameters": {"location": {}}, "targetScope": "resourceGroup", "resources": [{"x": 1}]}
    param_file = {"parameters": {"location": {"value": "uksouth"}, "undeclared_param": {"value": "x"}}}
    issues = validate_bicep_parameter_file(param_file, template)
    assert len(issues) == 1
    assert "undeclared_param" in issues[0]


def test_build_bicep_resource():
    resource = build_bicep_resource(
        "Microsoft.Storage/storageAccounts",
        "2023-01-01",
        "stprod",
        "uksouth",
        {"minimumTlsVersion": "TLS1_2"},
    )
    assert resource["type"] == "Microsoft.Storage/storageAccounts"
    assert resource["properties"]["minimumTlsVersion"] == "TLS1_2"


def test_validate_caf_resource_name_valid():
    ok, msg = validate_caf_resource_name("rg-myapp-prod-uks", "resource_group")
    assert ok is True


def test_validate_caf_resource_name_wrong_prefix():
    ok, msg = validate_caf_resource_name("myapp-prod-uks", "resource_group")
    assert ok is False


def test_generate_caf_name():
    name = generate_caf_name("virtual_network", "myapp", "prod", "uks")
    assert name.startswith("vnet-")
    assert "myapp" in name


def test_validate_module_registry_source_valid():
    assert validate_module_registry_source("Azure/aks/azurerm") is True


def test_validate_module_registry_source_invalid():
    assert validate_module_registry_source("./local/module") is False
    assert validate_module_registry_source("github.com/org/repo") is False


def test_validate_template_spec_valid():
    spec = {"name": "my-spec", "resourceGroup": "rg-specs", "version": "1.0.0"}
    valid, errors = validate_template_spec(spec)
    assert valid is True


def test_validate_template_spec_bad_version():
    spec = {"name": "my-spec", "resourceGroup": "rg-specs", "version": "v1.0"}
    valid, errors = validate_template_spec(spec)
    assert valid is False


def test_calculate_config_drift_none():
    expected = {"region": "uksouth", "tier": "Standard"}
    actual = {"region": "uksouth", "tier": "Standard"}
    assert calculate_config_drift(expected, actual) == []


def test_calculate_config_drift_one_key():
    expected = {"region": "uksouth", "tier": "Standard"}
    actual = {"region": "ukwest", "tier": "Standard"}
    drifts = calculate_config_drift(expected, actual)
    assert len(drifts) == 1
    assert "region" in drifts[0]


def test_calculate_config_drift_missing_key():
    expected = {"a": 1, "b": 2}
    actual = {"a": 1}
    drifts = calculate_config_drift(expected, actual)
    assert any("Missing key" in d for d in drifts)


def test_calculate_config_drift_nested():
    expected = {"network": {"plugin": "azure", "policy": "calico"}}
    actual = {"network": {"plugin": "kubenet", "policy": "calico"}}
    drifts = calculate_config_drift(expected, actual)
    assert len(drifts) == 1
    assert "network.plugin" in drifts[0]


def test_count_recommendations_by_severity_empty():
    counts = count_recommendations_by_severity([])
    assert counts == {"High": 0, "Medium": 0, "Low": 0}


def test_build_pss_baseline_labels():
    labels = build_pss_namespace_labels("baseline")
    assert labels["pod-security.kubernetes.io/enforce"] == "baseline"


def test_aks_all_supported_versions():
    for ver in ["1.27", "1.28", "1.29", "1.30"]:
        config = build_private_cluster_config("aks", "rg", "uksouth", ver)
        valid, errors = validate_aks_cluster_config(config)
        assert valid is True, f"Version {ver} should be valid"


def test_validate_artifact_feed_local_view():
    feed = {"name": "internal", "organization": "myorg", "view": "@local"}
    valid, errors = validate_artifact_feed(feed)
    assert valid is True


def test_detect_circular_dependency_self_loop():
    deps = {"A": ["A"]}
    assert detect_circular_dependency(deps) is True


def test_build_sentinel_deny_policy_enforcement():
    policy = build_sentinel_deny_policy("deny-public-access", "Blocks public access")
    assert policy["enforcement_level"] == "hard-mandatory"


def test_validate_helm_values_zero_replicas():
    values = build_helm_values_for_aks("repo/app", "1.0", 0, "prod")
    valid, errors = validate_helm_values(values)
    assert valid is False
