"""
aks_manager.py
Simulates Azure Kubernetes Service (AKS) cluster management utilities:
- Private cluster configuration validation
- RBAC and Azure AD integration checks
- Network policy generator (Azure CNI / Calico)
- Pod security standard enforcement
- Managed Identity configuration
- Node pool lifecycle helpers
- Helm release management for AKS
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# Cluster configuration
# ---------------------------------------------------------------------------

SUPPORTED_K8S_VERSIONS = {"1.27", "1.28", "1.29", "1.30"}
VALID_NETWORK_PLUGINS = {"azure", "kubenet", "none"}
VALID_NETWORK_POLICIES = {"azure", "calico", "cilium"}
VALID_SKU_TIERS = {"Free", "Standard", "Premium"}


def validate_aks_cluster_config(config: dict) -> tuple[bool, list[str]]:
    """Validate AKS cluster configuration for SC-cleared environments."""
    errors: list[str] = []
    version = config.get("kubernetes_version", "")
    if version not in SUPPORTED_K8S_VERSIONS:
        errors.append(f"Unsupported Kubernetes version: '{version}'")

    if not config.get("private_cluster_enabled", False):
        errors.append("Private cluster must be enabled for SC-cleared deployments")

    if not config.get("azure_ad_rbac_enabled", False):
        errors.append("Azure AD RBAC integration must be enabled")

    sku_tier = config.get("sku_tier", "Free")
    if sku_tier not in VALID_SKU_TIERS:
        errors.append(f"Invalid SKU tier: '{sku_tier}'")

    network_plugin = config.get("network_plugin", "")
    if network_plugin not in VALID_NETWORK_PLUGINS:
        errors.append(f"Invalid network plugin: '{network_plugin}'")

    if not config.get("disk_encryption_enabled", False):
        errors.append("Disk encryption must be enabled")

    return len(errors) == 0, errors


def build_private_cluster_config(name: str, resource_group: str, location: str, k8s_version: str) -> dict:
    """Build a minimal private AKS cluster configuration."""
    return {
        "name": name,
        "resource_group": resource_group,
        "location": location,
        "kubernetes_version": k8s_version,
        "private_cluster_enabled": True,
        "azure_ad_rbac_enabled": True,
        "sku_tier": "Standard",
        "network_plugin": "azure",
        "network_policy": "calico",
        "disk_encryption_enabled": True,
    }


# ---------------------------------------------------------------------------
# Network policies
# ---------------------------------------------------------------------------

def build_default_deny_all_policy(namespace: str) -> dict:
    """Build a Kubernetes default-deny-all NetworkPolicy for AKS."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny-all", "namespace": namespace},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
    }


def build_allow_ingress_from_ns(namespace: str, from_ns: str, port: int) -> dict:
    """Build a NetworkPolicy allowing ingress from specific namespace on a port."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"allow-from-{from_ns}-{port}", "namespace": namespace},
        "spec": {
            "podSelector": {},
            "ingress": [
                {
                    "from": [{"namespaceSelector": {"matchLabels": {"name": from_ns}}}],
                    "ports": [{"port": port, "protocol": "TCP"}],
                }
            ],
            "policyTypes": ["Ingress"],
        },
    }


# ---------------------------------------------------------------------------
# Pod Security Standards
# ---------------------------------------------------------------------------

VALID_PSS_LEVELS = {"privileged", "baseline", "restricted"}


def validate_pod_security_standard(config: dict) -> tuple[bool, list[str]]:
    """Validate pod security standard configuration for a namespace."""
    errors = []
    level = config.get("enforce", "")
    if level not in VALID_PSS_LEVELS:
        errors.append(f"Invalid PSS enforce level: '{level}'")
    if config.get("enforce") == "privileged":
        errors.append("Privileged PSS level is not allowed in SC-cleared environments")
    return len(errors) == 0, errors


def build_pss_namespace_labels(level: str) -> dict:
    """Build Kubernetes namespace labels for Pod Security Standards."""
    return {
        "pod-security.kubernetes.io/enforce": level,
        "pod-security.kubernetes.io/audit": level,
        "pod-security.kubernetes.io/warn": level,
    }


# ---------------------------------------------------------------------------
# Managed Identity
# ---------------------------------------------------------------------------

MI_NAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9\-]{1,127}$")


def validate_managed_identity_name(name: str) -> bool:
    """Return True if the managed identity name meets Azure naming rules."""
    return bool(MI_NAME_PATTERN.match(name))


def build_workload_identity_config(namespace: str, sa_name: str, client_id: str) -> dict:
    """Build a workload identity configuration for AKS pod authentication."""
    return {
        "serviceAccount": {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "name": sa_name,
                "namespace": namespace,
                "annotations": {
                    "azure.workload.identity/client-id": client_id,
                },
            },
        },
        "federatedCredential": {
            "subject": f"system:serviceaccount:{namespace}:{sa_name}",
            "issuer": "https://aks-oidc-issuer.example.com",
        },
    }


def validate_workload_identity_config(config: dict) -> tuple[bool, list[str]]:
    """Validate workload identity configuration."""
    errors = []
    sa = config.get("serviceAccount", {})
    annotations = sa.get("metadata", {}).get("annotations", {})
    client_id = annotations.get("azure.workload.identity/client-id", "")
    if not re.match(r"^[0-9a-f\-]{36}$", client_id):
        errors.append(f"Invalid client_id UUID format: '{client_id}'")
    fed = config.get("federatedCredential", {})
    if not fed.get("subject", "").startswith("system:serviceaccount:"):
        errors.append("Federated credential subject must start with 'system:serviceaccount:'")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Node pool helpers
# ---------------------------------------------------------------------------

VALID_VM_SIZES = {
    "Standard_D2s_v3",
    "Standard_D4s_v3",
    "Standard_D8s_v3",
    "Standard_D2ds_v5",
    "Standard_D4ds_v5",
    "Standard_F4s_v2",
}


def validate_node_pool_config(pool: dict) -> tuple[bool, list[str]]:
    """Validate an AKS node pool configuration."""
    errors = []
    vm_size = pool.get("vm_size", "")
    if vm_size not in VALID_VM_SIZES:
        errors.append(f"VM size '{vm_size}' is not in the approved list")
    min_count = pool.get("min_count", 0)
    max_count = pool.get("max_count", 0)
    if min_count < 1:
        errors.append("min_count must be >= 1")
    if max_count < min_count:
        errors.append("max_count must be >= min_count")
    if not pool.get("enable_auto_scaling", False):
        errors.append("Auto scaling should be enabled for production node pools")
    return len(errors) == 0, errors


def build_system_node_pool(name: str, vm_size: str, count: int) -> dict:
    """Build a system node pool configuration."""
    return {
        "name": name,
        "mode": "System",
        "vm_size": vm_size,
        "min_count": count,
        "max_count": count * 3,
        "enable_auto_scaling": True,
        "os_disk_type": "Managed",
        "node_labels": {"role": "system"},
    }


# ---------------------------------------------------------------------------
# Helm on AKS
# ---------------------------------------------------------------------------

def build_helm_values_for_aks(image_repo: str, tag: str, replicas: int, namespace: str) -> dict:
    """Build standard Helm values dict for AKS deployments."""
    return {
        "image": {"repository": image_repo, "tag": tag, "pullPolicy": "IfNotPresent"},
        "replicaCount": replicas,
        "namespace": namespace,
        "serviceAccount": {"create": True, "annotations": {}},
        "podSecurityContext": {"runAsNonRoot": True, "runAsUser": 1000},
    }


def validate_helm_values(values: dict) -> tuple[bool, list[str]]:
    """Validate Helm values for AKS security compliance."""
    errors = []
    security_ctx = values.get("podSecurityContext", {})
    if not security_ctx.get("runAsNonRoot", False):
        errors.append("podSecurityContext.runAsNonRoot must be true")
    if values.get("replicaCount", 0) < 1:
        errors.append("replicaCount must be >= 1")
    return len(errors) == 0, errors
