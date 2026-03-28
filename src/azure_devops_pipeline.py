"""
azure_devops_pipeline.py
Simulates Azure DevOps CI/CD pipeline helpers:
- YAML multi-stage pipeline structure validation
- Stage/job/step dependency checking
- Azure DevOps environment configuration
- Artifact feed validation
- Variable group and secret variable handling
- Pipeline trigger configuration
- Branch policy enforcement
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# YAML pipeline structure validation
# ---------------------------------------------------------------------------

REQUIRED_PIPELINE_KEYS = {"trigger", "stages"}
VALID_POOL_IMAGES = {
    "ubuntu-latest",
    "ubuntu-22.04",
    "ubuntu-20.04",
    "windows-latest",
    "windows-2022",
}
VALID_STAGE_STATUS = {"succeeded", "failed", "always", "canceled"}


def validate_pipeline_structure(pipeline: dict) -> tuple[bool, list[str]]:
    """Validate top-level Azure DevOps YAML pipeline structure."""
    errors: list[str] = []
    stages = pipeline.get("stages", [])
    if not isinstance(stages, list) or len(stages) == 0:
        errors.append("Pipeline must define at least one stage")
    trigger = pipeline.get("trigger")
    if trigger is None:
        errors.append("Pipeline must define a trigger (use 'none' to disable)")
    return len(errors) == 0, errors


def validate_stage(stage: dict) -> tuple[bool, list[str]]:
    """Validate a single pipeline stage dict."""
    errors = []
    if not stage.get("stage"):
        errors.append("Stage must have a 'stage' identifier")
    jobs = stage.get("jobs", [])
    if not isinstance(jobs, list) or len(jobs) == 0:
        errors.append(f"Stage '{stage.get('stage', '?')}' must have at least one job")
    return len(errors) == 0, errors


def validate_pool_image(pool: dict) -> bool:
    """Return True if the pool vmImage is approved."""
    image = pool.get("vmImage", "")
    return image in VALID_POOL_IMAGES


def build_multistage_pipeline(stages: list[str], trigger_branches: list[str]) -> dict:
    """Build a minimal Azure DevOps multi-stage pipeline dict."""
    return {
        "trigger": {"branches": {"include": trigger_branches}},
        "stages": [
            {
                "stage": stage,
                "jobs": [
                    {
                        "job": f"{stage}Job",
                        "pool": {"vmImage": "ubuntu-latest"},
                        "steps": [],
                    }
                ],
            }
            for stage in stages
        ],
    }


def get_stage_dependencies(stages: list[dict]) -> dict[str, list[str]]:
    """Return a mapping of stage_name -> list of dependsOn stage names."""
    deps: dict[str, list[str]] = {}
    for stage in stages:
        name = stage.get("stage", "")
        depends_on = stage.get("dependsOn", [])
        if isinstance(depends_on, str):
            depends_on = [depends_on]
        deps[name] = depends_on
    return deps


def detect_circular_dependency(deps: dict[str, list[str]]) -> bool:
    """Return True if there is a circular dependency among stages."""
    visited: set[str] = set()
    rec_stack: set[str] = set()

    def dfs(node: str) -> bool:
        visited.add(node)
        rec_stack.add(node)
        for neighbour in deps.get(node, []):
            if neighbour not in visited:
                if dfs(neighbour):
                    return True
            elif neighbour in rec_stack:
                return True
        rec_stack.discard(node)
        return False

    for node in deps:
        if node not in visited:
            if dfs(node):
                return True
    return False


# ---------------------------------------------------------------------------
# Environment and approvals
# ---------------------------------------------------------------------------

def build_deployment_environment(name: str, approvers: list[str], timeout_minutes: int = 10) -> dict:
    """Build an Azure DevOps deployment environment config."""
    return {
        "name": name,
        "approvals": {
            "approvers": approvers,
            "timeout_minutes": timeout_minutes,
            "instructions": f"Approve deployment to {name}",
        },
    }


def validate_deployment_environment(env: dict) -> tuple[bool, list[str]]:
    """Validate a deployment environment config."""
    errors = []
    if not env.get("name"):
        errors.append("Environment must have a name")
    approvals = env.get("approvals", {})
    if not approvals.get("approvers"):
        errors.append("Environment must have at least one approver")
    if approvals.get("timeout_minutes", 0) <= 0:
        errors.append("Approval timeout must be positive")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Variable groups
# ---------------------------------------------------------------------------

SENSITIVE_VAR_PATTERNS = re.compile(
    r"(password|secret|key|token|credential|pat|conn[_-]?string)",
    re.IGNORECASE,
)


def is_sensitive_variable(var_name: str) -> bool:
    """Return True if the variable name suggests it holds a secret."""
    return bool(SENSITIVE_VAR_PATTERNS.search(var_name))


def validate_variable_group(group: dict) -> list[str]:
    """Return warnings for variable groups with unmasked sensitive variables."""
    warnings = []
    for var_name, var_cfg in group.get("variables", {}).items():
        if is_sensitive_variable(var_name) and not var_cfg.get("isSecret", False):
            warnings.append(f"Variable '{var_name}' appears sensitive but isSecret is not set")
    return warnings


def build_keyvault_variable_group(name: str, keyvault_name: str, secrets: list[str]) -> dict:
    """Build an Azure DevOps variable group linked to Key Vault."""
    return {
        "name": name,
        "type": "AzureKeyVault",
        "keyVaultName": keyvault_name,
        "secrets": [{"name": s, "enabled": True} for s in secrets],
    }


# ---------------------------------------------------------------------------
# Artifact feeds
# ---------------------------------------------------------------------------

def validate_artifact_feed(feed: dict) -> tuple[bool, list[str]]:
    """Validate an Azure Artifacts feed configuration."""
    errors = []
    if not feed.get("name"):
        errors.append("Artifact feed must have a name")
    if not feed.get("organization"):
        errors.append("Artifact feed must specify an organization")
    allowed_views = {"@local", "@prerelease", "@release"}
    view = feed.get("view", "@local")
    if view not in allowed_views:
        errors.append(f"Feed view '{view}' is not in allowed set: {allowed_views}")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Pipeline metrics
# ---------------------------------------------------------------------------

def count_total_steps(pipeline: dict) -> int:
    """Count all steps across all stages and jobs."""
    total = 0
    for stage in pipeline.get("stages", []):
        for job in stage.get("jobs", []):
            total += len(job.get("steps", []))
    return total


def list_all_stage_names(pipeline: dict) -> list[str]:
    """Return list of all stage names in order."""
    return [s.get("stage", "") for s in pipeline.get("stages", [])]
