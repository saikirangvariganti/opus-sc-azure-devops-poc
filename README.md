# opus-sc-azure-devops-poc

Proof-of-concept Python project demonstrating Azure DevOps engineering skills
aligned to the Opus Recruitment Solutions SC Cleared Azure DevOps Engineer role
for UK public sector / defence programmes.

## Tech Stack (from JD)

- **Azure DevOps Pipelines** — YAML multi-stage pipelines, environments, approvals, variable groups
- **AKS (Azure Kubernetes Service)** — private clusters, RBAC, network policies, pod security standards
- **Terraform** — Azure Storage remote state, policy-as-code (Sentinel/OPA), CAF naming
- **Bicep** — resource deployment templates, parameter files, template specs
- **GitHub Actions** — workflow design, Azure OIDC integration
- **Azure Security** — Azure Policy, Defender for Cloud, Key Vault, Private Endpoints, Microsoft Sentinel
- **Azure Networking** — VNets, NSGs, Private DNS, hub-and-spoke topology
- **Managed Identity / Workload Identity** — pod-level Azure credential management
- **NCSC Cloud Security Principles** — security control simulation and validation
- **DevSecOps** — SAST/DAST integration stubs, container scanning awareness

## Project Structure

```
opus-sc-azure-devops-poc/
├── README.md
├── requirements.txt
├── conftest.py
├── src/
│   ├── __init__.py
│   ├── azure_devops_pipeline.py  # YAML pipeline validation, environments, variable groups
│   ├── aks_manager.py            # AKS cluster config, network policies, Helm, workload identity
│   ├── azure_security.py         # Azure Policy, Defender for Cloud, Key Vault, Sentinel, NSG
│   └── terraform_bicep_validator.py # Azure backend, Bicep templates, CAF naming, drift detection
└── tests/
    └── test_poc.py               # 90+ standalone pytest tests
```

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/ -v
```

All tests are standalone functions, require no live Azure credentials, and use only
local data structures and mocks.

## Key Modules

| Module | Purpose |
|--------|---------|
| `azure_devops_pipeline.py` | Validates multi-stage pipelines, environments, approvals, variable groups, artifact feeds |
| `aks_manager.py` | Validates AKS private cluster config, generates NetworkPolicy/PSS manifests, Helm values |
| `azure_security.py` | Azure Policy definitions, Defender for Cloud scoring, Key Vault config, Sentinel rules, NSG analysis |
| `terraform_bicep_validator.py` | Azure Storage backend, Bicep template/parameter validation, CAF naming, config drift detection |
