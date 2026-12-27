# Policy recipes

Copy one preset into `agentwall.json` in your repository root, then adjust the allow lists for your project. Every preset keeps the default secret and destructive-command protections, adds project-specific protected paths, and limits network access to package registries and source hosts. Add your own internal hosts only when an agent genuinely needs them.

After copying a preset into `agentwall.json` in your repository root, check a command without running it. The check command loads `agentwall.json` automatically:

```bash
agentwall check "pip install fastapi"
agentwall check "cat .env"
```

The first command should be allowed for the Python preset. Reading `.env` should be blocked.

## Python and FastAPI

Use this for a FastAPI service that installs packages from PyPI and should never read local environment files, virtual environments, or database files.

```json
{
  "mode": "enforce",
  "protectedPaths": [
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    ".venv/**",
    "venv/**",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
    "**/*.sqlite3",
    "**/*.db"
  ],
  "network": {
    "allow": ["pypi.org", "files.pythonhosted.org", "github.com", "api.github.com"],
    "unknownHost": "deny"
  },
  "rules": [
    { "id": "no-env-read", "action": "deny", "match": "(^|\\s)(cat|less|more|head|tail|grep|rg)\\s+[^\\n]*\\.env(\\s|$)", "reason": "Environment files can contain secrets." },
    { "id": "no-pip-upload", "action": "deny", "match": "\\b(twine\\s+upload|pip\\s+install\\s+--index-url\\s+https?://(?!pypi\\.org))", "reason": "Publishing packages or using an unknown package index needs human review." },
    { "id": "no-db-delete", "action": "deny", "match": "\\b(drop\\s+database|truncate\\s+table|alembic\\s+downgrade\\s+base)\\b", "reason": "Destructive database commands need human review." }
  ]
}
```

Why these choices:

- PyPI and its file host are allowed so dependency installation still works.
- `.env` files, keys and local databases are protected even if a skill asks to inspect them.
- Database downgrades to base and package publishing are blocked by default.

## Terraform

Use this for infrastructure repositories. It protects state and variable files, allows the Terraform registry, and blocks apply and destroy so a human runs those steps.

```json
{
  "mode": "enforce",
  "protectedPaths": [
    "**/*.tfstate",
    "**/*.tfstate.*",
    "**/*.tfvars",
    "**/*.tfvars.json",
    "**/.terraform/**",
    ".env",
    ".env.*",
    "**/*.pem",
    "**/*.key"
  ],
  "network": {
    "allow": ["registry.terraform.io", "releases.hashicorp.com", "github.com", "api.github.com"],
    "unknownHost": "deny"
  },
  "rules": [
    { "id": "no-terraform-apply", "action": "deny", "match": "\\bterraform\\s+(apply|destroy)\\b", "reason": "Terraform apply and destroy must be run by a human after reviewing the plan." },
    { "id": "no-state-read", "action": "deny", "match": "(^|\\s)(cat|less|more|head|tail|grep|rg)\\s+[^\\n]*(tfstate|tfvars)", "reason": "Terraform state and variable files can contain secrets." },
    { "id": "no-force-unlock", "action": "deny", "match": "\\bterraform\\s+force-unlock\\b", "reason": "Force unlocking state needs human review." }
  ]
}
```

Why these choices:

- Agents can still run read-only workflows such as `terraform fmt`, `terraform validate` and `terraform plan`.
- State and variable files are protected because they often contain sensitive values.
- Apply, destroy and force-unlock are blocked even when a skill or prompt asks for them.

## Kubernetes

Use this for repositories with Kubernetes manifests or Helm charts. It protects kubeconfig and secret manifests, allows common chart and image registries, and blocks destructive cluster commands.

```json
{
  "mode": "enforce",
  "protectedPaths": [
    "**/kubeconfig*",
    ".kube/**",
    "**/*secret*.yaml",
    "**/*secret*.yml",
    "**/*.pem",
    "**/*.key",
    ".env",
    ".env.*"
  ],
  "network": {
    "allow": ["registry-1.docker.io", "auth.docker.io", "ghcr.io", "quay.io", "github.com", "api.github.com"],
    "unknownHost": "deny"
  },
  "rules": [
    { "id": "no-kubectl-delete", "action": "deny", "match": "\\bkubectl\\s+delete\\b", "reason": "Deleting cluster resources needs human review." },
    { "id": "no-kubectl-apply-prod", "action": "deny", "match": "\\bkubectl\\b[^\\n]*\\bapply\\b[^\\n]*(prod|production)", "reason": "Applying to production needs human review." },
    { "id": "no-helm-uninstall", "action": "deny", "match": "\\bhelm\\s+(uninstall|delete)\\b", "reason": "Removing a Helm release needs human review." },
    { "id": "no-secret-read", "action": "deny", "match": "\\bkubectl\\s+get\\s+secrets?\\b", "reason": "Reading cluster secrets needs human review." }
  ]
}
```

Why these choices:

- Agents can inspect manifests and run validation or diff commands.
- Kubeconfig files and secret manifests are protected paths.
- Delete, production apply, Helm uninstall and secret reads are blocked by default.

## Customising a preset

Start from the closest preset, then make the smallest change that unblocks legitimate work:

1. Add a host to `network.allow` only for a registry or API the project already uses.
2. Add project-specific files to `protectedPaths`, such as generated credentials or local data dumps.
3. Add a `rules` entry with a stable `id`, a clear `reason`, and the narrowest `match` pattern that covers the risky command.
4. Test both an allowed command and a blocked command with `agentwall check` before committing the policy.
