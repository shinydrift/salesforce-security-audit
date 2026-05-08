# Skill: sf-audit-connected-apps

Audit Salesforce connected app OAuth configurations for insecure scopes, missing IP restrictions, and open user authorization.

## When to invoke

Use when the user wants to:
- Review connected app OAuth settings
- Check for apps with full_access or refresh_token scopes
- Find apps that allow any user to authorize (not admin-approved only)
- Audit connected app IP restrictions and session policies

## What is checked

- Apps missing admin-approved-users-only restriction
- Apps without a session-level policy
- OAuth scopes including `Full` (complete API access) — critical
- OAuth scopes including `RefreshToken` (persistent offline access) — high
- Missing IP range restrictions on OAuth callbacks
- `permittedUsers = AllUsers` in metadata

## How to run

```bash
# Via parent orchestrator (single category)
python sf_security_audit.py --org <alias> --categories connected_apps

# Standalone checker
python -m sf_audit.checkers.connected_apps --org <alias>
python -m sf_audit.checkers.connected_apps --org <alias> --format json
python -m sf_audit.checkers.connected_apps --metadata-dir ./force-app
```

## Prerequisites

- Python 3.9+
- `sf` CLI authenticated (for `--org` mode)
- ConnectedApp metadata retrieved (for `--metadata-dir` mode):
  `sf project retrieve start --metadata ConnectedApp --target-org <alias>`
