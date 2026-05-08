# Skill: sf-audit-user-permissions

Audit Salesforce user permissions, profiles, and permission sets for dangerous access grants and stale accounts.

## When to invoke

Use when the user wants to:
- Check which Salesforce profiles or permission sets have dangerous permissions
- Find users with Modify All Data, View All Data, Manage Users, or other elevated permissions
- Identify stale / inactive user accounts
- Review permission set assignments

## What is checked

- Profiles with dangerous permissions (ModifyAllData, ViewAllData, ManageUsers, ManageEncryptionKeys, AuthorApex, etc.)
- Custom permission sets with elevated permissions and their assignees
- Active users with no login in 90+ days

## How to run

```bash
# Via parent orchestrator (single category)
python sf_security_audit.py --org <alias> --categories user_permissions

# Standalone checker — text output
python -m sf_audit.checkers.user_permissions --org <alias>

# Standalone checker — JSON output (pipe into jq, etc.)
python -m sf_audit.checkers.user_permissions --org <alias> --format json

# From metadata XML
python -m sf_audit.checkers.user_permissions --metadata-dir ./force-app
```

## Output

Text mode: one line per finding with `[SEVERITY]  Title`.
JSON mode: array of `{category, severity, title, description, remediation, details}` objects.

For a full HTML report combining all categories, use the parent `salesforce-security-audit` skill.

## Prerequisites

- Python 3.9+
- `sf` CLI authenticated (for `--org` mode)
