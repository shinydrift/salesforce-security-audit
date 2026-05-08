# Skill: salesforce-security-audit

Run a comprehensive Salesforce org security audit and produce a self-contained HTML report.

## When to invoke

Use this skill when the user wants to:
- Audit a Salesforce org for security misconfigurations
- Review Salesforce user permissions, profiles, or permission sets
- Check sharing rules and org-wide defaults
- Assess connected app OAuth settings
- Audit field-level security for sensitive fields
- Review login history and API access
- Check password and session policy settings
- Produce a Salesforce security report

Trigger phrases: "audit salesforce", "sf security audit", "check salesforce permissions",
"salesforce security report", "review sf org security".

## Inputs

Collect from the user before running:

| Input | Flag | Required | Notes |
|-------|------|----------|-------|
| Org alias | `--org` | One of the two | SF CLI must be authenticated (`sf org login`) |
| Metadata directory | `--metadata-dir` | One of the two | Path to retrieved metadata XML |
| Output file | `--output` | No | Defaults to `audit-report.html` |

Both `--org` and `--metadata-dir` can be provided together for maximum coverage:
- `--org` provides live SOQL data (users, login history, permission set assignments, MFA)
- `--metadata-dir` provides deep XML analysis (password policies, session settings, OAuth scopes)

## How to run

```bash
# Live org audit
python sf_security_audit.py --org <alias> --output audit-report.html

# Metadata-only audit (from a prior retrieve)
python sf_security_audit.py --metadata-dir ./force-app --output audit-report.html

# Combined (best coverage)
python sf_security_audit.py --org <alias> --metadata-dir ./force-app --output audit-report.html

# Extract metadata first, then audit
sf project retrieve start \
  --metadata Profile,PermissionSet,SharingRules,ConnectedApp,SecuritySettings \
  --output-dir ./metadata --target-org <alias>
python sf_security_audit.py --metadata-dir ./metadata --output audit-report.html
```

## What is audited

### 1. User Permissions & Profiles
- Profiles and custom permission sets with dangerous permissions
  (ModifyAllData, ViewAllData, ManageUsers, ManageEncryptionKeys, AuthorApex, etc.)
- Active users with no login in 90+ days (stale accounts)
- Permission set assignments granting elevated access

### 2. Sharing Rules & Org-Wide Defaults
- Objects with Public Read/Write OWD (any user can edit any record)
- Objects with Public Read OWD
- External/guest sharing set to ReadWrite (critical)
- Sharing rules that grant access to all internal users

### 3. Connected Apps & OAuth
- Apps not restricted to admin-approved users
- OAuth scopes including Full or RefreshToken
- Missing IP range restrictions on OAuth callbacks
- Missing session-level policies

### 4. Field-Level Security
- Fields with sensitive names (SSN, password, salary, credit card, etc.)
  readable by many profiles or permission sets

### 5. API Access & Login History
- Standard users with API access enabled
- Failed login attempts (10+ per user = high severity)
- Unusually high API call volumes
- Users without MFA enforcement

### 6. Password & Session Policies
- Minimum password length < 10
- Weak complexity requirements
- Non-expiring passwords
- Session timeout > 4 hours
- Profiles without IP login restrictions

## Output

A single `audit-report.html` file with:
- Summary scorecard (Critical / High / Medium / Low / Info counts)
- Filter buttons by severity
- Collapsible sections per category
- Color-coded severity badges
- Remediation guidance per finding
- Print-friendly layout

## Severity definitions

| Level | Meaning |
|-------|---------|
| Critical | Immediate risk — data exposure, encryption key compromise |
| High | Significant risk — privilege escalation, broad data access |
| Medium | Moderate risk — policy weaknesses, overly broad access |
| Low | Minor risk — informational, best-practice gaps |
| Info | No risk — notes requiring manual verification |

## Prerequisites

- Python 3.9+
- Salesforce CLI (`sf`) — only required for `--org` mode
  Install: https://developer.salesforce.com/tools/salesforcecli
- Authenticated org session: `sf org login web --alias <alias>`

## Workflow for this skill

1. Ask the user: do they have an authenticated SF org alias, a local metadata directory, or both?
2. If they have neither: guide them to authenticate with `sf org login web`.
3. Optionally offer to retrieve metadata first for deeper coverage.
4. Run `python sf_security_audit.py` with the appropriate flags.
5. Report the finding summary counts and the report file location.
6. Highlight any Critical or High findings immediately.
