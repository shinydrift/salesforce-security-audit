# Skill: salesforce-security-audit

Run a comprehensive Salesforce org security audit across all categories and produce a self-contained HTML report. Orchestrates all sub-skills automatically.

## When to invoke

Use this skill when the user wants to:
- Run a full Salesforce security audit
- Generate a Salesforce security report
- Check an org for misconfigurations across all security areas
- Say "audit salesforce", "sf security audit", "salesforce security report"

For a single category, use the corresponding sub-skill directly:
- `sf-audit-user-permissions` — profiles, permission sets, stale accounts
- `sf-audit-sharing` — OWD, sharing rules, guest access
- `sf-audit-connected-apps` — OAuth scopes, IP restrictions, admin approval
- `sf-audit-field-security` — sensitive field access across profiles
- `sf-audit-api-login` — login history, MFA, API volume (live org only)
- `sf-audit-password-session` — password policy, session timeout

## Architecture

The tool is a modular Python package (`sf_audit/`). Each audit category is an independent checker module in `sf_audit/checkers/`. The CLI auto-discovers all checkers — adding a new category requires only one new file.

```
sf_audit/
  base.py              ← Finding dataclass + BaseChecker (shared SF CLI & XML helpers)
  report.py            ← HTML report generator
  cli.py               ← Auto-discovers checkers, runs them, writes report
  checkers/
    __init__.py        ← discover() — pkgutil-based auto-discovery
    user_permissions.py
    sharing.py
    connected_apps.py
    field_security.py
    api_login.py
    password_session.py

sf_security_audit.py   ← Thin entry point (calls sf_audit.cli.main)
```

## Inputs

| Input | Flag | Notes |
|-------|------|-------|
| Org alias | `--org` | SF CLI must be authenticated (`sf org login web`) |
| Metadata dir | `--metadata-dir` | Path to retrieved metadata XML |
| Output file | `--output` | Defaults to `audit-report.html` |
| Categories | `--categories` | Comma-separated keys to run a subset |

At least one of `--org` or `--metadata-dir` is required. Both together gives the best coverage.

## How to run

```bash
# Full audit — live org
python sf_security_audit.py --org my-sandbox

# Full audit — metadata only
python sf_security_audit.py --metadata-dir ./force-app

# Best coverage: live data + metadata XML
python sf_security_audit.py --org my-sandbox --metadata-dir ./force-app

# Specific categories only
python sf_security_audit.py --org my-sandbox --categories user_permissions,api_login

# List all available categories
python sf_security_audit.py --list-categories

# Run a single checker standalone (text or JSON output)
python -m sf_audit.checkers.sharing --org my-sandbox --format json

# Extract metadata first, then audit
sf project retrieve start \
  --metadata Profile,PermissionSet,SharingRules,ConnectedApp,SecuritySettings \
  --output-dir ./metadata --target-org my-sandbox
python sf_security_audit.py --metadata-dir ./metadata --output report.html
```

## Adding a new audit category

1. Create `sf_audit/checkers/<name>.py`:
   ```python
   from sf_audit.base import BaseChecker, Finding

   class MyChecker(BaseChecker):
       category_key   = "my_category"
       category_name  = "My Category Name"
       category_emoji = "&#128270;"
       order          = 7  # controls report section order

       def run(self) -> list[Finding]:
           if self.org_alias:
               # use self._sf_query() for SOQL
               pass
           if self.metadata_dir:
               # use self._metadata_files() + self._parse_xml() for XML
               pass
           return self.findings
   ```
2. Create `.claude/skills/sf-audit-<name>.md` (optional, for direct invocation).
3. Done — `discover()` picks it up automatically. No changes to the orchestrator.

## Output

A single `audit-report.html` with:
- Severity scorecard (Critical / High / Medium / Low / Info)
- Filter buttons by severity
- Collapsible sections per audit category
- Color-coded severity badges per finding
- Remediation guidance on every finding
- Print-friendly layout (no external dependencies)

## Severity definitions

| Level | Meaning |
|-------|---------|
| Critical | Immediate risk — data exposure, encryption key access, guest R/W |
| High | Significant risk — privilege escalation, broad data access, no MFA |
| Medium | Moderate risk — policy weaknesses, overly broad access |
| Low | Minor risk — best-practice gaps, informational lists |
| Info | No direct risk — items requiring manual verification |

## Workflow for this skill

1. Ask: does the user have an authenticated org alias, a local metadata dir, or both?
2. If neither: guide them — `sf org login web --alias <name>`
3. Optionally offer to retrieve metadata first for deeper coverage.
4. Run `python sf_security_audit.py` with appropriate flags.
5. Report finding counts by severity and the report file path.
6. Call out any Critical or High findings immediately.

## Prerequisites

- Python 3.9+ (stdlib only — no pip installs)
- Salesforce CLI (`sf`) for `--org` mode:
  Install: https://developer.salesforce.com/tools/salesforcecli
  Auth: `sf org login web --alias <alias>`
