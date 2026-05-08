# Skill: sf-audit-sharing

Audit Salesforce org-wide defaults and sharing rules for over-broad record access.

## When to invoke

Use when the user wants to:
- Check org-wide default (OWD) sharing settings
- Find objects with Public Read/Write sharing
- Identify guest/external sharing risks
- Review sharing rules that grant access to all internal users

## What is checked

- Objects with Public Read/Write internal OWD
- Objects with Public Read or Controlled by Parent OWD
- Objects with Public Read/Write *external* sharing (critical — exposes to guest users)
- Sharing rules that share with `allInternalUsers`

## How to run

```bash
# Via parent orchestrator (single category)
python sf_security_audit.py --org <alias> --categories sharing

# Standalone checker
python -m sf_audit.checkers.sharing --org <alias>
python -m sf_audit.checkers.sharing --org <alias> --format json
python -m sf_audit.checkers.sharing --metadata-dir ./force-app
```

## Prerequisites

- Python 3.9+
- `sf` CLI authenticated (for `--org` mode)
- SharingRules metadata retrieved (for `--metadata-dir` mode)
