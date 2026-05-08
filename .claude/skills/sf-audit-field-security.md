# Skill: sf-audit-field-security

Audit Salesforce field-level security for fields with sensitive names (SSN, salary, password, credit card, etc.) that are accessible by too many profiles or permission sets.

## When to invoke

Use when the user wants to:
- Find sensitive fields exposed to many profiles
- Review field-level security for PII, financial, or health data fields
- Check which profiles can read or edit sensitive custom/standard fields
- Audit field access as part of a compliance review (PCI, HIPAA, GDPR)

## What is checked

Scans field names for sensitive keywords including:
`ssn`, `social_security`, `taxid`, `password`, `api_key`, `token`,
`credit_card`, `bank_account`, `salary`, `compensation`, `dob`,
`passport`, `health`, `medical`, `pin`, `cvv`, `pci`, `hipaa`, and more.

Flags fields readable by 3+ profiles/permission sets (medium) or 5+ (high).

## How to run

```bash
# Via parent orchestrator (single category)
python sf_security_audit.py --org <alias> --categories field_security

# Standalone checker
python -m sf_audit.checkers.field_security --org <alias>
python -m sf_audit.checkers.field_security --org <alias> --format json
python -m sf_audit.checkers.field_security --metadata-dir ./force-app
```

## Prerequisites

- Python 3.9+
- `sf` CLI authenticated (for `--org` mode)
- Profile/PermissionSet metadata retrieved (for `--metadata-dir` mode):
  `sf project retrieve start --metadata Profile,PermissionSet --target-org <alias>`
