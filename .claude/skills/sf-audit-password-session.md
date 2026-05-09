# Skill: sf-audit-password-session

Audit Salesforce password complexity, expiry policies, and session timeout settings parsed from SecuritySettings metadata or org profile data.

## When to invoke

Use when the user wants to:
- Check password policy strength (length, complexity, expiry)
- Review session timeout configuration
- Verify IP login restrictions on profiles
- Audit security settings for compliance (SOC 2, ISO 27001, etc.)

## What is checked

**From SecuritySettings XML** (`--metadata-dir` mode):
- Minimum password length < 10
- Complexity set to `NoRestriction` or `AlphaNumeric` (too weak)
- Password expiry = `Never`
- Max password age > 90 days
- Security question answers not masked (`obscureSecretAnswer`)
- Session timeout set to `TwelveHours` or `TwentyFourHours`
- Sessions not locked on timeout

**From live org** (`--org` mode):
- Profiles without IP login range restrictions (if >70% of profiles are unrestricted)
- Info finding reminding to verify policy manually in Setup

## How to run

```bash
# Via parent orchestrator (single category)
python sf_security_audit.py --org <alias> --categories password_session

# Best coverage: metadata XML (deep policy parsing)
sf project retrieve start --metadata SecuritySettings --target-org <alias> --output-dir ./metadata
python -m sf_audit.checkers.password_session --metadata-dir ./metadata

# Standalone checker
python -m sf_audit.checkers.password_session --org <alias>
python -m sf_audit.checkers.password_session --metadata-dir ./metadata --format json
```

## Prerequisites

- Python 3.9+
- `sf` CLI authenticated (for `--org` mode)
- SecuritySettings metadata retrieved (for full policy analysis):
  `sf project retrieve start --metadata SecuritySettings --target-org <alias>`
