# Skill: sf-audit-api-login

Audit Salesforce API access breadth, login failure patterns, API call volumes, and MFA enforcement — requires a live org connection.

## When to invoke

Use when the user wants to:
- Check how many users have API access enabled
- Review failed login attempts for brute-force patterns
- Detect unusually high API call volumes (potential data scraping)
- Verify MFA enforcement across active users
- Review login history for security anomalies

## What is checked

- Standard users with API-enabled profiles (low — informational list)
- Users with 10+ failed logins in the last 30 days (high — possible brute force)
- Overall failed login count in last 30 days (medium)
- Users/integrations with >5,000 API calls in the last 7 days (medium)
- Active users not covered by an MFA permission set assignment (high if >5 uncovered)

## How to run

```bash
# Via parent orchestrator (single category)
python sf_security_audit.py --org <alias> --categories api_login

# Standalone checker (--org required — no metadata-dir mode)
python -m sf_audit.checkers.api_login --org <alias>
python -m sf_audit.checkers.api_login --org <alias> --format json
```

## Note

This checker is live-only. LoginHistory and real-time user data cannot be obtained from static metadata exports. Running without `--org` produces a single info finding explaining this.

## Prerequisites

- Python 3.9+
- `sf` CLI authenticated
- Org must have LoginHistory enabled (standard Salesforce feature)
