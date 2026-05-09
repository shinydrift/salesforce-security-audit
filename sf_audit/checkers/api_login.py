"""Audit checker: API Access & Login History."""

from __future__ import annotations

from sf_audit.base import BaseChecker, Finding


class ApiLoginChecker(BaseChecker):
    """Checks API access breadth, login failures, and MFA enforcement via live SOQL."""

    category_key = "api_login"
    category_name = "API Access & Login History"
    category_emoji = "&#128225;"
    order = 5

    def run(self) -> list[Finding]:
        if not self.org_alias:
            self._add(
                category=self.category_key,
                severity="info",
                title="Login history audit requires a live org connection",
                description=(
                    "API access and login history checks need live SOQL data. "
                    "Re-run with --org <alias> to include this category."
                ),
                remediation="Run: python -m sf_audit.checkers.api_login --org <alias>",
            )
            return self.findings

        self._check_api_users()
        self._check_failed_logins()
        self._check_api_volume()
        self._check_mfa()
        return self.findings

    def _check_api_users(self) -> None:
        api_users = self._sf_query(
            "SELECT Name, Username, LastLoginDate, Profile.Name FROM User "
            "WHERE IsActive=true AND Profile.PermissionsApiEnabled=true "
            "AND UserType='Standard' ORDER BY Name LIMIT 300"
        )
        if api_users:
            self._add(
                category=self.category_key,
                severity="low",
                title=f"{len(api_users)} standard users have API access enabled",
                description=(
                    "All users with API-enabled profiles can make direct API calls, "
                    "including querying data not otherwise visible in the UI."
                ),
                remediation=(
                    "Restrict API access to users who need it. Use dedicated integration "
                    "users with named credentials for system-to-system calls."
                ),
                details=[
                    f"{u.get('Username')} ({u.get('Profile', {}).get('Name', '?')})"
                    for u in api_users[:25]
                ],
            )

    def _check_failed_logins(self) -> None:
        failed = self._sf_query(
            "SELECT UserId, User.Username, LoginTime, Status, SourceIp "
            "FROM LoginHistory WHERE Status != 'Success' "
            "AND LoginTime = LAST_N_DAYS:30 ORDER BY LoginTime DESC LIMIT 1000"
        )
        if not failed:
            return

        fail_map: dict[str, list] = {}
        for login in failed:
            user = login.get("User", {}).get("Username", "unknown")
            fail_map.setdefault(user, []).append(login)

        brute = {u: ls for u, ls in fail_map.items() if len(ls) >= 10}
        if brute:
            self._add(
                category=self.category_key,
                severity="high",
                title=f"{len(brute)} users had 10+ failed logins in the last 30 days",
                description=(
                    "High failure counts may indicate brute-force or credential-stuffing attacks."
                ),
                remediation=(
                    "Investigate these accounts immediately. Enable MFA, consider IP "
                    "allowlisting, and review login forensics in Setup → Login History."
                ),
                details=[f"{u}: {len(ls)} failures" for u, ls in list(brute.items())[:20]],
            )
        else:
            self._add(
                category=self.category_key,
                severity="medium",
                title=f"{len(failed)} failed login attempts in the last 30 days",
                description="Failed login attempts detected across the org in the past month.",
                remediation=(
                    "Monitor login history regularly. Enable MFA for all users. "
                    "Review unusual source IPs."
                ),
                details=[f"{len(ls)} failures: {u}" for u, ls in list(fail_map.items())[:20]],
            )

    def _check_api_volume(self) -> None:
        # sf CLI always returns aggregate COUNT() results as "expr0" regardless of alias
        api_logins = self._sf_query(
            "SELECT User.Username, COUNT(Id) FROM LoginHistory "
            "WHERE LoginType='API' AND LoginTime = LAST_N_DAYS:7 "
            "GROUP BY User.Username ORDER BY COUNT(Id) DESC LIMIT 20"
        )
        heavy = [l for l in api_logins if (l.get("expr0") or 0) > 5000]
        if heavy:
            self._add(
                category=self.category_key,
                severity="medium",
                title="Unusually high API call volume detected in the last 7 days",
                description=(
                    "Very high API volumes may indicate runaway integrations, "
                    "data scraping, or misconfigured scheduled jobs."
                ),
                remediation=(
                    "Review API usage. Apply per-user API limits. Use dedicated integration "
                    "users with minimal permissions."
                ),
                details=[
                    f"{l.get('User', {}).get('Username', '?')}: {l.get('expr0')} API calls"
                    for l in heavy
                ],
            )

    def _check_mfa(self) -> None:
        mfa = self._sf_query(
            "SELECT COUNT() FROM PermissionSetAssignment "
            "WHERE PermissionSet.Name IN "
            "('MFA_For_UI_Logins','sfdc.MFA_For_UI_Logins_Required')"
        )
        total = self._sf_query(
            "SELECT COUNT() FROM User WHERE IsActive=true AND UserType='Standard'"
        )
        # sf CLI returns COUNT() aggregate results as "expr0"
        mfa_count = mfa[0].get("expr0", 0) if mfa else 0
        total_count = total[0].get("expr0", 0) if total else 0

        if total_count > 0 and mfa_count < total_count:
            uncovered = total_count - mfa_count
            self._add(
                category=self.category_key,
                severity="high" if uncovered > 5 else "medium",
                title=(
                    f"~{uncovered} of {total_count} active users may not have MFA enforced "
                    f"via permission set"
                ),
                description=(
                    "Users without an MFA permission set assignment are not explicitly "
                    "required to use multi-factor authentication."
                ),
                remediation=(
                    "Enable org-wide MFA in Setup → Identity → MFA and Verification, "
                    "or assign the MFA permission set to all internal users."
                ),
            )


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse, json

    ap = argparse.ArgumentParser(description=ApiLoginChecker.category_name)
    ap.add_argument("--org", "-o", required=True, help="Org alias (required for this checker)")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    checker = ApiLoginChecker(org_alias=args.org)
    findings = checker.run()

    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():8s}] {f.title}")
