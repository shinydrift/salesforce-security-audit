"""Audit checker: Connected Apps & OAuth."""

from __future__ import annotations

from pathlib import Path

from sf_audit.base import BaseChecker, Finding


class ConnectedAppsChecker(BaseChecker):
    """Checks connected app OAuth configurations for insecure settings."""

    category_key = "connected_apps"
    category_name = "Connected Apps & OAuth"
    category_emoji = "&#128268;"
    order = 3

    def run(self) -> list[Finding]:
        if self.org_alias:
            self._check_online()
        if self.metadata_dir:
            self._check_xml()
        return self.findings

    # ── Live org checks ───────────────────────────────────────────────────────

    def _check_online(self) -> None:
        apps = self._sf_query(
            "SELECT Id, Name, OptionsAllowAdminApprovedUsersOnly, "
            "OptionsHasSessionLevelPolicy FROM ConnectedApplication LIMIT 200",
            tooling=True,
        )
        for app in apps:
            issues: list[str] = []
            if not app.get("OptionsAllowAdminApprovedUsersOnly"):
                issues.append(
                    "Not restricted to admin-approved users — any org user can authorize this app"
                )
            if not app.get("OptionsHasSessionLevelPolicy"):
                issues.append("No session-level policy configured")
            if issues:
                self._add(
                    category=self.category_key,
                    severity="high" if len(issues) > 1 else "medium",
                    title=f"Connected App '{app.get('Name')}' has weak authorization controls",
                    description=(
                        "Connected apps without admin approval let any user grant "
                        "third-party access to org data."
                    ),
                    remediation=(
                        "Enable 'Admin approved users are pre-authorized', configure IP "
                        "restrictions, restrict OAuth scopes to minimum required, and set "
                        "session policies."
                    ),
                    details=issues,
                )

    # ── Metadata XML checks ───────────────────────────────────────────────────

    def _check_xml(self) -> None:
        for path in self._metadata_files("connectedApps", ".connectedApp-meta.xml"):
            root = self._parse_xml(path)
            if root is None:
                continue
            ns = self._ns(root)
            name = path.name.split(".")[0]
            issues: list[str] = []

            oauth = root.find(self._tag(ns, "oauthConfig"))
            if oauth is not None:
                scopes = [
                    s.text for s in oauth.findall(self._tag(ns, "scopes")) if s.text
                ]
                if "Full" in scopes:
                    issues.append(
                        "[CRITICAL] OAuth scope 'Full' — grants complete API access to the org"
                    )
                if "RefreshToken" in scopes:
                    issues.append(
                        "[HIGH] OAuth scope 'RefreshToken' — enables persistent offline access"
                    )
                if not oauth.findall(self._tag(ns, "ipRanges")):
                    issues.append("[MEDIUM] No IP range restrictions on OAuth callbacks")

            perm_users = root.find(self._tag(ns, "permittedUsers"))
            if perm_users is not None and perm_users.text == "AllUsers":
                issues.append(
                    "[HIGH] Permitted users = All Users (not admin-approved only)"
                )

            if issues:
                worst = (
                    "critical" if any("CRITICAL" in i for i in issues)
                    else "high" if any("HIGH" in i for i in issues)
                    else "medium"
                )
                self._add(
                    category=self.category_key,
                    severity=worst,
                    title=f"Connected App '{name}' has insecure OAuth configuration",
                    description=(
                        "OAuth configuration grants excessive access or lacks restrictions."
                    ),
                    remediation=(
                        "Restrict OAuth scopes to the minimum required. Add IP ranges. "
                        "Require admin approval. Set refresh token expiry."
                    ),
                    details=issues,
                )


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse, json

    ap = argparse.ArgumentParser(description=ConnectedAppsChecker.category_name)
    ap.add_argument("--org", "-o")
    ap.add_argument("--metadata-dir", "-m")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    checker = ConnectedAppsChecker(
        org_alias=args.org,
        metadata_dir=Path(args.metadata_dir) if args.metadata_dir else None,
    )
    findings = checker.run()

    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():8s}] {f.title}")
