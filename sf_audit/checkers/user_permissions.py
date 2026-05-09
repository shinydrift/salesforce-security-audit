"""Audit checker: User Permissions & Profiles."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sf_audit.base import BaseChecker, Finding, DANGEROUS_PROFILE_PERMS, SEVERITY_ORDER


class UserPermissionsChecker(BaseChecker):
    """Checks profiles and permission sets for dangerous permissions and stale accounts."""

    category_key = "user_permissions"
    category_name = "User Permissions & Profiles"
    category_emoji = "&#128100;"
    order = 1

    def run(self) -> list[Finding]:
        if self.org_alias:
            self._check_online()
        if self.metadata_dir:
            self._check_xml()
        return self.findings

    # ── Live org checks ───────────────────────────────────────────────────────

    def _check_online(self) -> None:
        perm_fields = ", ".join(DANGEROUS_PROFILE_PERMS)

        # Profiles
        for profile in self._sf_query(
            f"SELECT Id, Name, UserLicense.Name, {perm_fields} FROM Profile",
            tooling=True,
        ):
            self._flag(f"Profile '{profile.get('Name')}'", profile)

        # Custom permission sets
        for ps in self._sf_query(
            f"SELECT Id, Name, {perm_fields} FROM PermissionSet WHERE IsCustom=true",
            tooling=True,
        ):
            dangerous = self._dangerous_list(ps)
            if not dangerous:
                continue
            assignments = self._sf_query(
                "SELECT Assignee.Username FROM PermissionSetAssignment "
                f"WHERE PermissionSetId='{self._safe_sf_id(ps.get('Id'))}' LIMIT 50"
            )
            assignees = [a.get("Assignee", {}).get("Username", "?") for a in assignments]
            self._add(
                category=self.category_key,
                severity=self._worst_severity(dangerous),
                title=f"Permission Set '{ps.get('Name')}' has dangerous permissions",
                description=f"Assigned to {len(assignees)} user(s) with elevated permissions.",
                remediation=(
                    "Apply least privilege. Remove unnecessary elevated permissions "
                    "from permission sets."
                ),
                details=[f"[{s.upper()}] {d}" for s, d in dangerous]
                        + ([f"Assigned to: {', '.join(assignees[:15])}"] if assignees else []),
            )

        # Stale active accounts
        stale = self._sf_query(
            "SELECT Name, Username, LastLoginDate, Profile.Name FROM User "
            "WHERE IsActive=true AND LastLoginDate < LAST_N_DAYS:90 "
            "AND UserType='Standard' LIMIT 200"
        )
        if stale:
            self._add(
                category=self.category_key,
                severity="medium",
                title=f"{len(stale)} active users haven't logged in for 90+ days",
                description="Stale accounts expand the attack surface and should be deactivated.",
                remediation=(
                    "Deactivate users inactive for ≥90 days. "
                    "Schedule periodic access reviews."
                ),
                details=[
                    f"{u.get('Username')} — last login: {u.get('LastLoginDate') or 'never'}"
                    for u in stale[:25]
                ],
            )

    def _flag(self, label: str, record: dict) -> None:
        dangerous = self._dangerous_list(record)
        if not dangerous:
            return
        self._add(
            category=self.category_key,
            severity=self._worst_severity(dangerous),
            title=f"{label} has dangerous permissions",
            description=f"Found {len(dangerous)} elevated permission(s) that pose security risks.",
            remediation=(
                "Apply principle of least privilege. Use permission sets for elevated access "
                "rather than granting broad profile permissions."
            ),
            details=[f"[{s.upper()}] {d}" for s, d in dangerous],
        )

    # ── Metadata XML checks ───────────────────────────────────────────────────

    def _check_xml(self) -> None:
        paths = (
            self._metadata_files("profiles", ".profile-meta.xml")
            + self._metadata_files("permissionsets", ".permissionset-meta.xml")
        )
        for path in paths:
            root = self._parse_xml(path)
            if root is None:
                continue
            ns = self._ns(root)
            name = path.name.split(".")[0]
            kind = "Profile" if "profile" in path.suffixes else "Permission Set"
            dangerous: list[tuple[str, str]] = []
            for perm_api, (sev, desc) in DANGEROUS_PROFILE_PERMS.items():
                perm_name = perm_api.replace("Permissions", "")
                for up in root.findall(f".//{self._tag(ns, 'userPermissions')}"):
                    n_el = up.find(self._tag(ns, "name"))
                    e_el = up.find(self._tag(ns, "enabled"))
                    if (
                        n_el is not None and n_el.text == perm_name
                        and e_el is not None and e_el.text == "true"
                    ):
                        dangerous.append((sev, desc))
                        break
            if dangerous:
                self._add(
                    category=self.category_key,
                    severity=self._worst_severity(dangerous),
                    title=f"{kind} '{name}' has dangerous permissions",
                    description=f"Found {len(dangerous)} elevated permission(s) in metadata.",
                    remediation="Apply least privilege. Remove unnecessary permissions.",
                    details=[f"[{s.upper()}] {d}" for s, d in dangerous],
                )


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse, json, sys

    ap = argparse.ArgumentParser(description=UserPermissionsChecker.category_name)
    ap.add_argument("--org", "-o")
    ap.add_argument("--metadata-dir", "-m")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    checker = UserPermissionsChecker(
        org_alias=args.org,
        metadata_dir=Path(args.metadata_dir) if args.metadata_dir else None,
    )
    findings = checker.run()

    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():8s}] {f.title}")
