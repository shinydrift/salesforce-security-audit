#!/usr/bin/env python3
"""Salesforce Security Audit Tool — generates a self-contained HTML security report.

Usage:
  python sf_security_audit.py --org <alias>
  python sf_security_audit.py --metadata-dir ./force-app
  python sf_security_audit.py --org <alias> --output report.html

Requires:
  - Salesforce CLI (sf) authenticated (for --org mode)
  - Python 3.9+ (stdlib only, no extra dependencies)
"""

import argparse
import html
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# ── Constants ─────────────────────────────────────────────────────────────────

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Dangerous permissions: API name -> (severity, human label)
DANGEROUS_PROFILE_PERMS: dict[str, tuple[str, str]] = {
    "PermissionsModifyAllData":          ("critical", "Modify All Data — can edit/delete every record in the org"),
    "PermissionsManageEncryptionKeys":   ("critical", "Manage Encryption Keys (Shield) — can decrypt all encrypted data"),
    "PermissionsViewAllData":            ("high",     "View All Data — can read every record regardless of sharing"),
    "PermissionsManageUsers":            ("high",     "Manage Users — create, edit, deactivate any user"),
    "PermissionsManageRoles":            ("high",     "Manage Roles — modify role hierarchy"),
    "PermissionsManageProfiles":         ("high",     "Manage Profiles & Permission Sets"),
    "PermissionsResetUserPasswords":     ("high",     "Reset User Passwords & Unlock Users"),
    "PermissionsViewEncryptedData":      ("high",     "View Encrypted Data (Shield)"),
    "PermissionsTransferAnyEntity":      ("high",     "Transfer Any Record to any user"),
    "PermissionsManageInternalUsers":    ("high",     "Manage Internal Users"),
    "PermissionsAuthorApex":             ("medium",   "Author Apex — write/deploy server-side code"),
    "PermissionsCustomizeApplication":   ("medium",   "Customize Application — modify metadata/schema"),
    "PermissionsInstallPackaging":       ("medium",   "Install Packages from AppExchange"),
    "PermissionsPublishPackaging":       ("medium",   "Publish Packages to AppExchange"),
    "PermissionsManageIpAddresses":      ("medium",   "Manage IP Addresses & Login Restrictions"),
    "PermissionsManageExternalUsers":    ("medium",   "Manage External/Community Users"),
    "PermissionsViewSetup":              ("low",      "View Setup and Configuration"),
    "PermissionsApiEnabled":             ("low",      "API Enabled — direct API access to the org"),
    "PermissionsManageDataCategories":   ("low",      "Manage Data Categories"),
    "PermissionsManageCustomPermissions":("low",      "Manage Custom Permissions"),
}

# Keywords that suggest a field holds sensitive data
SENSITIVE_FIELD_KEYWORDS = [
    "ssn", "social_security", "socialsecurity", "taxid", "tax_id",
    "password", "passwd", "secret", "api_key", "apikey", "token",
    "credit_card", "creditcard", "ccnumber", "card_number",
    "bank_account", "bankaccount", "routing_number",
    "salary", "compensation", "wage", "payroll",
    "dob", "date_of_birth", "dateofbirth", "birthdate",
    "passport", "license_number", "licensenumber",
    "health", "medical", "diagnosis", "prescription",
    "mother_maiden", "security_question",
    "pin", "cvv", "pci", "hipaa",
]

CATEGORIES: dict[str, tuple[str, str]] = {
    "user_permissions": ("User Permissions & Profiles",         "&#128100;"),
    "sharing":          ("Sharing Rules & Org-Wide Defaults",   "&#128279;"),
    "connected_apps":   ("Connected Apps & OAuth",              "&#128268;"),
    "field_security":   ("Field-Level Security",                "&#128274;"),
    "api_login":        ("API Access & Login History",          "&#128225;"),
    "password_session": ("Password & Session Policies",         "&#128273;"),
}

# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    category: str
    severity: str          # critical | high | medium | low | info
    title: str
    description: str
    remediation: str = ""
    details: list[str] = field(default_factory=list)


# ── Core auditor ──────────────────────────────────────────────────────────────

class SalesforceAuditor:
    def __init__(
        self,
        org_alias: Optional[str] = None,
        metadata_dir: Optional[Path] = None,
    ):
        self.org_alias = org_alias
        self.metadata_dir = metadata_dir
        self.findings: list[Finding] = []
        self.org_info: dict = {}

    def _add(self, **kwargs) -> None:
        self.findings.append(Finding(**kwargs))

    # ── SF CLI helpers ─────────────────────────────────────────────────────────

    def _sf_query(self, soql: str, tooling: bool = False) -> list[dict]:
        cmd = ["sf", "data", "query", "--query", soql, "--json"]
        if tooling:
            cmd.append("--use-tooling-api")
        if self.org_alias:
            cmd += ["--target-org", self.org_alias]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            data = json.loads(r.stdout or "{}")
            return data.get("result", {}).get("records", [])
        except Exception as exc:
            self._warn(f"Query failed ({exc}): {soql[:80]}")
            return []

    def _warn(self, msg: str) -> None:
        print(f"  [WARN] {msg}", file=sys.stderr)

    # ── Metadata XML helpers ───────────────────────────────────────────────────

    def _metadata_files(self, subdir: str, ext: str) -> list[Path]:
        if not self.metadata_dir:
            return []
        candidates = [
            self.metadata_dir / subdir,
            self.metadata_dir / "force-app" / "main" / "default" / subdir,
            self.metadata_dir / "main" / "default" / subdir,
        ]
        files: list[Path] = []
        for d in candidates:
            if d.is_dir():
                files.extend(d.glob(f"*{ext}"))
        return files

    @staticmethod
    def _parse_xml(path: Path) -> Optional[ET.Element]:
        try:
            return ET.parse(path).getroot()
        except ET.ParseError:
            return None

    @staticmethod
    def _ns(root: ET.Element) -> str:
        return root.tag.split("}")[0].strip("{") if "}" in root.tag else ""

    @staticmethod
    def _tag(ns: str, name: str) -> str:
        return f"{{{ns}}}{name}" if ns else name

    # ── Audit 1: User Permissions & Profiles ──────────────────────────────────

    def audit_user_permissions(self) -> None:
        if self.org_alias:
            self._user_perms_online()
        if self.metadata_dir:
            self._user_perms_xml()

    def _user_perms_online(self) -> None:
        perm_fields = ", ".join(DANGEROUS_PROFILE_PERMS)

        # Profiles via Tooling API
        profiles = self._sf_query(
            f"SELECT Id, Name, UserLicense.Name, {perm_fields} FROM Profile",
            tooling=True,
        )
        for profile in profiles:
            self._flag_dangerous_perms("user_permissions", f"Profile '{profile.get('Name')}'", profile)

        # Custom permission sets via Tooling API
        perm_sets = self._sf_query(
            f"SELECT Id, Name, {perm_fields} FROM PermissionSet WHERE IsCustom=true",
            tooling=True,
        )
        for ps in perm_sets:
            dangerous = self._dangerous_list(ps)
            if not dangerous:
                continue
            assignments = self._sf_query(
                f"SELECT Assignee.Username FROM PermissionSetAssignment "
                f"WHERE PermissionSetId='{ps.get('Id')}' LIMIT 50"
            )
            assignees = [a.get("Assignee", {}).get("Username", "?") for a in assignments]
            worst = min(dangerous, key=lambda t: SEVERITY_ORDER.get(t[0], 99))[0]
            self._add(
                category="user_permissions",
                severity=worst,
                title=f"Permission Set '{ps.get('Name')}' has dangerous permissions",
                description=f"Assigned to {len(assignees)} user(s) with elevated permissions.",
                remediation="Apply least privilege. Remove unnecessary elevated permissions from permission sets.",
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
                category="user_permissions",
                severity="medium",
                title=f"{len(stale)} active users haven't logged in for 90+ days",
                description="Stale accounts expand the attack surface. Inactive users should be deactivated.",
                remediation="Deactivate users who have not logged in for ≥90 days. Schedule periodic access reviews.",
                details=[f"{u.get('Username')} — last login: {u.get('LastLoginDate') or 'never'}"
                         for u in stale[:25]],
            )

    def _user_perms_xml(self) -> None:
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
                    if (n_el is not None and n_el.text == perm_name
                            and e_el is not None and e_el.text == "true"):
                        dangerous.append((sev, desc))
                        break
            if dangerous:
                worst = min(dangerous, key=lambda t: SEVERITY_ORDER.get(t[0], 99))[0]
                self._add(
                    category="user_permissions",
                    severity=worst,
                    title=f"{kind} '{name}' has dangerous permissions",
                    description=f"Found {len(dangerous)} elevated permission(s) in metadata.",
                    remediation="Apply least privilege. Remove unnecessary permissions.",
                    details=[f"[{s.upper()}] {d}" for s, d in dangerous],
                )

    def _dangerous_list(self, record: dict) -> list[tuple[str, str]]:
        result = []
        for perm_api, (sev, desc) in DANGEROUS_PROFILE_PERMS.items():
            if record.get(perm_api):
                result.append((sev, desc))
        return result

    def _flag_dangerous_perms(self, category: str, label: str, record: dict) -> None:
        dangerous = self._dangerous_list(record)
        if not dangerous:
            return
        worst = min(dangerous, key=lambda t: SEVERITY_ORDER.get(t[0], 99))[0]
        self._add(
            category=category,
            severity=worst,
            title=f"{label} has dangerous permissions",
            description=f"Found {len(dangerous)} elevated permission(s) that pose security risks.",
            remediation="Apply principle of least privilege. Use permission sets for elevated access rather than broad profiles.",
            details=[f"[{s.upper()}] {d}" for s, d in dangerous],
        )

    # ── Audit 2: Sharing Rules & OWD ──────────────────────────────────────────

    def audit_sharing(self) -> None:
        if self.org_alias:
            self._sharing_online()
        if self.metadata_dir:
            self._sharing_xml()

    def _sharing_online(self) -> None:
        entities = self._sf_query(
            "SELECT DeveloperName, SharingModel, ExternalSharingModel "
            "FROM EntityDefinition WHERE IsCustomizable=true AND SharingModel != 'Private' "
            "LIMIT 300",
            tooling=True,
        )
        rw = [e for e in entities if e.get("SharingModel") == "ReadWrite"]
        ro = [e for e in entities if e.get("SharingModel") in ("Read", "ControlledByParent")]

        if rw:
            self._add(
                category="sharing",
                severity="high",
                title=f"{len(rw)} object(s) have Public Read/Write org-wide default",
                description=(
                    "Public Read/Write OWD means any internal user can view and edit every record "
                    "of these objects without explicit sharing grants."
                ),
                remediation=(
                    "Set OWD to Private for sensitive objects and use sharing rules, roles, "
                    "or manual sharing to grant access where needed."
                ),
                details=[e.get("DeveloperName", "?") for e in rw[:30]],
            )
        if ro:
            self._add(
                category="sharing",
                severity="medium",
                title=f"{len(ro)} object(s) have Public Read or Controlled by Parent OWD",
                description=(
                    "Non-private OWD exposes records to all internal users by default. "
                    "Review whether this is intentional for each object."
                ),
                remediation="Evaluate each object's sensitivity and tighten OWD where possible.",
                details=[f"{e.get('DeveloperName')}: {e.get('SharingModel')}" for e in ro[:30]],
            )

        # External sharing
        ext_rw = [e for e in entities if e.get("ExternalSharingModel") == "ReadWrite"]
        if ext_rw:
            self._add(
                category="sharing",
                severity="critical",
                title=f"{len(ext_rw)} object(s) have Public Read/Write external sharing",
                description=(
                    "External sharing set to ReadWrite exposes records to guest/community users "
                    "who are unauthenticated or from external portals."
                ),
                remediation="Set external OWD to Private unless guest access is explicitly required.",
                details=[e.get("DeveloperName", "?") for e in ext_rw[:30]],
            )

    def _sharing_xml(self) -> None:
        for path in self._metadata_files("sharingRules", ".sharingRules-meta.xml"):
            root = self._parse_xml(path)
            if root is None:
                continue
            ns = self._ns(root)
            obj = path.name.split(".")[0]
            for rule in root.findall(f".//{self._tag(ns, 'sharingCriteriaRules')}"):
                shared_to = rule.find(self._tag(ns, "sharedTo"))
                if shared_to is not None:
                    all_int = shared_to.find(self._tag(ns, "allInternalUsers"))
                    if all_int is not None and all_int.text == "true":
                        self._add(
                            category="sharing",
                            severity="medium",
                            title=f"Sharing rule on '{obj}' shares with all internal users",
                            description=(
                                "Sharing rules that grant access to all internal users may expose "
                                "sensitive records too broadly."
                            ),
                            remediation=(
                                "Replace broad sharing rules with role-based or criteria-based rules "
                                "scoped to specific groups."
                            ),
                        )

    # ── Audit 3: Connected Apps & OAuth ───────────────────────────────────────

    def audit_connected_apps(self) -> None:
        if self.org_alias:
            self._connected_apps_online()
        if self.metadata_dir:
            self._connected_apps_xml()

    def _connected_apps_online(self) -> None:
        apps = self._sf_query(
            "SELECT Id, Name, OptionsAllowAdminApprovedUsersOnly, "
            "OptionsHasSessionLevelPolicy FROM ConnectedApplication LIMIT 200",
            tooling=True,
        )
        for app in apps:
            issues: list[str] = []
            if not app.get("OptionsAllowAdminApprovedUsersOnly"):
                issues.append("Not restricted to admin-approved users — any org user can authorize this app")
            if not app.get("OptionsHasSessionLevelPolicy"):
                issues.append("No session-level policy configured")
            if issues:
                self._add(
                    category="connected_apps",
                    severity="high" if len(issues) > 1 else "medium",
                    title=f"Connected App '{app.get('Name')}' has weak authorization controls",
                    description="Connected apps without admin approval let any user grant third-party access.",
                    remediation=(
                        "Enable 'Admin approved users are pre-authorized', configure IP restrictions, "
                        "restrict OAuth scopes to minimum required, and set session policies."
                    ),
                    details=issues,
                )

    def _connected_apps_xml(self) -> None:
        for path in self._metadata_files("connectedApps", ".connectedApp-meta.xml"):
            root = self._parse_xml(path)
            if root is None:
                continue
            ns = self._ns(root)
            name = path.name.split(".")[0]
            issues: list[str] = []

            oauth = root.find(self._tag(ns, "oauthConfig"))
            if oauth is not None:
                scopes = [s.text for s in oauth.findall(self._tag(ns, "scopes")) if s.text]
                if "Full" in scopes:
                    issues.append("[CRITICAL] OAuth scope 'Full' — grants complete API access to the org")
                if "RefreshToken" in scopes:
                    issues.append("[HIGH] OAuth scope 'RefreshToken' — enables persistent offline access")
                if not oauth.findall(self._tag(ns, "ipRanges")):
                    issues.append("[MEDIUM] No IP range restrictions on OAuth callbacks")

            perm_users = root.find(self._tag(ns, "permittedUsers"))
            if perm_users is not None and perm_users.text == "AllUsers":
                issues.append("[HIGH] Permitted users = All Users (not admin-approved only)")

            if issues:
                worst = (
                    "critical" if any("CRITICAL" in i for i in issues)
                    else "high" if any("HIGH" in i for i in issues)
                    else "medium"
                )
                self._add(
                    category="connected_apps",
                    severity=worst,
                    title=f"Connected App '{name}' has insecure OAuth configuration",
                    description="OAuth configuration grants excessive access or lacks restrictions.",
                    remediation=(
                        "Restrict scopes to the minimum required. Add IP ranges. "
                        "Require admin approval. Set refresh token expiry."
                    ),
                    details=issues,
                )

    # ── Audit 4: Field-Level Security ─────────────────────────────────────────

    def audit_field_security(self) -> None:
        if self.org_alias:
            self._field_security_online()
        if self.metadata_dir:
            self._field_security_xml()

    def _field_security_online(self) -> None:
        # Build LIKE clauses for first 8 keywords to keep query manageable
        clauses = " OR ".join(f"Field LIKE '%{k}%'" for k in SENSITIVE_FIELD_KEYWORDS[:8])
        perms = self._sf_query(
            f"SELECT Field, SobjectType, PermissionsRead, PermissionsEdit, "
            f"Parent.Name FROM FieldPermissions "
            f"WHERE ({clauses}) AND PermissionsRead=true LIMIT 1000",
            tooling=True,
        )
        # Group by field
        field_map: dict[str, dict] = {}
        for fp in perms:
            key = f"{fp.get('SobjectType')}.{fp.get('Field', '').split('.')[-1]}"
            rec = field_map.setdefault(key, {"readable": [], "editable": []})
            parent = fp.get("Parent", {}).get("Name", "?")
            rec["readable"].append(parent)
            if fp.get("PermissionsEdit"):
                rec["editable"].append(parent)

        for field_key, access in field_map.items():
            count = len(access["readable"])
            if count < 3:
                continue
            sev = "high" if count > 5 else "medium"
            self._add(
                category="field_security",
                severity=sev,
                title=f"Sensitive field '{field_key}' readable by {count} profiles/permission sets",
                description=(
                    "This field name suggests it contains sensitive data but is accessible "
                    "to many profiles or permission sets."
                ),
                remediation=(
                    "Audit field-level security for this field. Restrict read access to only "
                    "those roles that genuinely require it."
                ),
                details=[f"Readable by: {', '.join(access['readable'][:15])}"]
                        + ([f"Editable by: {', '.join(access['editable'][:15])}"]
                           if access["editable"] else []),
            )

    def _field_security_xml(self) -> None:
        paths = (
            self._metadata_files("profiles", ".profile-meta.xml")
            + self._metadata_files("permissionsets", ".permissionset-meta.xml")
        )
        # field_name -> [(profile_name, readable, editable)]
        field_map: dict[str, list[tuple[str, bool, bool]]] = {}

        for path in paths:
            root = self._parse_xml(path)
            if root is None:
                continue
            ns = self._ns(root)
            label = path.name.split(".")[0]
            for fp in root.findall(f".//{self._tag(ns, 'fieldPermissions')}"):
                f_el = fp.find(self._tag(ns, "field"))
                r_el = fp.find(self._tag(ns, "readable"))
                e_el = fp.find(self._tag(ns, "editable"))
                if f_el is None or not f_el.text:
                    continue
                fname = f_el.text
                if not any(kw in fname.lower() for kw in SENSITIVE_FIELD_KEYWORDS):
                    continue
                readable = r_el is not None and r_el.text == "true"
                editable = e_el is not None and e_el.text == "true"
                if readable:
                    field_map.setdefault(fname, []).append((label, readable, editable))

        for fname, access_list in field_map.items():
            count = len(access_list)
            if count < 2:
                continue
            editable = [n for n, r, e in access_list if e]
            self._add(
                category="field_security",
                severity="high" if count > 5 else "medium",
                title=f"Sensitive field '{fname}' accessible by {count} profiles/permission sets",
                description=(
                    "This field name suggests sensitive data and is readable by many profiles."
                ),
                remediation=(
                    "Restrict field-level security to only the profiles and permission sets "
                    "that require access. Consider Salesforce Shield Field Audit Trail."
                ),
                details=[f"Readable by: {', '.join(n for n, r, e in access_list[:15])}"]
                        + ([f"Editable by: {', '.join(editable[:15])}"] if editable else []),
            )

    # ── Audit 5: API Access & Login History ───────────────────────────────────

    def audit_api_and_login(self) -> None:
        if not self.org_alias:
            self._add(
                category="api_login",
                severity="info",
                title="Login history audit requires a live org connection",
                description=(
                    "API access and login history checks need live SOQL data. "
                    "Re-run with --org <alias> to include this category."
                ),
                remediation="Run: python sf_security_audit.py --org <your-org-alias>",
            )
            return

        # Users with API access
        api_users = self._sf_query(
            "SELECT Name, Username, LastLoginDate, Profile.Name FROM User "
            "WHERE IsActive=true AND Profile.PermissionsApiEnabled=true "
            "AND UserType='Standard' ORDER BY Name LIMIT 300"
        )
        if api_users:
            self._add(
                category="api_login",
                severity="low",
                title=f"{len(api_users)} standard users have API access enabled",
                description=(
                    "All users with API-enabled profiles can make direct API calls, "
                    "including querying data not visible in the UI."
                ),
                remediation=(
                    "Restrict API access to users who need it. Use dedicated integration users "
                    "with named credentials for system-to-system calls."
                ),
                details=[f"{u.get('Username')} ({u.get('Profile', {}).get('Name', '?')})"
                         for u in api_users[:25]],
            )

        # Failed logins last 30 days
        failed = self._sf_query(
            "SELECT UserId, User.Username, LoginTime, Status, SourceIp "
            "FROM LoginHistory WHERE Status != 'Success' "
            "AND LoginTime = LAST_N_DAYS:30 ORDER BY LoginTime DESC LIMIT 1000"
        )
        if failed:
            fail_map: dict[str, list] = {}
            for login in failed:
                user = login.get("User", {}).get("Username", "unknown")
                fail_map.setdefault(user, []).append(login)

            brute = {u: ls for u, ls in fail_map.items() if len(ls) >= 10}
            if brute:
                self._add(
                    category="api_login",
                    severity="high",
                    title=f"{len(brute)} users had 10+ failed logins in the last 30 days",
                    description=(
                        "High failure counts may indicate brute-force or credential-stuffing attacks."
                    ),
                    remediation=(
                        "Investigate these accounts immediately. Enable MFA, consider IP allowlisting, "
                        "and review login forensics."
                    ),
                    details=[f"{u}: {len(ls)} failures" for u, ls in list(brute.items())[:20]],
                )
            else:
                self._add(
                    category="api_login",
                    severity="medium",
                    title=f"{len(failed)} failed login attempts in the last 30 days",
                    description="Failed login attempts across the org over the past month.",
                    remediation=(
                        "Monitor login history regularly. Enable MFA for all users. "
                        "Review unusual source IPs."
                    ),
                    details=[f"{len(ls)} failures: {u}" for u, ls in list(fail_map.items())[:20]],
                )

        # High-volume API logins last 7 days
        api_logins = self._sf_query(
            "SELECT User.Username, COUNT(Id) cnt FROM LoginHistory "
            "WHERE LoginType='API' AND LoginTime = LAST_N_DAYS:7 "
            "GROUP BY User.Username ORDER BY COUNT(Id) DESC LIMIT 20"
        )
        heavy = [l for l in api_logins if (l.get("cnt") or l.get("expr0") or 0) > 5000]
        if heavy:
            self._add(
                category="api_login",
                severity="medium",
                title="Unusually high API call volume detected in the last 7 days",
                description=(
                    "Very high API call volumes may indicate runaway integrations, "
                    "data scraping, or misconfigured scheduled jobs."
                ),
                remediation=(
                    "Review API usage. Apply per-user API limits. Use named credentials "
                    "and dedicated integration users with minimal permissions."
                ),
                details=[
                    f"{l.get('User', {}).get('Username', '?')}: "
                    f"{l.get('cnt') or l.get('expr0')} API calls"
                    for l in heavy
                ],
            )

        # Users with no MFA (permission set check)
        mfa_users = self._sf_query(
            "SELECT COUNT() FROM PermissionSetAssignment "
            "WHERE PermissionSet.Name IN "
            "('MFA_For_UI_Logins','sfdc.MFA_For_UI_Logins_Required') "
        )
        total_users = self._sf_query(
            "SELECT COUNT() FROM User WHERE IsActive=true AND UserType='Standard'"
        )
        mfa_count = mfa_users[0].get("expr0", 0) if mfa_users else 0
        total_count = total_users[0].get("expr0", 0) if total_users else 0
        if total_count > 0 and mfa_count < total_count:
            uncovered = total_count - mfa_count
            self._add(
                category="api_login",
                severity="high" if uncovered > 5 else "medium",
                title=f"~{uncovered} of {total_count} active users may not have MFA enforced",
                description=(
                    "Users without an MFA permission set assignment are not explicitly "
                    "required to use multi-factor authentication via permission set enforcement."
                ),
                remediation=(
                    "Enable org-wide MFA in Setup → Identity → MFA and Verification, "
                    "or assign the MFA permission set to all internal users."
                ),
            )

    # ── Audit 6: Password & Session Policies ──────────────────────────────────

    def audit_password_and_session(self) -> None:
        if self.org_alias:
            self._password_session_online()
        if self.metadata_dir:
            self._password_session_xml()

    def _password_session_online(self) -> None:
        org = self._sf_query("SELECT Id, Name FROM Organization")
        if org:
            self.org_info = org[0]

        # Check profiles for IP range restrictions
        profiles = self._sf_query(
            "SELECT Id, Name, LoginIpRanges FROM Profile LIMIT 200",
            tooling=True,
        )
        without_ip = [p for p in profiles if not p.get("LoginIpRanges")]
        if profiles and len(without_ip) / len(profiles) > 0.7:
            self._add(
                category="password_session",
                severity="medium",
                title=f"{len(without_ip)}/{len(profiles)} profiles have no IP login restrictions",
                description=(
                    "Profiles without trusted IP ranges allow logins from any location, "
                    "increasing risk from compromised credentials."
                ),
                remediation=(
                    "Configure trusted IP ranges on sensitive profiles or use org-wide "
                    "trusted IP ranges in Setup → Network Access."
                ),
                details=[p.get("Name", "?") for p in without_ip[:20]],
            )

        self._add(
            category="password_session",
            severity="info",
            title="Verify password and session policies in Setup",
            description=(
                "Full password and session policy details require a metadata retrieve or "
                "manual review in Setup."
            ),
            remediation=(
                "Recommended: min password length ≥10, complexity required (upper+lower+number+symbol), "
                "expiry ≤90 days, session timeout ≤4 hours, MFA enforced org-wide."
            ),
        )

    def _password_session_xml(self) -> None:
        settings_files = self._metadata_files("settings", ".settings-meta.xml")
        sec_file = next((f for f in settings_files if "Security" in f.name), None)

        if sec_file is None:
            self._add(
                category="password_session",
                severity="info",
                title="Security.settings-meta.xml not found in metadata directory",
                description="Could not find the SecuritySettings metadata file.",
                remediation=(
                    "Retrieve it with: "
                    "sf project retrieve start --metadata SecuritySettings"
                ),
            )
            return

        root = self._parse_xml(sec_file)
        if root is None:
            return
        ns = self._ns(root)

        # Password policies
        pw = root.find(f".//{self._tag(ns, 'passwordPolicies')}")
        if pw is not None:
            issues: list[str] = []
            min_len_el = pw.find(self._tag(ns, "minPasswordLength"))
            min_len = int(min_len_el.text) if min_len_el is not None and min_len_el.text else None
            if min_len is not None and min_len < 10:
                issues.append(f"Minimum password length is {min_len} chars (recommended: ≥10)")

            complexity_el = pw.find(self._tag(ns, "complexity"))
            complexity = complexity_el.text if complexity_el is not None else None
            if complexity in ("NoRestriction", "AlphaNumeric"):
                issues.append(f"Password complexity is too weak: '{complexity}'")

            expiry_el = pw.find(self._tag(ns, "passwordExpiration"))
            if expiry_el is not None and expiry_el.text == "Never":
                issues.append("Passwords never expire")

            obscure_el = pw.find(self._tag(ns, "obscureSecretAnswer"))
            if obscure_el is not None and obscure_el.text != "true":
                issues.append("Security question answers are not masked")

            max_age_el = pw.find(self._tag(ns, "maxPasswordAge"))
            if max_age_el is not None:
                try:
                    age = int(max_age_el.text)
                    if age > 90:
                        issues.append(f"Password max age is {age} days (recommended: ≤90)")
                except ValueError:
                    pass

            if issues:
                self._add(
                    category="password_session",
                    severity="high" if len(issues) >= 2 else "medium",
                    title="Org password policy does not meet security best practices",
                    description="The configured password policy has one or more weaknesses.",
                    remediation=(
                        "Set: min length ≥10, complexity = StrictAlphaNumericSpecialCharacters, "
                        "expiry = 90 days, obscure secret answers = true."
                    ),
                    details=issues,
                )

        # Session settings
        sess = root.find(f".//{self._tag(ns, 'sessionSettings')}")
        if sess is not None:
            timeout_el = sess.find(self._tag(ns, "sessionTimeout"))
            if timeout_el is not None and timeout_el.text in {"TwelveHours", "TwentyFourHours"}:
                self._add(
                    category="password_session",
                    severity="medium",
                    title=f"Session timeout is set to '{timeout_el.text}'",
                    description=(
                        "Long session timeouts extend the window of exposure for stolen "
                        "or hijacked session tokens."
                    ),
                    remediation=(
                        "Set session timeout to 2–4 hours. Enable 'Force re-login after timeout'. "
                        "Consider enabling Lightning Login restrictions."
                    ),
                )

            lock_on_timeout_el = sess.find(self._tag(ns, "lockSessionOnTimeout"))
            if lock_on_timeout_el is not None and lock_on_timeout_el.text != "true":
                self._add(
                    category="password_session",
                    severity="low",
                    title="Sessions are not locked on timeout",
                    description="When sessions time out without locking, tokens may remain usable.",
                    remediation="Enable 'Lock sessions to the IP address from which they originated'.",
                )

    # ── Main run ──────────────────────────────────────────────────────────────

    def run(self) -> list[Finding]:
        steps = [
            ("User Permissions & Profiles",       self.audit_user_permissions),
            ("Sharing Rules & OWD",               self.audit_sharing),
            ("Connected Apps & OAuth",            self.audit_connected_apps),
            ("Field-Level Security",              self.audit_field_security),
            ("API Access & Login History",        self.audit_api_and_login),
            ("Password & Session Policies",       self.audit_password_and_session),
        ]
        for label, fn in steps:
            print(f"  [*] Auditing {label}...", file=sys.stderr)
            fn()
        return self.findings


# ── HTML report generator ─────────────────────────────────────────────────────

_HTML_STYLES = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
       background: #f0f4f8; color: #2d3748; }
.header { background: linear-gradient(135deg, #1a56db 0%, #0e3fbf 100%);
          color: white; padding: 32px 40px; }
.header h1 { font-size: 26px; font-weight: 800; letter-spacing: -0.5px; }
.header .meta { margin-top: 8px; opacity: 0.85; font-size: 13px; }
.container { max-width: 1100px; margin: 0 auto; padding: 32px 20px; }
.scorecard { display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px;
             margin-bottom: 36px; }
.score-card { background: white; border-radius: 12px; padding: 18px;
              text-align: center; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
.score-card .count { font-size: 40px; font-weight: 800; line-height: 1; }
.score-card .label { font-size: 11px; font-weight: 700; margin-top: 6px;
                     text-transform: uppercase; letter-spacing: .8px; opacity: .7; }
.c-critical .count { color: #c62828; }
.c-high     .count { color: #e65100; }
.c-medium   .count { color: #f57f17; }
.c-low      .count { color: #1565c0; }
.c-info     .count { color: #37474f; }
.nav { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 28px; }
.nav-btn { padding: 7px 16px; border: 1.5px solid #cbd5e0; border-radius: 20px;
           background: white; cursor: pointer; font-size: 13px; font-weight: 600;
           color: #4a5568; transition: all .15s; }
.nav-btn:hover, .nav-btn.active { background: #1a56db; color: white;
                                   border-color: #1a56db; }
.cat-section { background: white; border-radius: 14px; margin-bottom: 20px;
               box-shadow: 0 1px 4px rgba(0,0,0,.08); overflow: hidden; }
.cat-header { padding: 18px 22px; background: #f7fafc;
              border-bottom: 1px solid #e8edf2;
              display: flex; align-items: center; justify-content: space-between;
              cursor: pointer; user-select: none; }
.cat-header h2 { font-size: 16px; font-weight: 700; }
.cat-count { font-size: 12px; color: #718096; }
.cat-body { padding: 14px 22px; }
.finding { border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 10px; }
.finding-header { padding: 13px 15px; display: flex; align-items: flex-start;
                  gap: 10px; cursor: pointer; }
.finding-header:hover { background: #f7fafc; border-radius: 10px 10px 0 0; }
.badge { font-size: 10px; font-weight: 800; padding: 3px 8px; border-radius: 5px;
         text-transform: uppercase; white-space: nowrap; color: white; flex-shrink: 0;
         margin-top: 2px; letter-spacing: .5px; }
.b-critical { background: #c62828; }
.b-high     { background: #e65100; }
.b-medium   { background: #f57f17; }
.b-low      { background: #1565c0; }
.b-info     { background: #37474f; }
.finding-title { font-weight: 600; font-size: 14px; flex: 1; line-height: 1.4; }
.chevron { font-size: 14px; color: #a0aec0; flex-shrink: 0; transition: transform .2s; }
.finding-body { display: none; padding: 0 15px 14px;
                border-top: 1px solid #e2e8f0; }
.finding-body.open { display: block; }
.finding-desc { margin-top: 12px; color: #4a5568; font-size: 13px; line-height: 1.6; }
.remediation { margin-top: 10px; padding: 10px 14px; background: #f0fff4;
               border-left: 3px solid #38a169; border-radius: 5px;
               font-size: 13px; color: #276749; line-height: 1.5; }
.details { margin-top: 10px; }
.details ul { padding-left: 18px; }
.details li { font-size: 12px; color: #4a5568; margin-bottom: 3px;
              font-family: 'SFMono-Regular', Consolas, monospace; }
.empty { padding: 20px; text-align: center; color: #a0aec0; font-size: 13px; }
@media print {
  .nav { display: none; }
  .finding-body { display: block !important; }
  body { background: white; }
  .cat-section { box-shadow: none; border: 1px solid #ddd; }
}
"""

_HTML_JS = """
function toggleCat(h) {
  var b = h.nextElementSibling;
  var c = h.querySelector('.chevron');
  if (b.style.display === 'none') { b.style.display = ''; c.innerHTML = '&#9660;'; }
  else { b.style.display = 'none'; c.innerHTML = '&#9654;'; }
}
function toggleF(h) {
  var b = h.nextElementSibling;
  var c = h.querySelector('.chevron');
  b.classList.toggle('open');
  c.innerHTML = b.classList.contains('open') ? '&#9660;' : '&#9654;';
}
function filter(sev, btn) {
  document.querySelectorAll('.nav-btn').forEach(function(b){b.classList.remove('active');});
  btn.classList.add('active');
  document.querySelectorAll('.finding').forEach(function(f){
    f.style.display = (sev==='all'||f.dataset.sev===sev) ? '' : 'none';
  });
}
"""


def generate_html_report(
    findings: list[Finding],
    org_info: dict,
    output_path: Path,
) -> None:
    counts = {s: 0 for s in ["critical", "high", "medium", "low", "info"]}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    org_name = html.escape(org_info.get("Name", "Salesforce Org"))

    def badge(sev: str) -> str:
        return f'<span class="badge b-{sev}">{sev}</span>'

    def finding_html(f: Finding) -> str:
        details_html = ""
        if f.details:
            items = "".join(f"<li>{html.escape(str(d))}</li>" for d in f.details)
            details_html = f'<div class="details"><ul>{items}</ul></div>'
        rem_html = ""
        if f.remediation:
            rem_html = (
                f'<div class="remediation">'
                f'<strong>&#x1F527; Remediation:</strong> {html.escape(f.remediation)}'
                f'</div>'
            )
        return (
            f'<div class="finding" data-sev="{f.severity}">'
            f'  <div class="finding-header" onclick="toggleF(this)">'
            f'    {badge(f.severity)}'
            f'    <span class="finding-title">{html.escape(f.title)}</span>'
            f'    <span class="chevron">&#9654;</span>'
            f'  </div>'
            f'  <div class="finding-body">'
            f'    <div class="finding-desc">{html.escape(f.description)}</div>'
            f'    {rem_html}'
            f'    {details_html}'
            f'  </div>'
            f'</div>'
        )

    cats_html = ""
    for cat_key, (cat_name, emoji) in CATEGORIES.items():
        cat_findings = sorted(
            [f for f in findings if f.category == cat_key],
            key=lambda f: SEVERITY_ORDER.get(f.severity, 99),
        )
        body = (
            "\n".join(finding_html(f) for f in cat_findings)
            if cat_findings
            else '<div class="empty">&#x2705; No issues found in this category.</div>'
        )
        cats_html += (
            f'<div class="cat-section">'
            f'  <div class="cat-header" onclick="toggleCat(this)">'
            f'    <h2>{emoji} {html.escape(cat_name)}</h2>'
            f'    <div style="display:flex;align-items:center;gap:14px;">'
            f'      <span class="cat-count">{len(cat_findings)} finding(s)</span>'
            f'      <span class="chevron">&#9660;</span>'
            f'    </div>'
            f'  </div>'
            f'  <div class="cat-body">{body}</div>'
            f'</div>\n'
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Salesforce Security Audit — {org_name}</title>
<style>{_HTML_STYLES}</style>
</head>
<body>
<div class="header">
  <h1>&#x1F6E1; Salesforce Security Audit Report</h1>
  <div class="meta">
    Org: <strong>{org_name}</strong> &nbsp;|&nbsp;
    Generated: {now} &nbsp;|&nbsp;
    {len(findings)} total finding(s)
  </div>
</div>
<div class="container">
  <div class="scorecard">
    <div class="score-card c-critical">
      <div class="count">{counts['critical']}</div><div class="label">Critical</div>
    </div>
    <div class="score-card c-high">
      <div class="count">{counts['high']}</div><div class="label">High</div>
    </div>
    <div class="score-card c-medium">
      <div class="count">{counts['medium']}</div><div class="label">Medium</div>
    </div>
    <div class="score-card c-low">
      <div class="count">{counts['low']}</div><div class="label">Low</div>
    </div>
    <div class="score-card c-info">
      <div class="count">{counts['info']}</div><div class="label">Info</div>
    </div>
  </div>
  <div class="nav">
    <button class="nav-btn active" onclick="filter('all',this)">All ({len(findings)})</button>
    <button class="nav-btn" onclick="filter('critical',this)">&#x1F534; Critical ({counts['critical']})</button>
    <button class="nav-btn" onclick="filter('high',this)">&#x1F7E0; High ({counts['high']})</button>
    <button class="nav-btn" onclick="filter('medium',this)">&#x1F7E1; Medium ({counts['medium']})</button>
    <button class="nav-btn" onclick="filter('low',this)">&#x1F535; Low ({counts['low']})</button>
    <button class="nav-btn" onclick="filter('info',this)">&#x26AA; Info ({counts['info']})</button>
  </div>
  {cats_html}
</div>
<script>{_HTML_JS}</script>
</body>
</html>"""

    output_path.write_text(html_doc, encoding="utf-8")


# ── CLI entry point ───────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sf_security_audit",
        description="Salesforce Security Audit — generates an HTML security report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # Audit a connected org directly
  python sf_security_audit.py --org my-sandbox

  # Audit from previously extracted metadata
  python sf_security_audit.py --metadata-dir ./force-app

  # Both: live data + metadata XML
  python sf_security_audit.py --org my-sandbox --metadata-dir ./force-app

  # Extract metadata first, then audit
  sf project retrieve start \\
    --metadata Profile,PermissionSet,SharingRules,ConnectedApp,SecuritySettings \\
    --output-dir ./metadata --target-org my-sandbox
  python sf_security_audit.py --metadata-dir ./metadata --output report.html
""",
    )
    parser.add_argument(
        "--org", "-o",
        help="Salesforce org alias or username (sf CLI must be authenticated)",
    )
    parser.add_argument(
        "--metadata-dir", "-m",
        help="Path to directory containing retrieved Salesforce metadata XML files",
    )
    parser.add_argument(
        "--output", "-r",
        default="audit-report.html",
        help="Output HTML report path (default: audit-report.html)",
    )

    args = parser.parse_args()

    if not args.org and not args.metadata_dir:
        parser.error("Provide at least one of --org <alias> or --metadata-dir <path>.")

    metadata_dir: Optional[Path] = None
    if args.metadata_dir:
        metadata_dir = Path(args.metadata_dir)
        if not metadata_dir.exists():
            sys.exit(f"Error: metadata directory '{metadata_dir}' does not exist.")

    print("Salesforce Security Audit", file=sys.stderr)
    print("=" * 40, file=sys.stderr)
    if args.org:
        print(f"  Org alias : {args.org}", file=sys.stderr)
    if metadata_dir:
        print(f"  Metadata  : {metadata_dir}", file=sys.stderr)
    print(f"  Output    : {args.output}", file=sys.stderr)
    print("", file=sys.stderr)

    auditor = SalesforceAuditor(org_alias=args.org, metadata_dir=metadata_dir)
    findings = auditor.run()

    output_path = Path(args.output)
    generate_html_report(findings, auditor.org_info, output_path)

    # Summary
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print("", file=sys.stderr)
    print(f"Audit complete — {len(findings)} finding(s):", file=sys.stderr)
    for sev in ["critical", "high", "medium", "low", "info"]:
        if counts.get(sev, 0):
            print(f"  {sev.upper():8s}: {counts[sev]}", file=sys.stderr)
    print(f"\nReport: {output_path.resolve()}", file=sys.stderr)


if __name__ == "__main__":
    main()
