"""Shared types, constants, and base class for all Salesforce audit checkers."""

from __future__ import annotations

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ── Severity ──────────────────────────────────────────────────────────────────

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# ── Shared constants ──────────────────────────────────────────────────────────

DANGEROUS_PROFILE_PERMS: dict[str, tuple[str, str]] = {
    "PermissionsModifyAllData":           ("critical", "Modify All Data — edit/delete every record in the org"),
    "PermissionsManageEncryptionKeys":    ("critical", "Manage Encryption Keys (Shield) — decrypt all encrypted data"),
    "PermissionsViewAllData":             ("high",     "View All Data — read every record regardless of sharing"),
    "PermissionsManageUsers":             ("high",     "Manage Users — create, edit, deactivate any user"),
    "PermissionsManageRoles":             ("high",     "Manage Roles — modify role hierarchy"),
    "PermissionsManageProfiles":          ("high",     "Manage Profiles & Permission Sets"),
    "PermissionsResetUserPasswords":      ("high",     "Reset User Passwords & Unlock Users"),
    "PermissionsViewEncryptedData":       ("high",     "View Encrypted Data (Shield)"),
    "PermissionsTransferAnyEntity":       ("high",     "Transfer Any Record to any user"),
    "PermissionsManageInternalUsers":     ("high",     "Manage Internal Users"),
    "PermissionsAuthorApex":              ("medium",   "Author Apex — write/deploy server-side code"),
    "PermissionsCustomizeApplication":    ("medium",   "Customize Application — modify metadata/schema"),
    "PermissionsInstallPackaging":        ("medium",   "Install Packages from AppExchange"),
    "PermissionsPublishPackaging":        ("medium",   "Publish Packages to AppExchange"),
    "PermissionsManageIpAddresses":       ("medium",   "Manage IP Addresses & Login Restrictions"),
    "PermissionsManageExternalUsers":     ("medium",   "Manage External/Community Users"),
    "PermissionsViewSetup":               ("low",      "View Setup and Configuration"),
    "PermissionsApiEnabled":              ("low",      "API Enabled — direct API access to the org"),
    "PermissionsManageDataCategories":    ("low",      "Manage Data Categories"),
    "PermissionsManageCustomPermissions": ("low",      "Manage Custom Permissions"),
}

SENSITIVE_FIELD_KEYWORDS: list[str] = [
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

# ── Finding ───────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    category: str
    severity: str          # critical | high | medium | low | info
    title: str
    description: str
    remediation: str = ""
    details: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "details": self.details,
        }

# ── BaseChecker ───────────────────────────────────────────────────────────────

class BaseChecker(ABC):
    """Abstract base for a single-category audit checker.

    Subclasses must set class attributes ``category_key`` and ``category_name``,
    and implement ``run() -> list[Finding]``.

    Adding a new audit category:
        1. Create ``sf_audit/checkers/<name>.py`` subclassing ``BaseChecker``.
        2. Set ``category_key`` and ``category_name``.
        3. Implement ``run()``.
        4. No other changes needed — the CLI auto-discovers it.
    """

    #: Short identifier used as the category field on Finding objects.
    category_key: str = ""
    #: Human-readable label shown in the HTML report section header.
    category_name: str = ""
    #: Emoji shown beside the section header.
    category_emoji: str = "&#128274;"
    #: Display order in the report (lower = earlier).
    order: int = 99

    def __init__(
        self,
        org_alias: Optional[str] = None,
        metadata_dir: Optional[Path] = None,
    ) -> None:
        self.org_alias = org_alias
        self.metadata_dir = metadata_dir
        self.findings: list[Finding] = []

    # ── Convenience ───────────────────────────────────────────────────────────

    def _add(self, **kwargs) -> None:
        self.findings.append(Finding(**kwargs))

    def _warn(self, msg: str) -> None:
        print(f"  [WARN] {msg}", file=sys.stderr)

    # ── SF CLI helpers ─────────────────────────────────────────────────────────

    def _sf_query(self, soql: str, tooling: bool = False) -> list[dict]:
        """Run a SOQL query via ``sf data query`` and return records."""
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

    # ── Metadata XML helpers ───────────────────────────────────────────────────

    def _metadata_files(self, subdir: str, ext: str) -> list[Path]:
        """Return all metadata files matching *subdir* / *.ext* under metadata_dir."""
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

    # ── Dangerous-permissions helpers ─────────────────────────────────────────

    def _dangerous_list(self, record: dict) -> list[tuple[str, str]]:
        """Return [(severity, description)] for every dangerous perm set True in *record*."""
        return [
            (sev, desc)
            for api_name, (sev, desc) in DANGEROUS_PROFILE_PERMS.items()
            if record.get(api_name)
        ]

    def _worst_severity(self, items: list[tuple[str, str]]) -> str:
        return min(items, key=lambda t: SEVERITY_ORDER.get(t[0], 99))[0]

    # ── Entry point ───────────────────────────────────────────────────────────

    @abstractmethod
    def run(self) -> list[Finding]:
        """Execute all checks for this category and return findings."""
        ...
