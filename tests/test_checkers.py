"""Tests for sf_audit checker modules — XML parsing, deduplication, and validation."""

import json
import textwrap
from pathlib import Path

import pytest

from sf_audit.base import Finding, BaseChecker, _VALID_SEVERITIES
from sf_audit.checkers import discover
from sf_audit.checkers.user_permissions import UserPermissionsChecker
from sf_audit.checkers.sharing import SharingChecker
from sf_audit.checkers.connected_apps import ConnectedAppsChecker
from sf_audit.checkers.field_security import FieldSecurityChecker
from sf_audit.checkers.password_session import PasswordSessionChecker
from sf_audit.checkers.api_login import ApiLoginChecker


# ── Fixtures ──────────────────────────────────────────────────────────────────

SF_NS = "http://soap.sforce.com/2006/04/metadata"


def _write_xml(tmp_path: Path, subdir: str, filename: str, content: str) -> Path:
    d = tmp_path / subdir
    d.mkdir(parents=True, exist_ok=True)
    p = d / filename
    p.write_text(textwrap.dedent(content))
    return p


def _admin_profile_xml(perms: list[str], field_perms: list[tuple[str, bool, bool]] = None) -> str:
    perm_blocks = "\n".join(
        f"    <userPermissions>\n"
        f"        <enabled>true</enabled>\n"
        f"        <name>{p}</name>\n"
        f"    </userPermissions>"
        for p in perms
    )
    fp_blocks = ""
    if field_perms:
        fp_blocks = "\n".join(
            f"    <fieldPermissions>\n"
            f"        <editable>{'true' if editable else 'false'}</editable>\n"
            f"        <field>{field}</field>\n"
            f"        <readable>{'true' if readable else 'false'}</readable>\n"
            f"    </fieldPermissions>"
            for field, readable, editable in field_perms
        )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Profile xmlns="{SF_NS}">
{perm_blocks}
{fp_blocks}
</Profile>"""


def _security_settings_xml(
    min_len: int = 10,
    complexity: str = "StrictAlphaNumericSpecialCharacters",
    expiry: str = "ThreeMonths",
    obscure: str = "true",
    session_timeout: str = "TwoHours",
    lock_on_timeout: str = "true",
) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<SecuritySettings xmlns="{SF_NS}">
    <passwordPolicies>
        <minPasswordLength>{min_len}</minPasswordLength>
        <complexity>{complexity}</complexity>
        <passwordExpiration>{expiry}</passwordExpiration>
        <obscureSecretAnswer>{obscure}</obscureSecretAnswer>
    </passwordPolicies>
    <sessionSettings>
        <sessionTimeout>{session_timeout}</sessionTimeout>
        <lockSessionOnTimeout>{lock_on_timeout}</lockSessionOnTimeout>
    </sessionSettings>
</SecuritySettings>"""


# ── Finding dataclass ─────────────────────────────────────────────────────────

class TestFinding:
    def test_valid_severity(self):
        for sev in _VALID_SEVERITIES:
            f = Finding(category="x", severity=sev, title="t", description="d")
            assert f.severity == sev

    def test_invalid_severity_raises(self):
        with pytest.raises(ValueError, match="Invalid severity"):
            Finding(category="x", severity="critcal", title="t", description="d")

    def test_as_dict_roundtrip(self):
        f = Finding(
            category="user_permissions",
            severity="high",
            title="Test",
            description="Desc",
            remediation="Fix it",
            details=["detail1"],
        )
        d = f.as_dict()
        assert d["severity"] == "high"
        assert d["details"] == ["detail1"]


# ── BaseChecker helpers ───────────────────────────────────────────────────────

class TestBaseCheckerHelpers:
    def test_metadata_files_dedup(self, tmp_path):
        """Files present in two candidate dirs should only appear once."""
        # Create profile in the flat layout
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "Admin.profile-meta.xml").write_text("<Profile/>")

        # Symlink a second candidate to the same directory
        link_dir = tmp_path / "force-app" / "main" / "default" / "profiles"
        link_dir.mkdir(parents=True)
        (link_dir / "Admin.profile-meta.xml").symlink_to(
            profiles_dir / "Admin.profile-meta.xml"
        )

        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        files = checker._metadata_files("profiles", ".profile-meta.xml")
        # resolved paths must be unique
        resolved = [f.resolve() for f in files]
        assert len(resolved) == len(set(resolved)), "Duplicate metadata files returned"

    def test_safe_sf_id_valid(self, tmp_path):
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        assert checker._safe_sf_id("001000000000001AAA") == "001000000000001AAA"
        assert checker._safe_sf_id("001000000000001") == "001000000000001"

    def test_safe_sf_id_invalid(self, tmp_path):
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        with pytest.raises(ValueError):
            checker._safe_sf_id("'; DROP TABLE users; --")

    def test_safe_sf_id_none(self, tmp_path):
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        with pytest.raises(ValueError):
            checker._safe_sf_id(None)


# ── UserPermissionsChecker ────────────────────────────────────────────────────

class TestUserPermissionsChecker:
    def test_critical_perm_detected(self, tmp_path):
        _write_xml(
            tmp_path, "profiles", "Admin.profile-meta.xml",
            _admin_profile_xml(["ModifyAllData"]),
        )
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any(f.severity == "critical" for f in findings)
        assert any("Modify All Data" in str(f.details) for f in findings)

    def test_multiple_perms_worst_severity(self, tmp_path):
        _write_xml(
            tmp_path, "profiles", "Admin.profile-meta.xml",
            _admin_profile_xml(["ViewAllData", "ApiEnabled"]),
        )
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        findings = checker.run()
        # ViewAllData is high, ApiEnabled is low — worst should be high
        assert any(f.severity == "high" for f in findings)

    def test_no_dangerous_perms_no_finding(self, tmp_path):
        _write_xml(
            tmp_path, "profiles", "ReadOnly.profile-meta.xml",
            _admin_profile_xml([]),
        )
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert findings == []

    def test_permission_set_xml_detected(self, tmp_path):
        _write_xml(
            tmp_path, "permissionsets", "MySet.permissionset-meta.xml",
            _admin_profile_xml(["ManageUsers"]),
        )
        checker = UserPermissionsChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any("Permission Set" in f.title for f in findings)


# ── SharingChecker ────────────────────────────────────────────────────────────

class TestSharingChecker:
    def test_all_internal_users_sharing_rule(self, tmp_path):
        _write_xml(
            tmp_path, "sharingRules", "Account.sharingRules-meta.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<SharingRules xmlns="{SF_NS}">
    <sharingCriteriaRules>
        <sharedTo>
            <allInternalUsers>true</allInternalUsers>
        </sharedTo>
    </sharingCriteriaRules>
</SharingRules>""",
        )
        checker = SharingChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any("all internal users" in f.title for f in findings)

    def test_no_broad_sharing_no_finding(self, tmp_path):
        _write_xml(
            tmp_path, "sharingRules", "Account.sharingRules-meta.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<SharingRules xmlns="{SF_NS}">
    <sharingCriteriaRules>
        <sharedTo>
            <role>SalesRep</role>
        </sharedTo>
    </sharingCriteriaRules>
</SharingRules>""",
        )
        checker = SharingChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert findings == []


# ── ConnectedAppsChecker ──────────────────────────────────────────────────────

class TestConnectedAppsChecker:
    def test_full_scope_is_critical(self, tmp_path):
        _write_xml(
            tmp_path, "connectedApps", "MyApp.connectedApp-meta.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<ConnectedApp xmlns="{SF_NS}">
    <oauthConfig>
        <scopes>Full</scopes>
        <scopes>RefreshToken</scopes>
    </oauthConfig>
    <permittedUsers>AllUsers</permittedUsers>
</ConnectedApp>""",
        )
        checker = ConnectedAppsChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any(f.severity == "critical" for f in findings)
        assert any("Full" in str(f.details) for f in findings)

    def test_no_issues_no_finding(self, tmp_path):
        _write_xml(
            tmp_path, "connectedApps", "Safe.connectedApp-meta.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<ConnectedApp xmlns="{SF_NS}">
    <oauthConfig>
        <scopes>BasicProfile</scopes>
        <ipRanges>10.0.0.0/8</ipRanges>
    </oauthConfig>
    <permittedUsers>AdminApprovedUsers</permittedUsers>
</ConnectedApp>""",
        )
        checker = ConnectedAppsChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert findings == []


# ── FieldSecurityChecker ──────────────────────────────────────────────────────

class TestFieldSecurityChecker:
    def test_sensitive_field_many_profiles_flagged(self, tmp_path):
        for name in ("Admin", "Sales", "Support", "Marketing", "Finance", "Exec"):
            _write_xml(
                tmp_path, "profiles", f"{name}.profile-meta.xml",
                _admin_profile_xml(
                    [],
                    field_perms=[("Contact.SSN__c", True, False)],
                ),
            )
        checker = FieldSecurityChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any("SSN" in f.title for f in findings)
        sev = next(f.severity for f in findings if "SSN" in f.title)
        assert sev == "high"  # 6 profiles > threshold of 5

    def test_non_sensitive_field_not_flagged(self, tmp_path):
        _write_xml(
            tmp_path, "profiles", "Admin.profile-meta.xml",
            _admin_profile_xml(
                [],
                field_perms=[("Contact.FirstName", True, True)],
            ),
        )
        checker = FieldSecurityChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert findings == []


# ── PasswordSessionChecker ────────────────────────────────────────────────────

class TestPasswordSessionChecker:
    def test_weak_policy_flagged(self, tmp_path):
        _write_xml(
            tmp_path, "settings", "Security.settings-meta.xml",
            _security_settings_xml(
                min_len=6,
                complexity="AlphaNumeric",
                expiry="Never",
                obscure="false",
            ),
        )
        checker = PasswordSessionChecker(metadata_dir=tmp_path)
        findings = checker.run()
        pw_finding = next(
            (f for f in findings if "password policy" in f.title.lower()), None
        )
        assert pw_finding is not None
        assert pw_finding.severity == "high"
        assert any("length" in d for d in pw_finding.details)
        assert any("complexity" in d.lower() for d in pw_finding.details)
        assert any("expire" in d.lower() for d in pw_finding.details)

    def test_strong_policy_no_finding(self, tmp_path):
        _write_xml(
            tmp_path, "settings", "Security.settings-meta.xml",
            _security_settings_xml(),  # all defaults are secure
        )
        checker = PasswordSessionChecker(metadata_dir=tmp_path)
        findings = checker.run()
        pw_findings = [f for f in findings if "password policy" in f.title.lower()]
        assert pw_findings == []

    def test_long_session_timeout_flagged(self, tmp_path):
        _write_xml(
            tmp_path, "settings", "Security.settings-meta.xml",
            _security_settings_xml(session_timeout="TwentyFourHours"),
        )
        checker = PasswordSessionChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any("TwentyFourHours" in f.title for f in findings)

    def test_missing_security_settings_is_info(self, tmp_path):
        # Empty metadata dir — no Security.settings file
        checker = PasswordSessionChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any(f.severity == "info" for f in findings)

    def test_session_lock_flagged(self, tmp_path):
        _write_xml(
            tmp_path, "settings", "Security.settings-meta.xml",
            _security_settings_xml(lock_on_timeout="false"),
        )
        checker = PasswordSessionChecker(metadata_dir=tmp_path)
        findings = checker.run()
        assert any("locked" in f.title.lower() for f in findings)


# ── ApiLoginChecker ───────────────────────────────────────────────────────────

class TestApiLoginChecker:
    def test_no_org_produces_info_finding(self):
        checker = ApiLoginChecker()
        findings = checker.run()
        assert len(findings) == 1
        assert findings[0].severity == "info"
        assert "live org" in findings[0].title.lower()


# ── Auto-discovery ────────────────────────────────────────────────────────────

class TestDiscover:
    def test_all_six_categories_found(self):
        metas = discover()
        keys = {m.category_key for m in metas}
        expected = {
            "user_permissions", "sharing", "connected_apps",
            "field_security", "api_login", "password_session",
        }
        assert keys == expected

    def test_sorted_by_order(self):
        metas = discover()
        orders = [m.order for m in metas]
        assert orders == sorted(orders)

    def test_no_duplicate_category_keys(self):
        metas = discover()
        keys = [m.category_key for m in metas]
        assert len(keys) == len(set(keys))


# ── Categories validation (cli.run) ──────────────────────────────────────────

class TestCategoriesValidation:
    def test_unknown_category_exits(self, tmp_path):
        from sf_audit.cli import run as cli_run
        with pytest.raises(SystemExit):
            cli_run(
                metadata_dir=tmp_path,
                output_path=tmp_path / "out.html",
                categories=["user_permisions"],  # typo
            )

    def test_known_category_runs(self, tmp_path):
        from sf_audit.cli import run as cli_run
        findings = cli_run(
            metadata_dir=tmp_path,
            output_path=tmp_path / "out.html",
            categories=["password_session"],
        )
        # No security file in empty dir → info finding
        assert any(f.category == "password_session" for f in findings)
        assert (tmp_path / "out.html").exists()
