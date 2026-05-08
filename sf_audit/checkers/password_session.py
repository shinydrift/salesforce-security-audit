"""Audit checker: Password & Session Policies."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from sf_audit.base import BaseChecker, Finding


class PasswordSessionChecker(BaseChecker):
    """Checks password complexity, expiry, and session timeout settings."""

    category_key = "password_session"
    category_name = "Password & Session Policies"
    category_emoji = "&#128273;"
    order = 6

    def run(self) -> list[Finding]:
        if self.org_alias:
            self._check_online()
        if self.metadata_dir:
            self._check_xml()
        return self.findings

    # ── Live org checks ───────────────────────────────────────────────────────

    def _check_online(self) -> None:
        # Check profiles for IP range restrictions
        profiles = self._sf_query(
            "SELECT Id, Name, LoginIpRanges FROM Profile LIMIT 200",
            tooling=True,
        )
        without_ip = [p for p in profiles if not p.get("LoginIpRanges")]
        if profiles and len(without_ip) / len(profiles) > 0.7:
            self._add(
                category=self.category_key,
                severity="medium",
                title=f"{len(without_ip)}/{len(profiles)} profiles have no IP login restrictions",
                description=(
                    "Profiles without trusted IP ranges allow logins from any location, "
                    "increasing risk from compromised credentials."
                ),
                remediation=(
                    "Configure trusted IP ranges on sensitive profiles or set org-wide "
                    "trusted IP ranges in Setup → Network Access."
                ),
                details=[p.get("Name", "?") for p in without_ip[:20]],
            )

        self._add(
            category=self.category_key,
            severity="info",
            title="Verify password and session policies manually in Setup",
            description=(
                "Full password and session policy details require SecuritySettings metadata "
                "or manual review in Setup → Security → Password Policies."
            ),
            remediation=(
                "Recommended: min length ≥10, upper+lower+number+symbol complexity, "
                "expiry ≤90 days, session timeout ≤4 hours, MFA enforced org-wide."
            ),
        )

    # ── Metadata XML checks ───────────────────────────────────────────────────

    def _check_xml(self) -> None:
        settings_files = self._metadata_files("settings", ".settings-meta.xml")
        sec_file = next((f for f in settings_files if "Security" in f.name), None)

        if sec_file is None:
            self._add(
                category=self.category_key,
                severity="info",
                title="Security.settings-meta.xml not found in metadata directory",
                description="Could not locate the SecuritySettings metadata file for analysis.",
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

        self._check_password_policy(root, ns)
        self._check_session_settings(root, ns)

    def _check_password_policy(self, root: ET.Element, ns: str) -> None:
        pw = root.find(f".//{self._tag(ns, 'passwordPolicies')}")
        if pw is None:
            return

        issues: list[str] = []

        min_len_el = pw.find(self._tag(ns, "minPasswordLength"))
        if min_len_el is not None and min_len_el.text:
            try:
                min_len = int(min_len_el.text)
                if min_len < 10:
                    issues.append(f"Minimum password length is {min_len} chars (recommended: ≥10)")
            except ValueError:
                pass

        complexity_el = pw.find(self._tag(ns, "complexity"))
        if complexity_el is not None and complexity_el.text in ("NoRestriction", "AlphaNumeric"):
            issues.append(f"Password complexity too weak: '{complexity_el.text}'")

        expiry_el = pw.find(self._tag(ns, "passwordExpiration"))
        if expiry_el is not None and expiry_el.text == "Never":
            issues.append("Passwords never expire")

        max_age_el = pw.find(self._tag(ns, "maxPasswordAge"))
        if max_age_el is not None and max_age_el.text:
            try:
                age = int(max_age_el.text)
                if age > 90:
                    issues.append(f"Password max age is {age} days (recommended: ≤90)")
            except ValueError:
                pass

        obscure_el = pw.find(self._tag(ns, "obscureSecretAnswer"))
        if obscure_el is not None and obscure_el.text != "true":
            issues.append("Security question answers are not masked")

        if issues:
            self._add(
                category=self.category_key,
                severity="high" if len(issues) >= 2 else "medium",
                title="Org password policy does not meet security best practices",
                description="The configured password policy has one or more weaknesses.",
                remediation=(
                    "Set: min length ≥10, complexity = StrictAlphaNumericSpecialCharacters, "
                    "expiry = 90 days, obscure secret answers = true."
                ),
                details=issues,
            )

    def _check_session_settings(self, root: ET.Element, ns: str) -> None:
        sess = root.find(f".//{self._tag(ns, 'sessionSettings')}")
        if sess is None:
            return

        timeout_el = sess.find(self._tag(ns, "sessionTimeout"))
        if timeout_el is not None and timeout_el.text in {"TwelveHours", "TwentyFourHours"}:
            self._add(
                category=self.category_key,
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

        lock_el = sess.find(self._tag(ns, "lockSessionOnTimeout"))
        if lock_el is not None and lock_el.text != "true":
            self._add(
                category=self.category_key,
                severity="low",
                title="Sessions are not locked on timeout",
                description=(
                    "When sessions expire without being locked, tokens may remain "
                    "exploitable within their validity window."
                ),
                remediation=(
                    "Enable 'Lock sessions to the IP address from which they originated' "
                    "in Setup → Session Settings."
                ),
            )


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse, json

    ap = argparse.ArgumentParser(description=PasswordSessionChecker.category_name)
    ap.add_argument("--org", "-o")
    ap.add_argument("--metadata-dir", "-m")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    checker = PasswordSessionChecker(
        org_alias=args.org,
        metadata_dir=Path(args.metadata_dir) if args.metadata_dir else None,
    )
    findings = checker.run()

    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():8s}] {f.title}")
