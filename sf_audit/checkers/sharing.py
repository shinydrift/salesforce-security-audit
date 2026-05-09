"""Audit checker: Sharing Rules & Org-Wide Defaults."""

from __future__ import annotations

from pathlib import Path

from sf_audit.base import BaseChecker, Finding


class SharingChecker(BaseChecker):
    """Checks org-wide sharing defaults and sharing rules for over-broad access."""

    category_key = "sharing"
    category_name = "Sharing Rules & Org-Wide Defaults"
    category_emoji = "&#128279;"
    order = 2

    def run(self) -> list[Finding]:
        if self.org_alias:
            self._check_online()
        if self.metadata_dir:
            self._check_xml()
        return self.findings

    # ── Live org checks ───────────────────────────────────────────────────────

    def _check_online(self) -> None:
        entities = self._sf_query(
            "SELECT DeveloperName, SharingModel, ExternalSharingModel "
            "FROM EntityDefinition WHERE IsCustomizable=true "
            "AND SharingModel != 'Private' LIMIT 300",
            tooling=True,
        )

        ext_rw = [e for e in entities if e.get("ExternalSharingModel") == "ReadWrite"]
        if ext_rw:
            self._add(
                category=self.category_key,
                severity="critical",
                title=f"{len(ext_rw)} object(s) have Public Read/Write external sharing",
                description=(
                    "External sharing set to ReadWrite exposes records to guest/community users "
                    "who are unauthenticated or from external portals."
                ),
                remediation=(
                    "Set external OWD to Private unless guest access is explicitly required. "
                    "Review all guest user profiles."
                ),
                details=[e.get("DeveloperName", "?") for e in ext_rw[:30]],
            )

        rw = [e for e in entities if e.get("SharingModel") == "ReadWrite"]
        if rw:
            self._add(
                category=self.category_key,
                severity="high",
                title=f"{len(rw)} object(s) have Public Read/Write internal OWD",
                description=(
                    "Public Read/Write OWD means any internal user can view and edit every "
                    "record without an explicit sharing grant."
                ),
                remediation=(
                    "Set OWD to Private for sensitive objects. Use sharing rules, role hierarchy, "
                    "or manual sharing to grant required access."
                ),
                details=[e.get("DeveloperName", "?") for e in rw[:30]],
            )

        ro = [
            e for e in entities
            if e.get("SharingModel") in ("Read", "ControlledByParent")
        ]
        if ro:
            self._add(
                category=self.category_key,
                severity="medium",
                title=f"{len(ro)} object(s) have Public Read or Controlled by Parent OWD",
                description=(
                    "Non-private OWD exposes records to all internal users by default. "
                    "Review whether this is intentional for each object."
                ),
                remediation=(
                    "Evaluate each object's sensitivity. Tighten OWD to Private where possible "
                    "and control visibility through sharing rules."
                ),
                details=[f"{e.get('DeveloperName')}: {e.get('SharingModel')}" for e in ro[:30]],
            )

    # ── Metadata XML checks ───────────────────────────────────────────────────

    def _check_xml(self) -> None:
        for path in self._metadata_files("sharingRules", ".sharingRules-meta.xml"):
            root = self._parse_xml(path)
            if root is None:
                continue
            ns = self._ns(root)
            obj = path.name.split(".")[0]

            for rule in root.findall(f".//{self._tag(ns, 'sharingCriteriaRules')}"):
                shared_to = rule.find(self._tag(ns, "sharedTo"))
                if shared_to is None:
                    continue
                all_int = shared_to.find(self._tag(ns, "allInternalUsers"))
                if all_int is not None and all_int.text == "true":
                    self._add(
                        category=self.category_key,
                        severity="medium",
                        title=f"Sharing rule on '{obj}' grants access to all internal users",
                        description=(
                            "Sharing rules that grant access to all internal users may expose "
                            "sensitive records too broadly."
                        ),
                        remediation=(
                            "Replace broad sharing rules with role-based or criteria-based rules "
                            "scoped to specific groups or roles."
                        ),
                    )


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse, json

    ap = argparse.ArgumentParser(description=SharingChecker.category_name)
    ap.add_argument("--org", "-o")
    ap.add_argument("--metadata-dir", "-m")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    checker = SharingChecker(
        org_alias=args.org,
        metadata_dir=Path(args.metadata_dir) if args.metadata_dir else None,
    )
    findings = checker.run()

    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():8s}] {f.title}")
