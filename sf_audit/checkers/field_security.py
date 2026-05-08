"""Audit checker: Field-Level Security."""

from __future__ import annotations

from pathlib import Path

from sf_audit.base import BaseChecker, Finding, SENSITIVE_FIELD_KEYWORDS


class FieldSecurityChecker(BaseChecker):
    """Checks field-level security for fields with sensitive names."""

    category_key = "field_security"
    category_name = "Field-Level Security"
    category_emoji = "&#128274;"
    order = 4

    def run(self) -> list[Finding]:
        if self.org_alias:
            self._check_online()
        if self.metadata_dir:
            self._check_xml()
        return self.findings

    # ── Live org checks ───────────────────────────────────────────────────────

    def _check_online(self) -> None:
        # Build LIKE clauses for first 8 keywords to keep query length manageable
        clauses = " OR ".join(
            f"Field LIKE '%{k}%'" for k in SENSITIVE_FIELD_KEYWORDS[:8]
        )
        perms = self._sf_query(
            f"SELECT Field, SobjectType, PermissionsRead, PermissionsEdit, "
            f"Parent.Name FROM FieldPermissions "
            f"WHERE ({clauses}) AND PermissionsRead=true LIMIT 1000",
            tooling=True,
        )

        # Group by object.field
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
            self._add(
                category=self.category_key,
                severity="high" if count > 5 else "medium",
                title=f"Sensitive field '{field_key}' readable by {count} profiles/permission sets",
                description=(
                    "This field name suggests it contains sensitive data but is accessible "
                    "to many profiles or permission sets."
                ),
                remediation=(
                    "Audit field-level security for this field. Restrict read access to only "
                    "those roles that genuinely require it. Consider Salesforce Shield "
                    "Field Audit Trail for sensitive fields."
                ),
                details=[f"Readable by: {', '.join(access['readable'][:15])}"]
                        + ([f"Editable by: {', '.join(access['editable'][:15])}"]
                           if access["editable"] else []),
            )

    # ── Metadata XML checks ───────────────────────────────────────────────────

    def _check_xml(self) -> None:
        paths = (
            self._metadata_files("profiles", ".profile-meta.xml")
            + self._metadata_files("permissionsets", ".permissionset-meta.xml")
        )
        # field_name -> [(profile_label, readable, editable)]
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
                category=self.category_key,
                severity="high" if count > 5 else "medium",
                title=f"Sensitive field '{fname}' accessible by {count} profiles/permission sets",
                description=(
                    "This field name suggests sensitive data and is readable by many profiles."
                ),
                remediation=(
                    "Restrict field-level security to only the profiles and permission sets "
                    "that require access."
                ),
                details=[f"Readable by: {', '.join(n for n, r, e in access_list[:15])}"]
                        + ([f"Editable by: {', '.join(editable[:15])}"] if editable else []),
            )


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse, json

    ap = argparse.ArgumentParser(description=FieldSecurityChecker.category_name)
    ap.add_argument("--org", "-o")
    ap.add_argument("--metadata-dir", "-m")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    checker = FieldSecurityChecker(
        org_alias=args.org,
        metadata_dir=Path(args.metadata_dir) if args.metadata_dir else None,
    )
    findings = checker.run()

    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():8s}] {f.title}")
