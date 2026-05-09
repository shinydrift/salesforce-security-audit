"""HTML report generator for Salesforce security audit findings."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from sf_audit.base import Finding, SEVERITY_ORDER

if TYPE_CHECKING:
    from sf_audit.checkers import CheckerMeta

# ── Inline styles & JS (no external dependencies) ────────────────────────────

_CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
       background: #f0f4f8; color: #2d3748; }
.header { background: linear-gradient(135deg, #1a56db 0%, #0e3fbf 100%);
          color: white; padding: 32px 40px; }
.header h1 { font-size: 26px; font-weight: 800; letter-spacing: -0.5px; }
.header .meta { margin-top: 8px; opacity: .85; font-size: 13px; }
.container { max-width: 1100px; margin: 0 auto; padding: 32px 20px; }
.scorecard { display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px;
             margin-bottom: 36px; }
.score-card { background: white; border-radius: 12px; padding: 18px;
              text-align: center; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
.score-card .count { font-size: 40px; font-weight: 800; line-height: 1; }
.score-card .label { font-size: 11px; font-weight: 700; margin-top: 6px;
                     text-transform: uppercase; letter-spacing: .8px; opacity: .7; }
.c-critical .count { color: #c62828; } .c-high .count { color: #e65100; }
.c-medium   .count { color: #f57f17; } .c-low  .count { color: #1565c0; }
.c-info     .count { color: #37474f; }
.nav { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 28px; }
.nav-btn { padding: 7px 16px; border: 1.5px solid #cbd5e0; border-radius: 20px;
           background: white; cursor: pointer; font-size: 13px; font-weight: 600;
           color: #4a5568; transition: all .15s; }
.nav-btn:hover, .nav-btn.active { background: #1a56db; color: white; border-color: #1a56db; }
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
         text-transform: uppercase; white-space: nowrap; color: white;
         flex-shrink: 0; margin-top: 2px; letter-spacing: .5px; }
.b-critical { background: #c62828; } .b-high { background: #e65100; }
.b-medium   { background: #f57f17; } .b-low  { background: #1565c0; }
.b-info     { background: #37474f; }
.finding-title { font-weight: 600; font-size: 14px; flex: 1; line-height: 1.4; }
.chevron { font-size: 14px; color: #a0aec0; flex-shrink: 0; transition: transform .2s; }
.finding-body { display: none; padding: 0 15px 14px; border-top: 1px solid #e2e8f0; }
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

_JS = """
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
  document.querySelectorAll('.nav-btn').forEach(function(b){ b.classList.remove('active'); });
  btn.classList.add('active');
  document.querySelectorAll('.finding').forEach(function(f){
    f.style.display = (sev === 'all' || f.dataset.sev === sev) ? '' : 'none';
  });
}
"""

# ── Public API ────────────────────────────────────────────────────────────────

def generate(
    findings: list[Finding],
    checker_metas: list["CheckerMeta"],
    org_info: dict,
    output_path: Path,
) -> None:
    """Write a self-contained HTML report to *output_path*."""
    counts = {s: 0 for s in ["critical", "high", "medium", "low", "info"]}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    org_name = html.escape(org_info.get("Name", "Salesforce Org"))

    cats_html = _build_categories(findings, checker_metas)
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Salesforce Security Audit — {org_name}</title>
<style>{_CSS}</style>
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
  {_scorecard(counts, len(findings))}
  {_nav(counts, len(findings))}
  {cats_html}
</div>
<script>{_JS}</script>
</body>
</html>"""

    output_path.write_text(body, encoding="utf-8")


# ── Internal helpers ──────────────────────────────────────────────────────────

def _scorecard(counts: dict, total: int) -> str:
    cards = "".join(
        f'<div class="score-card c-{s}">'
        f'<div class="count">{counts[s]}</div>'
        f'<div class="label">{s.capitalize()}</div>'
        f'</div>'
        for s in ["critical", "high", "medium", "low", "info"]
    )
    return f'<div class="scorecard">{cards}</div>'


def _nav(counts: dict, total: int) -> str:
    btns = [f'<button class="nav-btn active" onclick="filter(\'all\',this)">All ({total})</button>']
    icons = {"critical": "&#x1F534;", "high": "&#x1F7E0;", "medium": "&#x1F7E1;",
             "low": "&#x1F535;", "info": "&#x26AA;"}
    for s in ["critical", "high", "medium", "low", "info"]:
        btns.append(
            f'<button class="nav-btn" onclick="filter(\'{s}\',this)">'
            f'{icons[s]} {s.capitalize()} ({counts[s]})</button>'
        )
    return f'<div class="nav">{"".join(btns)}</div>'


def _build_categories(
    findings: list[Finding],
    checker_metas: list["CheckerMeta"],
) -> str:
    sections = []
    for meta in checker_metas:
        cat_findings = sorted(
            [f for f in findings if f.category == meta.category_key],
            key=lambda f: SEVERITY_ORDER.get(f.severity, 99),
        )
        body = (
            "\n".join(_finding_html(f) for f in cat_findings)
            if cat_findings
            else '<div class="empty">&#x2705; No issues found in this category.</div>'
        )
        sections.append(
            f'<div class="cat-section">'
            f'  <div class="cat-header" onclick="toggleCat(this)">'
            f'    <h2>{meta.category_emoji} {html.escape(meta.category_name)}</h2>'
            f'    <div style="display:flex;align-items:center;gap:14px;">'
            f'      <span class="cat-count">{len(cat_findings)} finding(s)</span>'
            f'      <span class="chevron">&#9660;</span>'
            f'    </div>'
            f'  </div>'
            f'  <div class="cat-body">{body}</div>'
            f'</div>'
        )
    return "\n".join(sections)


def _finding_html(f: Finding) -> str:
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
        f'    <span class="badge b-{f.severity}">{f.severity}</span>'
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
