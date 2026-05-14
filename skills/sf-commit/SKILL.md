---
name: sf-commit
description: Commit tracked Salesforce org changes to a GitHub repo with a browser-based component picker. Generates a feature branch (feature/<uuid>), retrieves selected components via sf CLI, commits and pushes, creates a GitHub PR, and writes a change-log/<uuid>/change.yml tracking file. Use when the user wants to sync Salesforce org changes to git, commit Salesforce metadata, create a PR from org changes, or says "sf commit", "commit from org", "push org changes".
---

# sf-commit

Retrieve and commit Salesforce org changes to GitHub with a browser-based component picker.
Multi-session safe: each run uses an isolated UUID, temp dir, and dynamically assigned port.

## Prerequisites

- `sf` CLI v2 authenticated to at least one org
- `gh` CLI authenticated to GitHub
- Python 3 in PATH
- Git repo initialised at the project root

## Step-by-step workflow

### 1 — Org selection

```bash
sf org list
```

Show output to user. Ask: *"Which org alias should be the target?"*
Store confirmed alias as `TARGET_ORG`.

### 2 — Preview tracked changes

```bash
sf project retrieve preview --target-org $TARGET_ORG --json
```

Parse `result.toRetrieve[]` — each item: `{ fullName, type, path }`.
Stop here if the list is empty (tell the user nothing to retrieve).

### 3 — Generate session UUID

```python
import uuid
RUN_ID = str(uuid.uuid4())
```

This UUID is used for: the feature branch, temp dir, change-log folder. Use the same value throughout.

Write components to the session temp dir:

```python
import json, pathlib
session_dir = pathlib.Path(f".sf-commit-tmp/{RUN_ID}")
session_dir.mkdir(parents=True, exist_ok=True)
with open(session_dir / "components.json", "w") as f:
    json.dump(components, f)
```

### 4 — Launch picker server (background) + Monitor hook

Start the server as a background process:

```bash
python3 ~/.claude/skills/sf-commit/scripts/picker_server.py $RUN_ID .sf-commit-tmp/$RUN_ID/components.json
```

Run this with `run_in_background=True`. The server:
- Picks a free port automatically (no conflicts between sessions)
- Prints `PICKER_READY:<port>` to stdout when ready
- Opens the browser automatically
- Prints `SELECTIONS_READY:<uuid>` to stdout after the user submits
- Shuts itself down

Use the **Monitor** tool on the background process, watching for a line that starts with `SELECTIONS_READY:` — it fires the moment the user clicks "Commit Selected". Also watch for `PICKER_TIMEOUT:` which means the user closed the browser without submitting (clean up and stop). Verify the UUID in the sentinel matches `$RUN_ID` if running multiple sessions.

### 5 — Read selections

```python
import json
with open(f".sf-commit-tmp/{RUN_ID}/selections.json") as f:
    selected = json.load(f)
```

Stop if `selected` is empty (tell the user nothing was selected).

### 6 — Record base branch and create feature branch

```bash
BASE_BRANCH=$(git rev-parse --abbrev-ref HEAD)
git checkout -b feature/$RUN_ID
```

### 7 — Retrieve selected components

Build `--metadata Type:Name` flags from `selected`:

```bash
sf project retrieve start --target-org $TARGET_ORG \
  --metadata ApexClass:MyClass \
  --metadata LightningComponentBundle:myLWC \
  ...
```

### 8 — Write change-log entry

Create `change-log/<uuid>/change.yml`:

```yaml
branch: feature/<uuid>
source_branch: <base_branch>
components:
  - type: ApexClass
    name: MyClass
  - type: LightningComponentBundle
    name: myLWC
```

### 9 — Ensure .sf-commit-tmp is gitignored

Append `.sf-commit-tmp/` to `.gitignore` if not already present.

### 10 — Commit and push

Stage only the retrieved component files and the change-log entry — not the entire working tree, which may have unrelated uncommitted changes:

```bash
git add force-app/ change-log/$RUN_ID/
git commit -m "feat: retrieve Salesforce components [$RUN_ID]"
git push -u origin feature/$RUN_ID
```

Note: if the project uses a non-standard source directory (not `force-app/`), check `sfdx-project.json` → `packageDirectories[].path` and stage that path instead.

### 11 — Create GitHub PR

```bash
gh pr create \
  --title "feat: Salesforce component sync [$RUN_ID]" \
  --base $BASE_BRANCH \
  --body "$(printf '## Components\n\n```yaml\n'; cat change-log/$RUN_ID/change.yml; printf '\n```')"
```

Report the PR URL to the user.

### 12 — Clean up

```bash
rm -rf .sf-commit-tmp/$RUN_ID
```

## Multi-session notes

- Each session gets its own `RUN_ID` (UUID), so temp dirs, branches, and change-log entries never collide
- The picker server binds to a random free port — multiple sessions can run concurrently
- Monitor watches for `SELECTIONS_READY:<uuid>` — verify the UUID matches the current session if running concurrent sessions

## Error handling

| Situation | Action |
|---|---|
| `sf project retrieve preview` returns empty list | Tell user, stop |
| User submits empty selection in browser | Tell user, stop |
| `sf project retrieve start` fails | Show error, stop (do not push) |
| Monitor fires `PICKER_TIMEOUT` (user closed browser, 10 min idle) | Tell user, `rm -rf .sf-commit-tmp/$RUN_ID`, stop |
| `sfdx-project.json` has non-standard source dir | Read `packageDirectories[].path` and stage that path |
