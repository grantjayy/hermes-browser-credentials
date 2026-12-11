# Browser credentials reference

## Browser and origin checks

The plugin connects to the browser Hermes already uses. An explicit plugin endpoint overrides the default. It must still match the native browser endpoint.

A conflicting `BROWSER_CDP_URL` profile override stops the fill before the plugin connects or opens KeePass. The same applies to `BU_CDP_WS` and `BU_CDP_URL` with the Browser Use backend. HTTP discovery rejects redirects, malformed responses, and WebSocket endpoints on another host or port.

`browser_fill_login` takes `entry_url` for the expected live origin. If the caller supplies `target_id`, the plugin requires that page. Otherwise, exactly one page must match the origin and login controls. The plugin refuses an ambiguous match.

An entry can match its main URL and any extra KeePassXC URL fields (`KP2A_URL`, `KP2A_URL_1`, and so on). The plugin ignores entries in the Recycle Bin. Origins match exactly after normalization, not by domain suffix or URL path.

To allow a separate identity provider, add a mapping under `allowed_login_origins` in the plugin settings. For example:

```yaml
allowed_login_origins:
  https://accounts.example.invalid: [https://login.example.invalid]
```

The caller supplies `credential_url`, `entry_title`, and `entry_username` to select the saved entry. Those arguments do not grant permission to fill on another origin. Mappings allow exact origins only and never select a different browser or page.

The plugin validates the live document again before filling. It accepts optional `username_selector` and `password_selector` arguments to select controls. Without `username_selector`, it prefers username or email controls in the password's form, then a single text control. It refuses ambiguous controls and supports password-only pages.

A `submit_selector` requests submission. The plugin checks the selected control and form destination against the live origin. It cannot validate redirects after submission. Check the resulting page to confirm the login.

The page ID selects a tab. It does not protect against another process that can control Chrome. Page scripts can read inputs on the live origin. Run Chrome with a dedicated profile and do not expose its debugging port to other machines.

## KeePass writes

`browser_create_login` requires `entry_title`, `entry_username`, and `entry_url`. The password length defaults to 24 characters and accepts 16 to 32. Optional arguments include `group_path`, `notes`, and `tags`.

The plugin locks the database across processes and replaces it atomically on save. It preserves unrelated entries. An existing entry is not replaced unless `update_existing` is true.

Both tools require a database path and a master password. If either is missing, the tool reports a failure without revealing passwords or stopping the Hermes turn.

## Test setup

Use [Hermes Agent Oren](https://github.com/grantjayy/hermes-agent-oren) at `b4035a9d9363c0bce51d123ded8b8aa6bb75ce4f` as the test host. This revision supplies the host fixtures and dependency lock. The browser integration suite is marked macOS only. The tests use a disposable vault and a loopback browser fixture, not a live Chrome session.

Use a disposable host checkout and a new scratch directory outside the Hermes profile. Set `HOST`, `PLUGIN`, and `WORK` to their absolute directory paths. Set `TOOLS` to the Hermes tool store directory containing `facts.json`. The setup reads that store and copies Python and uv into scratch.

```bash
mkdir -p "$WORK/home/tools" "$WORK/userhome" "$WORK/tmp" "$WORK/uv-cache"
PM_PY=$(python3 - "$TOOLS" "$WORK/home/tools" <<'PY'
import json
from pathlib import Path
import shutil
import sys

source, target = map(Path, sys.argv[1:])
facts = json.loads((source / "facts.json").read_text())
packages = {name: facts["packages"][name] for name in ("python", "uv")}
for package in packages.values():
    entry = package["entry"]
    shutil.copytree(source / entry, target / entry, symlinks=True)
(target / "facts.json").write_text(json.dumps({"schema": facts["schema"], "packages": packages}))
print(target / packages["python"]["entry"] / "bin" / "python3")
PY
)
cd "$HOST"
pm_build() {
  env -i HOME="$WORK/userhome" PATH=/usr/bin:/bin HERMES_HOME="$WORK/home" \
    HERMES_RUNTIME_DIR="$WORK/home/tools" TMPDIR="$WORK/tmp" \
    "$PM_PY" -B -m pm.build_env "$@"
}
pm_build --source "$HOST" --export-requirements "$WORK/host-export.txt" \
  --extra all --cache "$WORK/uv-cache"
cat "$WORK/host-export.txt" "$PLUGIN/requirements.txt" "$PLUGIN/tests/requirements-test.txt" \
  > "$WORK/requirements.txt"
pm_build --requirements "$WORK/requirements.txt" --lock "$HOST/uv.lock" \
  --out "$WORK/test-venv" --python "$PM_PY" --cache "$WORK/uv-cache"
export HERMES_PYTHON="$WORK/test-venv/bin/python"
```

Pass `--lock` so Hermes applies the host's dependency overrides. Without it, packages in the exported requirements can conflict.

Run the command in the [README](../README.md#tests) from the host checkout. For explicit test isolation, add `--scratch-directory "$WORK/tmp" -- -p no:cacheprovider` and run with an isolated `HOME`. Confirm the runner names `HERMES_PYTHON` and reports both files. Do not run another copy in parallel because the browser fixture binds a fixed loopback port.
