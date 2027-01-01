# AGENTS.md

Guidance for coding agents working on **SSL Certificate Monitor** (`ha-cert-monitor`), a HACS-compatible Home Assistant custom integration (`domain: cert_monitor`).

- **Repository:** `https://github.com/aidancopps/ha-cert-monitor`
- **Target environment:** Home Assistant in **Container** mode (Python `cryptography` is already bundled with Home Assistant; avoid adding extra runtime dependencies).

## Current Scope & Planned Extensions

- **Current:** Live HTTPS/TLS endpoint inspection only (covers remote OpenWRT/EdgeOS endpoints, LAN apps, and Home Assistant itself via `127.0.0.1` / LAN IP + SNI override).
- **Potential future additions:** Local PEM file reading (mounted read-only into the HA container) and remote PEM / `acme.sh` renewal-status checks over SSH.

## Architecture

- `custom_components/cert_monitor/cert_checker.py`
  - Pure Python TLS fetcher and X.509 parser (no Home Assistant imports, so it can be unit-tested standalone).
  - **Key behavior:** When `verify_ssl=True` and `ssl.SSLCertVerificationError` occurs (expired, self-signed, staging CA, hostname mismatch), it retries without verification to still return full certificate metadata alongside `is_valid=False`, `status`, and `error`.
  - Uses `datetime.UTC` (not `timezone.utc`) and handles both `not_valid_*_utc` (`cryptography>=42`) and legacy naive `not_valid_*` attributes.
- `custom_components/cert_monitor/coordinator.py`
  - `DataUpdateCoordinator` polling every **6 hours** by default (configurable `1–168` hours).
  - Runs blocking TLS socket work via `hass.async_add_executor_job`.
- `custom_components/cert_monitor/config_flow.py`
  - UI Config Flow and Options Flow (supports `host`, `port`, `name`, optional `server_name`/SNI override, `verify_ssl`, `timeout`, `scan_interval`).
  - Uses modern `OptionsFlow` without overriding `__init__` (`self.config_entry` is provided by Home Assistant 2024.12+).
- `custom_components/cert_monitor/sensor.py` & `button.py`
  - Grouped under one HA Device per endpoint.
  - Sensors: `expiration` (`timestamp` + full metadata attributes), `days_remaining` (`days`), `subject`, `key_length` (`bits`, diagnostic + algorithm/curve attributes), `issuer` (diagnostic), `status` (`enum`: `valid` / `invalid` / `expired`), `issued` (`timestamp`, diagnostic).
  - Button: `refresh` (`config`) calls `coordinator.async_request_refresh()`. It is always available so a failed check can be retried.
- `custom_components/cert_monitor/frontend/`
  - `__init__.py` serves the card at `/cert_monitor/cert-monitor-card.js` and loads it with `add_extra_js_url` from `async_setup` (once per Home Assistant start, not per config entry). The manifest version in the URL busts browser caches.
  - `cert-monitor-card.js` is a dependency-free custom element with no build step. It reads the `expiration` sensor's attributes, finding entities by `platform` and `translation_key`, so keep those attribute names and keys in sync with it.
  - Certificate fields are untrusted remote data: set them with `textContent`, never `innerHTML`.
- `custom_components/cert_monitor/strings.json` & `translations/en.json`
  - Keep both files in sync whenever adding/changing config fields, error keys, or entity translation keys.
- `hacs.json` & `custom_components/cert_monitor/manifest.json`
  - `manifest.json` keys stay ordered with `domain` and `name` first, then alphabetically (for `hassfest`).

## Validation & Tests

```powershell
# Syntax check
python -m py_compile custom_components\cert_monitor\*.py tests\test_cert_checker.py

# Unit tests (stubs cryptography automatically if not installed locally)
python -m unittest discover -s tests -v

# Card syntax check
node --check custom_components/cert_monitor/frontend/cert-monitor-card.js

# Lint (matches .github/workflows/lint.yml)
python -m ruff check .

# JSON sanity check
python -c "import json, pathlib; [json.loads(p.read_text('utf-8')) for p in [pathlib.Path('hacs.json'), pathlib.Path('custom_components/cert_monitor/manifest.json'), pathlib.Path('custom_components/cert_monitor/strings.json'), pathlib.Path('custom_components/cert_monitor/translations/en.json')]]"
```

## CI, Releases & Git Conventions

- **Conventional commits:** Use `feat:`, `fix:`, `chore:`, etc. `.github/workflows/release.yml` runs `python-semantic-release` on every push to `main`, automatically bumping `custom_components/cert_monitor/manifest.json` and creating tags/releases.
- **Pull before pushing:** Because `release.yml` commits back to `main`, run `git pull --rebase` before pushing if the remote rejects a non-fast-forward push.
- **Commit signing:** Local git is configured with 1Password SSH commit signing (`op-ssh-sign.exe`).
- **Workflows:**
  - `.github/workflows/lint.yml` — `ruff check .` on Python 3.14 using `.ruff.toml` and `requirements.txt`.
  - `.github/workflows/test.yml` — unit tests on Python 3.14 using `requirements.txt`, so they run against the real `cryptography` package.
  - `.github/workflows/validate.yml` — Home Assistant `hassfest` validation.
  - `.github/workflows/release.yml` — semantic-release + version bump in `manifest.json`.
  - `.github/workflows/dependabot-auto-merge.yml` — intentionally uses `on: pull_request:` (not `pull_request_target`, which GitHub restricts by default on public repositories). Dependabot PRs run on the base repo, so `GITHUB_TOKEN` still gets write access while fork PRs stay read-only. It calls `lint.yml`, `validate.yml` and `test.yml` and merges only after all pass (`needs`), so add any new check workflow there too.
- **Tests lint note:** `tests/test_cert_checker.py` uses `# ruff: noqa: D101, D102, D107` for lightweight stub classes to satisfy `.ruff.toml`'s docstring rules.
