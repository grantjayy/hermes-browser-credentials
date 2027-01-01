# Hermes Browser Credentials

This Hermes Agent plugin fills website logins from KeePass. It can also generate a password and save a new login in your database.

## Why

- Stock Hermes browser tools do not retrieve website logins from your KeePass database.
- The plugin fills only on the exact stored origin by default. An origin is the scheme, hostname, and port.
- Passwords never enter the model's context. Tool results report success or refusal without returning passwords.

## Requirements

- [Hermes Agent Oren](https://github.com/grantjayy/hermes-agent-oren), which provides profile-scoped secrets and native plugin settings. The [reference](docs/reference.md#test-setup) identifies the test host revision.
- macOS or Linux, an existing KeePass `.kdbx` database, its master password, and its key file if required.
- Chrome with the Chrome DevTools Protocol (CDP) enabled on a local remote-debugging port. The plugin does not launch Chrome.

## Install

1. Clone [this repository](https://github.com/grantjayy/hermes-browser-credentials) into the active Hermes profile's `plugins/hermes-browser-credentials` directory.
2. Install the packages in `requirements.txt` into the Python environment that runs Hermes.
3. Start Chrome with `--remote-debugging-port=9222` and `--user-data-dir` pointing to a dedicated, non-default Chrome profile directory. Keep the port on loopback.
4. Add the plugin and browser settings below to the active Hermes profile. Set `database_path` to your existing database.
5. Set `HERMES_KEEPASS_MASTER_PASSWORD` in the active profile's secret store. The plugin uses it to unlock KeePass, along with `keyfile` if configured.

## Configuration

```yaml
browser:
  engine: chrome
  use_gateway: false
  cdp_url: http://127.0.0.1:9222
  extension_control:
    enabled: false
plugins:
  enabled: [hermes-browser-credentials]
  entries:
    hermes-browser-credentials:
      settings:
        cdp_url: http://127.0.0.1:9222
        database_path: null
        keyfile: null
        allowed_login_origins: {}
        mask_environment: []
```

The `browser` block sets up the native browser connection. Its endpoint must match the plugin endpoint exactly. Merge the plugin entry into your existing settings.

- `cdp_url`: Plugin endpoint. Omit it to use `http://127.0.0.1:9222`.
- `database_path`: Required path to an existing database. There is no default. Replace `null` with a path relative to the Hermes profile or an absolute path.
- `keyfile`: Optional KeePass key file. The same path rules apply. The default is no key file.
- `allowed_login_origins`: Explicit exceptions for login pages on another origin. The default permits none.
- `mask_environment`: Names of environment variables whose values to mask in agent output. The default is none. The master password is always masked.

## How it works

`browser_fill_login` checks the browser and page before opening KeePass. It validates the live page again before filling. It does not submit unless you request it.

`browser_create_login` generates a password locally and saves it to KeePass. It refuses duplicates unless you explicitly request an update.

At the start of each turn, the plugin gives Hermes the exact values to mask in that profile's output, whichever command prints them: the master password, including one with spaces, and the variables named in `mask_environment`. If a listed value is JSON, each string of at least 16 characters inside it is masked on its own too, so one cookie of a saved session stays hidden when a command prints it alone or reformats the JSON. A value of at least eight characters stays masked after a change until Hermes restarts. Other partial or encoded copies are not masked.

List a variable there if its value is a secret, `env` masks it, and other commands print it in full. A listed value is masked wherever it occurs, so do not list settings, file paths, or ordinary words, or JSON that holds them as long strings. List JSON secrets even if Hermes already masks the whole value.

Masking requires `plugins.isolation: in_process` (the Hermes default). Listed values need at least eight characters, not counting spaces at either end. A master password needs at least four, but use a longer one: a short word that is also part of a variable name can stop Hermes from masking that variable. With `isolation: host`, the plugin runs in a separate process and masks nothing in agent output.

Keep the master password out of YAML, prompts, and tool arguments. See the [reference](docs/reference.md) for origin rules, browser limits, and test setup.

## Tests

Follow the [test setup](docs/reference.md#test-setup), then run both suites from the Hermes test host checkout:

```bash
bash scripts/run_tests.sh "$PLUGIN/tests/test_browser_credentials.py" "$PLUGIN/tests/test_vault_extra_urls.py" -j 1 --file-retries 0
```

## License

[MIT](LICENSE).
