"""Automatic browser credential actions; all secrets remain plugin-private."""

from functools import partial
import json
import logging
from pathlib import Path
from uuid import uuid4

from agent.redact_secret_sources import (
    MIN_KNOWN_SECRET_CHARS,
    publish_secret_source_values,
)
from agent.secret_scope import current_secret_scope, get_secret
from hermes_cli.plugins import PluginContext
from hermes_cli.config import load_config_readonly
from hermes_constants import get_hermes_home
from terminal_backends.local import routed_terminal_base

from .browser import Browser, Refused, Selection, mapping, origin, text

logger = logging.getLogger(__name__)

MASTER_PASSWORD = "HERMES_KEEPASS_MASTER_PASSWORD"

COMMON = {
    name: {"type": "string"} for name in ("entry_title", "entry_username", "entry_url")
}
CREATE = {
    **COMMON,
    "group_path": {"type": "string"},
    "password_length": {"type": "integer", "minimum": 16, "maximum": 32},
    "update_existing": {"type": "boolean"},
    "notes": {"type": "string"},
    "tags": {"type": "array", "items": {"type": "string"}},
}
FILL = {
    **COMMON,
    **{
        name: {"type": "string"}
        for name in (
            "credential_url",
            "target_id",
            "username_selector",
            "password_selector",
            "submit_selector",
        )
    },
}


# The values of eight or more characters to mask, for each Hermes home. A terminal that is still open can print a value after it has
# changed, so none is dropped while the process runs. Hermes keeps the values of each origin, and a
# reload of this module takes a new one, so the values from before the reload stay masked too.
_masked: dict[str, set[str]] = {}
_ORIGIN = f"hermes-browser-credentials:environment:{uuid4()}"
# A shorter value can be part of a variable name. Masking it there would stop Hermes from recognizing
# the variable as a secret and expose its value.
_MIN_CHARS = 8
# Shorter strings inside a JSON value are mostly IDs, flags and regions, not secrets.
_MIN_JSON_STRING_CHARS = 16


def _json_strings(value: str) -> set[str]:
    """The long strings inside a JSON value, such as each cookie of a saved session.

    Hermes finds a value only as one unbroken text. Printing one cookie, or the JSON split, escaped
    again or reformatted, shows strings that the whole value does not match.
    """
    try:
        pending = [json.loads(value)]
    except ValueError:
        return set()
    found: set[str] = set()
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str) and len(item.strip()) >= _MIN_JSON_STRING_CHARS:
            found.add(item)
    return found


def mask_secrets(ctx: PluginContext, **_: object) -> None:
    """Give Hermes the exact secrets to mask in this profile's output, whichever command prints them.

    Its ``KEY=value`` patterns run only on recognized environment dumps and stop at the first space.
    The settings name the variables: guessing which values are secret either misses some or hides
    ordinary text. Do not supply the values through a secret source instead: Hermes also hands those
    to every stdio MCP server. Runs each turn to pick up changed values.
    """
    names = ctx.get_config("mask_environment", [])
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        logger.error("mask_environment must be a list of variable names; it is ignored")
        names = []
    home = get_hermes_home()
    master = get_secret(MASTER_PASSWORD)
    # The current master password is masked at any length that Hermes accepts.
    publish_secret_source_values(
        home,
        {MASTER_PASSWORD: master} if master else {},
        origin="hermes-browser-credentials",
        min_chars=MIN_KNOWN_SECRET_CHARS,
    )
    # The profile's own secrets, and what Hermes really gives its commands. The two differ: a process
    # keeps the values it started with after ``.env`` changes, and can have some that ``.env`` lacks.
    environments = [current_secret_scope() or {}, routed_terminal_base()]
    masked = _masked.setdefault(str(home), set())
    for environment in environments:
        for name in (MASTER_PASSWORD, *names):
            value = environment.get(name)
            if value and len(value.strip()) >= _MIN_CHARS:
                masked.update({value}, _json_strings(value))
    # Hermes accepts any value under a password name. Under its own name, a token with a dot can pass
    # for a host name and stay readable.
    publish_secret_source_values(
        home,
        {f"PASSWORD_{number}": value for number, value in enumerate(masked)},
        origin=_ORIGIN,
    )


def register(ctx: PluginContext) -> None:
    ctx.register_hook("pre_llm_call", partial(mask_secrets, ctx))
    for name, properties, required in (
        ("browser_create_login", CREATE, list(COMMON)),
        ("browser_fill_login", FILL, ["entry_url"]),
    ):
        description = (
            "Generate and save a new KeePass password locally."
            if name == "browser_create_login"
            else "Fill the intended login from KeePass automatically; provide target_id when ambiguous. entry_url is the expected live origin. No submit without submit_selector."
        )
        ctx.register_tool(
            name=name,
            toolset="browser_credentials",
            schema={
                "name": name,
                "description": description,
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                    "additionalProperties": False,
                },
            },
            handler=partial(dispatch, ctx, name),
            description=description,
        )


def dispatch(ctx: PluginContext, name: str, args: object, **kwargs: object) -> str:
    try:
        values = mapping(args)
        properties = CREATE if name == "browser_create_login" else FILL
        if values.keys() - properties.keys():
            raise Refused("Unknown credential action argument")
        for key in values.keys() - {"password_length", "update_existing", "tags"}:
            text(values[key])
        expected = origin(text(values.get("entry_url")))
        title = text(values["entry_title"]) if "entry_title" in values else None
        username = (
            text(values["entry_username"]) if "entry_username" in values else None
        )
        browser = None
        if name == "browser_fill_login":
            native = mapping(mapping(load_config_readonly()).get("browser", {}))
            endpoint = text(ctx.get_config("cdp_url", "http://127.0.0.1:9222"))
            override_names = ["BROWSER_CDP_URL"]
            if native.get("backend") == "browser-use":
                override_names.extend(("BU_CDP_WS", "BU_CDP_URL"))
            secret_scope = current_secret_scope()
            for override_name in override_names:
                override = (
                    secret_scope.get(override_name, "")
                    if secret_scope is not None
                    else get_secret(override_name) or ""
                ).strip()
                if override and override != endpoint:
                    raise Refused(
                        "Plugin CDP configuration conflicts with the profile browser override"
                    )
            if (
                native.get("cdp_url") != endpoint
                or native.get("engine", "chrome") != "chrome"
                or native.get("use_gateway", False) is not False
                or mapping(native.get("extension_control", {})).get("enabled", False)
                is not False
            ):
                raise Refused(
                    "Plugin CDP configuration must align with the existing native Chrome backend"
                )
            selection = Selection(
                expected,
                text(values["target_id"]) if "target_id" in values else None,
                text(values["username_selector"])
                if "username_selector" in values
                else None,
                text(values.get("password_selector", "input[type=password]")),
                text(values["submit_selector"])
                if "submit_selector" in values
                else None,
            )
            browser = Browser(endpoint, 30.0)
        try:
            if browser is not None:
                browser.select(selection)
            # Lazy dependency and vault access happen only after browser rejection gates.
            from .keepass import Vault

            home = get_hermes_home().resolve()
            path = Path(text(ctx.get_config("database_path")))
            path = path if path.is_absolute() else home / path
            key = ctx.get_config("keyfile")
            keyfile = Path(text(key)) if key else None
            if keyfile is not None and not keyfile.is_absolute():
                keyfile = home / keyfile
            vault = Vault(path, keyfile)
            if browser is not None:
                allowed_login_origins: dict[str, frozenset[str]] = {}
                for stored, destinations in mapping(
                    ctx.get_config("allowed_login_origins", {})
                ).items():
                    if not isinstance(destinations, list) or not destinations:
                        raise Refused("Invalid allowed login origins configuration")
                    normalized = origin(stored)
                    if normalized in allowed_login_origins:
                        raise Refused("Duplicate stored origin configuration")
                    allowed_login_origins[normalized] = frozenset(
                        origin(text(destination)) for destination in destinations
                    )
                credential = vault.read(
                    expected,
                    title,
                    username,
                    text(values["credential_url"])
                    if "credential_url" in values
                    else None,
                    allowed_login_origins,
                )
                result = browser.inspect(
                    selection, credential.username, credential.password
                )
                if result.get("filled") is not True:
                    raise Refused("Browser did not confirm credential fill")
                output = {"success": True, "submitted": result.get("submitted") is True}
            else:
                if title is None or username is None:
                    raise Refused("entry_title and entry_username are required")
                length = values.get("password_length", 24)
                update = values.get("update_existing", False)
                tags = values.get("tags")
                if (
                    type(length) is not int
                    or not 16 <= length <= 32
                    or not isinstance(update, bool)
                ):
                    raise Refused("Invalid password length or update_existing")
                if tags is not None and (
                    not isinstance(tags, list)
                    or not all(isinstance(tag, str) for tag in tags)
                ):
                    raise Refused("Invalid tags")
                group = text(values.get("group_path", "Internet"))
                if any(not part or part in (".", "..") for part in group.split("/")):
                    raise Refused("Invalid group_path")
                created = vault.create(
                    title,
                    username,
                    text(values["entry_url"]),
                    group,
                    length,
                    update,
                    text(values["notes"]) if "notes" in values else None,
                    [text(tag) for tag in tags] if isinstance(tags, list) else None,
                )
                output = {"success": True, "created": created, "updated": not created}
        finally:
            if browser is not None:
                browser.close()
    except Refused as error:
        output = {"success": False, "error": str(error)}
    except Exception:
        # Never forward dependency/CDP exceptions: they may contain secret frames.
        output = {
            "success": False,
            "error": "Credential action failed; check plugin configuration, dependencies and browser state",
        }
    return json.dumps({**output, "password_exposed_to_model": False})
