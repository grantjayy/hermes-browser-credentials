"""Automatic credential actions through native plugin discovery and dispatch."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import TypedDict
import pytest


FILES = (
    "__init__.py",
    "plugin.yaml",
    "requirements.txt",
    "browser.py",
    "keepass.py",
    "README.md",
)


JSON = None | bool | int | float | str | list["JSON"] | dict[str, "JSON"]


def validated(value: object) -> JSON:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, list):
        return [validated(item) for item in value]
    return mapped(value)


def mapped(value: object) -> dict[str, JSON]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise AssertionError("Invalid fixture object")
    return {key: validated(item) for key, item in value.items()}


def decoded(value: object) -> dict[str, JSON]:
    assert isinstance(value, (str, bytes, bytearray))
    return mapped(json.loads(value))


def string(value: object) -> str:
    if not isinstance(value, str):
        raise AssertionError("Invalid fixture string")
    return value


def sequence(value: object) -> list[JSON]:
    if not isinstance(value, list):
        raise AssertionError("Invalid fixture array")
    return [validated(item) for item in value]


def private_check(condition: bool) -> None:
    if not condition:
        raise AssertionError("Private credential invariant failed")


class BrowserState(TypedDict):
    url: str
    ambiguous: bool
    stale: bool
    reject_form: bool
    dom: str
    invalidation: str
    discovery: str


@pytest.mark.platforms("macos")
def test_real_vault_create_and_duplicate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from pykeepass import create_database, PyKeePass
    from agent.secret_scope import set_secret_scope, reset_secret_scope

    source = Path(__file__).resolve().parent.parent
    home = tmp_path / "profile"
    package = home / "plugins/hermes-browser-credentials"
    package.mkdir(parents=True)
    for name in FILES:
        (package / name).write_bytes((source / name).read_bytes())
    monkeypatch.setenv("HERMES_HOME", str(home))
    master = "disposable-fixture-master"
    vault_path = home / "credentials.kdbx"
    vault = create_database(vault_path, password=master)
    vault.add_entry(
        vault.root_group,
        "Unrelated",
        "other",
        "disposable-unrelated-password",
        url="https://other.invalid",
    )
    vault.save()
    (home / "config.yaml").write_text(
        json.dumps({
            "plugins": {
                "enabled": ["hermes-browser-credentials"],
                "entries": {
                    "hermes-browser-credentials": {
                        "settings": {"database_path": "credentials.kdbx"}
                    }
                },
            }
        })
    )
    token = set_secret_scope({"HERMES_KEEPASS_MASTER_PASSWORD": master})
    import logging
    from hermes_cli.plugins import PluginContext, get_plugin_manager
    from hermes_cli.plugins_ledger import PluginRegistration
    from hermes_cli.plugins_manifest import PluginManifest
    from model_tools import handle_function_call

    manager = get_plugin_manager()
    manager.discover_and_load()
    observable: list[str] = []
    hook_names: list[str] = []
    secrets = [master, "disposable-unrelated-password"]
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="websockets")

    def capture_pre(tool_name: str, args: object, **metadata: object) -> None:
        hook_names.append("pre")
        observable.append(json.dumps([tool_name, validated(args), validated(metadata)]))

    def capture_post(
        tool_name: str, args: object, result: object, **metadata: object
    ) -> None:
        hook_names.append("post")
        observable.append(
            json.dumps([
                tool_name,
                validated(args),
                validated(result),
                validated(metadata),
            ])
        )

    observer = PluginContext(
        PluginManifest(name="credential-fixture-observer"), manager
    )

    def observe() -> list[PluginRegistration]:
        return [
            observer.register_hook("pre_tool_call", capture_pre),
            observer.register_hook("post_tool_call", capture_post),
        ]

    observers = observe()

    def dispatch(name: str, args: Mapping[str, object], *, scope: str) -> str:
        assert scope == manager.scope_key
        observable.append(json.dumps(args))
        result = handle_function_call(
            name, dict(args), session_id="fixture-session", tool_call_id="fixture-call"
        )
        observable.append(result)
        return result

    try:
        arguments = {
            "entry_title": "Fixture",
            "entry_username": "user",
            "entry_url": "https://example.invalid",
        }
        result = decoded(
            dispatch("browser_create_login", arguments, scope=manager.scope_key)
        )
        assert result["success"] is True
        saved = PyKeePass(vault_path, password=master)
        generated = next(
            entry.password for entry in saved.entries if entry.title == "Fixture"
        )
        secrets.append(string(generated))
        assert len(generated) == 24
        private_check(generated not in json.dumps(result))
        duplicate = decoded(
            dispatch("browser_create_login", arguments, scope=manager.scope_key)
        )
        assert duplicate["success"] is False
        reread = PyKeePass(vault_path, password=master)
        private_check(
            next(entry.password for entry in reread.entries if entry.title == "Fixture")
            == generated
        )
        private_check(
            next(
                entry.password for entry in reread.entries if entry.title == "Unrelated"
            )
            == "disposable-unrelated-password"
        )
        from concurrent.futures import ThreadPoolExecutor
        from contextvars import copy_context
        from threading import Barrier

        concurrent_args = {
            "entry_title": "Concurrent",
            "entry_username": "parallel",
            "entry_url": "https://parallel.invalid",
        }

        # ``pre_tool_call`` is a native fail-closed policy hook: a second concurrent
        # dispatch of a callback that is still running is skipped and turned into a
        # block directive (hermes_cli/plugins_dispatch.py). With this fixture's own
        # observer installed, that native scaffolding conflict — not the vault — would
        # decide the race, so release the observers across the race only. The dispatch
        # wrapper still records both attempts' arguments and results for the secrecy
        # scan, and the serial create/duplicate above already exercised both hooks.
        for registration in observers:
            registration.dispose()
        private_check(not any(registration.active for registration in observers))

        # Both attempts must be in flight before either reaches the real vault lock;
        # a serialized pair would satisfy the outcome assertion without ever racing.
        # ``max_workers`` equals the party size and both tasks are submitted before any
        # result is awaited, so each attempt owns a worker thread and the barrier cannot
        # deadlock — keep those two numbers equal.
        released = Barrier(2)

        def create_concurrently() -> dict[str, JSON]:
            released.wait()
            return decoded(
                dispatch(
                    "browser_create_login", concurrent_args, scope=manager.scope_key
                )
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [
                pool.submit(copy_context().run, create_concurrently) for _ in range(2)
            ]
            outcomes = [mapped(attempt.result()) for attempt in attempts]
        assert sum(result["success"] is True for result in outcomes) == 1
        observers = observe()
        private_check(all(registration.active for registration in observers))
        reread = PyKeePass(vault_path, password=master)
        assert (
            len([entry for entry in reread.entries if entry.title == "Concurrent"]) == 1
        )
        secrets.extend(string(entry.password) for entry in reread.entries)
        private_check(
            next(
                entry.password for entry in reread.entries if entry.title == "Unrelated"
            )
            == "disposable-unrelated-password"
        )
        from threading import Thread
        from websockets.sync.server import ServerConnection, serve

        received: list[JSON] = []
        state: BrowserState = {
            "url": "https://example.invalid/login",
            "ambiguous": False,
            "stale": False,
            "reject_form": False,
            "dom": "",
            "invalidation": "",
            "discovery": "success",
        }
        import sys

        vault_reads: list[str] = []

        def observe_vault(event: str, audit_args: tuple[object, ...]) -> None:
            if event == "open" and audit_args[0] == str(vault_path):
                vault_reads.append(event)

        sys.addaudithook(observe_vault)

        # Execute the transmitted function, not a source-pattern oracle. The
        # synthetic browser supplies DOM primitives at the external boundary.
        import ctypes

        javascript = ctypes.CDLL(
            "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore"
        )
        pointer = ctypes.c_void_p
        javascript.JSGlobalContextCreate.argtypes = [pointer]
        javascript.JSGlobalContextCreate.restype = pointer
        javascript.JSStringCreateWithUTF8CString.argtypes = [ctypes.c_char_p]
        javascript.JSStringCreateWithUTF8CString.restype = pointer
        javascript.JSEvaluateScript.argtypes = [
            pointer,
            pointer,
            pointer,
            pointer,
            ctypes.c_int,
            ctypes.POINTER(pointer),
        ]
        javascript.JSEvaluateScript.restype = pointer
        javascript.JSValueToStringCopy.argtypes = [
            pointer,
            pointer,
            ctypes.POINTER(pointer),
        ]
        javascript.JSValueToStringCopy.restype = pointer
        javascript.JSStringGetMaximumUTF8CStringSize.argtypes = [pointer]
        javascript.JSStringGetMaximumUTF8CStringSize.restype = ctypes.c_size_t
        javascript.JSStringGetUTF8CString.argtypes = [
            pointer,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        javascript.JSStringRelease.argtypes = [pointer]
        javascript.JSGlobalContextRelease.argtypes = [pointer]

        def execute_form(function: str, values: list[JSON]) -> dict[str, JSON]:
            context = javascript.JSGlobalContextCreate(None)
            setup = r"""
            class URL { constructor(value) { this.origin = value.match(/^https?:\/\/[^/]+/)[0]; } }
            const events=[], clicks=[];
            class Event { constructor(type, options) { this.type=type; this.bubbles=options.bubbles; } }
            class HTMLInputElement {
              constructor(type, form) { this.type=type; this.form=form; this.isConnected=true; this.disabled=false; this.stored=''; }
              set value(v) { this.stored=v; } get value() { return this.stored; }
              dispatchEvent(event) { events.push([this===u?'username':'password',event.type,event.bubbles,this.value]); }
            }
            const location={origin:'https://example.invalid'};
            const form={action:'https://example.invalid/auth'};
            const p=new HTMLInputElement('password',form), u=new HTMLInputElement('email',form);
            const submit={form,type:'submit',isConnected:true,disabled:false,hasAttribute:()=>false,click:()=>{clicks.push('intended')}};
            const document={defaultView:true,URL:'https://example.invalid/login',baseURI:'https://example.invalid/login',querySelector:s=>s==='button' ? submit : s.includes('password') ? p : u};
            form.querySelectorAll=s=>{const found=document.querySelector(s);return found?[found]:[]};
            document.querySelectorAll=form.querySelectorAll;
            """
            script = javascript.JSStringCreateWithUTF8CString(
                (
                    setup
                    + state["dom"]
                    + ";const outcome=("
                    + function
                    + ").apply(document,"
                    + json.dumps(values)
                    + ");JSON.stringify({outcome,stored:p.value,username:u.value,events,clicks})"
                ).encode()
            )
            rendered = None
            try:
                exception = pointer()
                value = javascript.JSEvaluateScript(
                    context, script, None, None, 1, ctypes.byref(exception)
                )
                assert value and not exception.value, (
                    "Credential operation JavaScript failed"
                )
                rendered = javascript.JSValueToStringCopy(
                    context, value, ctypes.byref(exception)
                )
                buffer = ctypes.create_string_buffer(
                    javascript.JSStringGetMaximumUTF8CStringSize(rendered)
                )
                javascript.JSStringGetUTF8CString(rendered, buffer, len(buffer))
                observed = decoded(buffer.value)
                outcome = mapped(observed["outcome"])
                if outcome.get("filled"):
                    expected_events: list[JSON] = []
                    if "?p:null" not in state["dom"]:
                        if observed["username"] != values[-2]:
                            raise AssertionError("Username value mismatch")
                        expected_events.extend([
                            ["username", event, True, values[-2]]
                            for event in ("input", "change")
                        ])
                    expected_events.extend([
                        ["password", event, True, values[-1]]
                        for event in ("input", "change")
                    ])
                    if (
                        observed["stored"] != values[-1]
                        or observed["events"] != expected_events
                    ):
                        raise AssertionError("Input values or event delivery mismatch")
                    assert observed["clicks"] == (["intended"] if values[3] else [])
                return outcome
            finally:
                if rendered:
                    javascript.JSStringRelease(rendered)
                javascript.JSStringRelease(script)
                javascript.JSGlobalContextRelease(context)

        identities: list[tuple[str, str]] = []
        attachments: list[str] = []
        wire_calls: list[tuple[str, str]] = []

        def cdp(connection: ServerConnection) -> None:
            session = "session-" + str(len(identities))
            document_id = "document-" + str(len(identities))
            identities.append((session, document_id))
            for message in connection:
                request = decoded(message)
                method = request["method"]
                params = mapped(request["params"])
                result: dict[str, JSON]
                if method == "Target.getTargets":
                    targets: list[JSON] = [
                        {"type": "page", "targetId": "fixture", "url": state["url"]}
                    ]
                    if state["ambiguous"]:
                        targets.append({
                            "type": "page",
                            "targetId": "second",
                            "url": state["url"],
                        })
                    result = {"targetInfos": targets}
                elif method == "Target.attachToTarget":
                    assert params["targetId"] in ("fixture", "second")
                    attachments.append(string(params["targetId"]))
                    result = {"sessionId": session + "-" + string(params["targetId"])}
                elif method == "Runtime.evaluate":
                    assert request["sessionId"] in (
                        session + "-fixture",
                        session + "-second",
                    )
                    document_id = "document-" + string(request["sessionId"])
                    result = {"result": {"objectId": document_id}}
                else:
                    assert method == "Runtime.callFunctionOn"
                    assert params["objectId"] == document_id
                    wire_calls.append((string(request["sessionId"]), document_id))
                    values = [
                        mapped(item)["value"] for item in sequence(params["arguments"])
                    ]
                    assert values[0] == "https://example.invalid"
                    if state["invalidation"] and values[-1] is not None:
                        if state["invalidation"] == "disconnect":
                            connection.close()
                        else:
                            connection.send(
                                json.dumps({
                                    "method": state["invalidation"],
                                    "sessionId": request["sessionId"],
                                    "params": {"sessionId": request["sessionId"]},
                                })
                            )
                        return
                    if state["stale"] and values[-1] is not None:
                        connection.send(
                            json.dumps({
                                "id": request["id"],
                                "error": {"message": values[-1]},
                            })
                        )
                        continue
                    if state["reject_form"]:
                        connection.send(
                            json.dumps({
                                "id": request["id"],
                                "result": {"result": {"value": {"ready": False}}},
                            })
                        )
                        continue
                    if values[-1] is not None:
                        received.append(values[-1])
                    result = {
                        "result": {
                            "value": execute_form(
                                string(params["functionDeclaration"]), values
                            )
                        }
                    }
                connection.send(json.dumps({"id": request["id"], "result": result}))

        endpoint = "ws://127.0.0.1:49381"
        from websockets.http11 import Request, Response
        from websockets.datastructures import Headers

        discovery_requests: list[str] = []

        def discover(connection: ServerConnection, request: Request) -> Response | None:
            if request.path != "/json/version":
                return None
            discovery_requests.append(request.path)
            if state["discovery"] == "redirect":
                return Response(
                    302,
                    "Found",
                    Headers({
                        "Location": "http://127.0.0.1:49382/json/version",
                        "Content-Length": "0",
                    }),
                    b"",
                )
            payload = {
                "webSocketDebuggerUrl": endpoint
                if state["discovery"] == "success"
                else "ws://foreign.invalid:49381"
            }
            body = (
                b"[]"
                if state["discovery"] == "malformed"
                else json.dumps(payload).encode()
            )
            return Response(
                200,
                "OK",
                Headers({
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                }),
                body,
            )

        (home / "config.yaml").write_text(
            json.dumps({
                "browser": {"engine": "chrome", "cdp_url": endpoint},
                "plugins": {
                    "enabled": ["hermes-browser-credentials"],
                    "entries": {
                        "hermes-browser-credentials": {
                            "settings": {
                                "database_path": "credentials.kdbx",
                                "cdp_url": endpoint,
                            }
                        }
                    },
                },
            })
        )
        with serve(
            cdp,
            "127.0.0.1",
            49381,
            process_request=discover,
            logger=logging.Logger("private-fixture-wire", logging.CRITICAL + 1),
        ) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                base_config = decoded((home / "config.yaml").read_text())
                (home / "config.yaml").write_text(json.dumps({
                    **base_config,
                    "plugins": {
                        "enabled": ["hermes-browser-credentials"],
                        "entries": {
                            "hermes-browser-credentials": {
                                "settings": {"database_path": "credentials.kdbx"},
                            },
                        },
                    },
                }))
                default_scope = set_secret_scope({
                    "BROWSER_CDP_URL": "http://127.0.0.1:9222",
                })
                try:
                    refused = decoded(
                        dispatch(
                            "browser_fill_login", arguments, scope=manager.scope_key
                        )
                    )
                    # This matches the plugin default, but not the fixture browser.
                    # The native mismatch must refuse without contacting either endpoint.
                    assert refused["error"] == (
                        "Plugin CDP configuration must align with the existing native Chrome backend"
                    )
                    assert not identities and not vault_reads
                finally:
                    reset_secret_scope(default_scope)
                for changes in (
                    {"engine": "lightpanda"},
                    {"use_gateway": True},
                    {"extension_control": {"enabled": True}},
                    {"cdp_url": "ws://127.0.0.1:49382"},
                ):
                    config = {
                        **base_config,
                        "browser": {"engine": "chrome", "cdp_url": endpoint, **changes},
                    }
                    (home / "config.yaml").write_text(json.dumps(config))
                    before_connect = len(identities)
                    refusal = decoded(
                        dispatch(
                            "browser_fill_login", arguments, scope=manager.scope_key
                        )
                    )
                    assert refusal["success"] is False
                    assert len(identities) == before_connect and not vault_reads
                (home / "config.yaml").write_text(json.dumps(base_config))
                for backend in ("native", "browser-use"):
                    (home / "config.yaml").write_text(
                        json.dumps({
                            **base_config,
                            "browser": {
                                "engine": "chrome",
                                "cdp_url": endpoint,
                                "backend": backend,
                            },
                        })
                    )
                    for key in (
                        ("BROWSER_CDP_URL",)
                        if backend == "native"
                        else ("BROWSER_CDP_URL", "BU_CDP_WS", "BU_CDP_URL")
                    ):
                        scoped = set_secret_scope({
                            "HERMES_KEEPASS_MASTER_PASSWORD": master,
                            key: "ws://127.0.0.1:49382",
                        })
                        try:
                            before_connect = len(identities)
                            refusal = decoded(
                                dispatch(
                                    "browser_fill_login",
                                    arguments,
                                    scope=manager.scope_key,
                                )
                            )
                            assert refusal["success"] is False
                            assert len(identities) == before_connect and not vault_reads
                        finally:
                            reset_secret_scope(scoped)
                (home / "config.yaml").write_text(json.dumps(base_config))
                override_token = set_secret_scope({
                    "HERMES_KEEPASS_MASTER_PASSWORD": master,
                    "BROWSER_CDP_URL": "ws://127.0.0.1:49382",
                })
                try:
                    rejected = decoded(
                        dispatch(
                            "browser_fill_login", arguments, scope=manager.scope_key
                        )
                    )
                    assert rejected["success"] is False, (
                        "Conflicting native endpoint must refuse"
                    )
                    assert not received and not vault_reads
                finally:
                    reset_secret_scope(override_token)
                http_config = {
                    **base_config,
                    "browser": {
                        "engine": "chrome",
                        "cdp_url": "http://127.0.0.1:49381",
                    },
                    "plugins": {
                        "enabled": ["hermes-browser-credentials"],
                        "entries": {
                            "hermes-browser-credentials": {
                                "settings": {
                                    "database_path": "credentials.kdbx",
                                    "cdp_url": "http://127.0.0.1:49381",
                                }
                            }
                        },
                    },
                }
                (home / "config.yaml").write_text(json.dumps(http_config))
                for discovery_mode in ("redirect", "foreign", "malformed"):
                    state["discovery"] = discovery_mode
                    before_connect = len(identities)
                    refused = decoded(
                        dispatch(
                            "browser_fill_login", arguments, scope=manager.scope_key
                        )
                    )
                    assert refused["success"] is False
                    assert len(identities) == before_connect and not vault_reads
                state["discovery"] = "success"
                success = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert success["success"] is True and len(discovery_requests) == 4
                received.clear()
                (home / "config.yaml").write_text(json.dumps(base_config))
                monkeypatch.setenv("BROWSER_CDP_URL", "ws://127.0.0.1:49382")
                scoped_success = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert scoped_success["success"] is True, (
                    "Scoped miss must not borrow default profile override"
                )
                monkeypatch.delenv("BROWSER_CDP_URL")
                matching = set_secret_scope({
                    "HERMES_KEEPASS_MASTER_PASSWORD": master,
                    "BROWSER_CDP_URL": endpoint,
                    "BU_CDP_WS": endpoint,
                    "BU_CDP_URL": endpoint,
                })
                try:
                    (home / "config.yaml").write_text(
                        json.dumps({
                            **base_config,
                            "browser": {
                                "engine": "chrome",
                                "backend": "browser-use",
                                "cdp_url": endpoint,
                            },
                        })
                    )
                    aligned = decoded(
                        dispatch(
                            "browser_fill_login", arguments, scope=manager.scope_key
                        )
                    )
                    assert aligned["success"] is True
                finally:
                    reset_secret_scope(matching)
                (home / "config.yaml").write_text(json.dumps(base_config))
                received.clear()
                for target in ({"target_id": "fixture"}, {}):
                    filled = decoded(
                        dispatch(
                            "browser_fill_login",
                            {**arguments, **target},
                            scope=manager.scope_key,
                        )
                    )
                    assert filled["success"] is True
                    assert filled["submitted"] is False
                    private_check(generated not in json.dumps(filled))
                private_check(received == [generated, generated])
                reads_before = len(vault_reads)
                rejected = decoded(
                    dispatch(
                        "browser_fill_login",
                        {**arguments, "target_id": "missing"},
                        scope=manager.scope_key,
                    )
                )
                assert rejected["success"] is False
                assert len(vault_reads) == reads_before
                assert len(received) == 2
                for bad_url in (
                    "http://example.invalid/login",
                    "https://sub.example.invalid",
                    "https://example.invalid:444",
                    "https://other.invalid",
                ):
                    state["url"] = bad_url
                    rejected = decoded(
                        dispatch(
                            "browser_fill_login", arguments, scope=manager.scope_key
                        )
                    )
                    assert rejected["success"] is False
                    assert len(received) == 2
                    assert len(vault_reads) == reads_before
                state["url"] = "https://example.invalid/later-step"
                state["ambiguous"] = True
                rejected = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert rejected["success"] is False
                assert "target_id" in string(rejected["error"])
                assert len(vault_reads) == reads_before
                state["ambiguous"] = False
                state["stale"] = True
                rejected = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert rejected["success"] is False
                private_check(generated not in json.dumps(rejected))
                state["stale"] = False
                for invalidation in (
                    "Inspector.detached",
                    "Runtime.executionContextsCleared",
                    "Target.detachedFromTarget",
                    "disconnect",
                ):
                    state["invalidation"] = invalidation
                    prior_received = len(received)
                    prior_attachments = len(attachments)
                    refused = decoded(
                        dispatch(
                            "browser_fill_login",
                            {**arguments, "target_id": "fixture"},
                            scope=manager.scope_key,
                        )
                    )
                    assert refused["success"] is False
                    assert len(received) == prior_received
                    assert len(attachments) == prior_attachments + 1
                    failed_identity = wire_calls[-1]
                    state["invalidation"] = ""
                    recovered = decoded(
                        dispatch(
                            "browser_fill_login",
                            {**arguments, "target_id": "fixture"},
                            scope=manager.scope_key,
                        )
                    )
                    assert recovered["success"] is True
                    assert wire_calls[-1] != failed_identity
                    assert len(received) == prior_received + 1
                received[:] = received[:2]
                state["reject_form"] = True
                rejected = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert rejected["success"] is False
                assert len(received) == 2
                state["reject_form"] = False
                filled = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert filled["success"] is True
                private_check(received == [generated, generated, generated])
                for hostile in (
                    "location.origin='https://evil.invalid'",
                    "form.action='https://evil.invalid/auth'",
                    "submit.hasAttribute=()=>true;submit.formAction='https://evil.invalid/auth'",
                    "document.defaultView=null",
                ):
                    state["dom"] = hostile
                    rejected = decoded(
                        dispatch(
                            "browser_fill_login",
                            {**arguments, "submit_selector": "button"},
                            scope=manager.scope_key,
                        )
                    )
                    assert rejected["success"] is False
                    assert len(received) == 3
                state["dom"] = "document.querySelector=s=>s.includes('password')?p:null"
                filled = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert filled["success"] is True
                state["dom"] = ""
                state["dom"] = (
                    "u.type='text';document.querySelector=s=>s==='button'?submit:s.includes('password')?p:s.includes('text')?u:null"
                )
                ordinary = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert ordinary["success"] is True, "Ordinary text username must fill"
                state["dom"] = (
                    "u.type='text';document.querySelector=s=>s==='button'?submit:s.includes('password')?p:s.includes('email')?u:null"
                )
                email_text = decoded(
                    dispatch("browser_fill_login", arguments, scope=manager.scope_key)
                )
                assert email_text["success"] is True
                state["dom"] = ""
                explicit = decoded(
                    dispatch(
                        "browser_fill_login",
                        {**arguments, "username_selector": "#username"},
                        scope=manager.scope_key,
                    )
                )
                assert explicit["success"] is True
                state["dom"] = "document.querySelector=s=>s.includes('password')?p:null"
                missing = decoded(
                    dispatch(
                        "browser_fill_login",
                        {**arguments, "username_selector": "#missing"},
                        scope=manager.scope_key,
                    )
                )
                assert missing["success"] is False, (
                    "Missing explicit username selector must refuse"
                )
                state["dom"] = ""
                submitted = decoded(
                    dispatch(
                        "browser_fill_login",
                        {**arguments, "submit_selector": "button"},
                        scope=manager.scope_key,
                    )
                )
                assert submitted["success"] is True and submitted["submitted"] is True
                for mutation in (
                    "u.dispatchEvent=()=>{location.origin='https://evil.invalid'}",
                    "u.dispatchEvent=()=>{document.querySelector=s=>s.includes('password')?new HTMLInputElement('password',form):u}",
                    "p.dispatchEvent=()=>{submit.hasAttribute=()=>true;submit.formAction='https://evil.invalid'}",
                ):
                    state["dom"] = mutation
                    rejected = decoded(
                        dispatch(
                            "browser_fill_login",
                            {**arguments, "submit_selector": "button"},
                            scope=manager.scope_key,
                        )
                    )
                    assert rejected["success"] is False
                    private_check(generated not in json.dumps(rejected))
                state["dom"] = ""
                idp_args = {
                    **arguments,
                    "entry_title": "Unrelated",
                    "entry_username": "other",
                    "credential_url": "https://other.invalid",
                }
                idp = decoded(
                    dispatch("browser_fill_login", idp_args, scope=manager.scope_key)
                )
                assert idp["success"] is False, (
                    "Caller hints cannot authorize a different destination"
                )
                configured = decoded((home / "config.yaml").read_text())
                settings = mapped(
                    mapped(
                        mapped(mapped(configured["plugins"])["entries"])[
                            "hermes-browser-credentials"
                        ]
                    )["settings"]
                )
                settings["allowed_login_origins"] = {
                    "https://other.invalid": ["https://example.invalid"]
                }
                configured["plugins"] = {
                    "enabled": ["hermes-browser-credentials"],
                    "entries": {"hermes-browser-credentials": {"settings": settings}},
                }
                (home / "config.yaml").write_text(json.dumps(configured))
                idp = decoded(
                    dispatch("browser_fill_login", idp_args, scope=manager.scope_key)
                )
                assert idp["success"] is True
                if received[-1] != "disposable-unrelated-password":
                    raise AssertionError(
                        "Mapped credential did not reach intended input"
                    )
                wrong_hint = decoded(
                    dispatch(
                        "browser_fill_login",
                        {**idp_args, "credential_url": "https://wrong.invalid"},
                        scope=manager.scope_key,
                    )
                )
                assert wrong_hint["success"] is False
                updated = decoded(
                    dispatch(
                        "browser_create_login",
                        {**arguments, "update_existing": True},
                        scope=manager.scope_key,
                    )
                )
                assert updated["success"] is True and updated["updated"] is True
                after_update = PyKeePass(vault_path, password=master)
                replacement = next(
                    entry.password
                    for entry in after_update.entries
                    if entry.title == "Fixture"
                )
                secrets.append(string(replacement))
                private_check(replacement != generated)
                private_check(replacement not in json.dumps(updated))
                private_check(
                    next(
                        entry.password
                        for entry in after_update.entries
                        if entry.title == "Unrelated"
                    )
                    == "disposable-unrelated-password"
                )
                captured = capsys.readouterr()
                observable.extend([captured.out, captured.err, caplog.text])
                assert "pre" in hook_names and "post" in hook_names
                if any(secret in item for secret in secrets for item in observable):
                    raise AssertionError(
                        "Fixture secret escaped into public observability"
                    )
            finally:
                server.shutdown()
                thread.join()
    finally:
        manager.unload()
        reset_secret_scope(token)


MASTER = "Blue Harbor Lantern Seventeen Marigold 42!"
NAME = "HERMES_KEEPASS_MASTER_PASSWORD"
MASKED = ["VAULT_SECRET_ID", "SESSION_SECRET", "SIGNING_KEY", "BOOTSTRAP_TOKEN", "MYSQL_PWD", "db_password", "PGPASSWORD", "TERMINAL_API_TOKEN"]


@pytest.fixture
def start_turn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from hermes_cli.plugins import get_plugin_manager

    source = Path(__file__).resolve().parent.parent
    package = tmp_path / "plugins/hermes-browser-credentials"
    package.mkdir(parents=True)
    for name in FILES:
        (package / name).write_bytes((source / name).read_bytes())
    (tmp_path / "config.yaml").write_text(
        json.dumps(
            {
                "plugins": {
                    "enabled": ["hermes-browser-credentials"],
                    "entries": {"hermes-browser-credentials": {"settings": {"mask_environment": MASKED}}},
                }
            }
        )
    )
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    manager = get_plugin_manager()
    manager.discover_and_load()

    def start(secrets: dict[str, str] | None) -> None:
        from agent.secret_scope import reset_secret_scope, set_secret_scope

        token = set_secret_scope(secrets)
        try:
            manager.invoke_hook("pre_llm_call", session_id="s", turn_id="t")
        finally:
            reset_secret_scope(token)

    yield start
    start({})


def outputs(text: str) -> dict[str, str]:
    from agent import redact

    return {
        "env dump": redact.redact_terminal_output(text, "env", force=True),
        "other command": redact.redact_terminal_output(text, "cat x", force=True),
        "code": redact.redact_code_output(text, force=True),
        "chat": redact.redact_for_egress(text),
        "general": redact.redact_sensitive_text(text, force=True),
    }


@pytest.mark.parametrize(
    "text",
    [f"{NAME}={MASTER}", f'export {NAME}="{MASTER}"', repr({NAME: MASTER}), MASTER],
    ids=["env", "quoted export", "python dict", "bare"],
)
def test_no_word_of_the_master_password_reaches_any_output(start_turn, text: str) -> None:
    start_turn({NAME: MASTER})
    for path, shown in outputs(f"{text}\nNEXT=visible").items():
        assert [word for word in MASTER.split() if word in shown] == [], path
        assert "NEXT=visible" in shown, path


def test_a_changed_or_removed_master_password_stays_masked(start_turn) -> None:
    start_turn({NAME: MASTER})
    start_turn({NAME: "Copper Violin Meadow"})
    start_turn({})
    assert outputs(f"was {MASTER} then Copper Violin Meadow end")["other command"].count("«redacted") == 2


def test_a_short_master_password_is_masked_only_while_it_is_current(start_turn) -> None:
    dump = f"{NAME}=pass\ndb_password=xR92yW1a"
    start_turn({NAME: "pass"})
    assert outputs("the pass end")["other command"] == "the «redacted:secret-source» end"
    start_turn({NAME: MASTER, "db_password": "other-value-1"})
    assert "xR92yW1a" not in outputs(dump)["env dump"]


def test_a_short_master_password_of_the_process_does_not_affect_a_served_profile(
    start_turn, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent.secret_scope import reset_multiplex_context, set_multiplex_context

    monkeypatch.setenv(NAME, "pass")
    token = set_multiplex_context(True)
    try:
        start_turn({})
    finally:
        reset_multiplex_context(token)
    assert "xR92yW1a" not in outputs("other_password=xR92yW1a")["env dump"]


def test_stdio_mcp_servers_do_not_receive_the_master_password(start_turn, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.mcp.transport import _build_safe_env

    monkeypatch.setenv(NAME, MASTER)
    start_turn({NAME: MASTER})
    assert NAME not in _build_safe_env(None)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("VAULT_SECRET_ID", "0000000a-1111-2222-3333-444444444444"),
        ("SESSION_SECRET", "made-up-session-value-0001"),
        ("SIGNING_KEY", "first-half-01 second-half-02"),
        ("BOOTSTRAP_TOKEN", "made0up.0123token0456made0up"),
        ("MYSQL_PWD", "Tq72bfR9"),
        ("db_password", "12345678"),
    ],
)
@pytest.mark.parametrize("shape", ["{name}={value}", "    {name}: {value}", "{value}"], ids=["env", "yaml", "bare"])
def test_environment_secrets_are_masked_whichever_command_prints_them(
    start_turn, name: str, value: str, shape: str
) -> None:
    start_turn({name: value})
    for path, shown in outputs(shape.format(name=name, value=value) + "\nNEXT=visible").items():
        assert [word for word in value.split() if word in shown] == [], path
        assert "NEXT=visible" in shown, path


COOKIE = "k3v9q2m7x1c8b4n6z0a5s3d7f2g9h1j4"
CSRF = "p8o2i6u4y1t7r3e9w5q0l2k8j6h4g1f3"
COOKIES = {"account": "20406080", "jar": [{"name": "session", "value": COOKIE}], "csrf": CSRF}


@pytest.mark.parametrize(
    "text",
    [
        json.dumps(COOKIES),
        json.dumps(COOKIES).replace(" ", "\n"),
        json.dumps(json.dumps(json.dumps(COOKIES))),
        json.dumps(COOKIES, indent=2),
        f"session={COOKIE}; csrf={CSRF}",
        COOKIE,
    ],
    ids=["whole", "split at spaces", "escaped twice", "pretty", "cookie header", "one cookie"],
)
def test_each_long_string_inside_a_json_secret_is_masked(start_turn, text: str) -> None:
    start_turn({"SESSION_SECRET": json.dumps(COOKIES)})
    for path, shown in outputs(f"{text}\nNEXT=visible").items():
        assert COOKIE not in shown and CSRF not in shown, path
        assert "NEXT=visible" in shown, path


def test_short_strings_inside_a_json_secret_stay_readable(start_turn) -> None:
    start_turn({"SESSION_SECRET": json.dumps(COOKIES)})
    assert outputs("account_id=20406080")["other command"] == "account_id=20406080"


def test_variables_that_are_not_listed_stay_as_they_are(start_turn) -> None:
    start_turn({"AUTH_MODE": "PASSWORD", "SSH_PRIVATE_KEY": "keys/server1.pem", "DB_PASSWORD": "123456789012"})
    assert outputs("open keys/server1.pem PASSWORD")["other command"] == "open keys/server1.pem PASSWORD"
    assert "123456789012" not in outputs("AUTH_MODE=PASSWORD\nDB_PASSWORD=123456789012")["env dump"]


def test_a_short_listed_value_does_not_expose_its_neighbors(start_turn) -> None:
    start_turn({"PGPASSWORD": "pass", "other_password": "xR92yW1a"})
    assert "xR92yW1a" not in outputs("PGPASSWORD=pass\nother_password=xR92yW1a")["env dump"]


def test_replaced_values_stay_masked_after_a_plugin_reload(start_turn) -> None:
    from hermes_cli.plugins import discover_plugins

    start_turn({NAME: MASTER, "SESSION_SECRET": "made-up-session-value-0001"})
    discover_plugins(force=True)
    start_turn({NAME: "Kd83", "SESSION_SECRET": "made-up-session-value-0002"})
    shown = outputs(f"{MASTER} Kd83 made-up-session-value-0001 made-up-session-value-0002")["other command"]
    assert shown.count("«redacted") == 4


def test_the_previous_value_stays_masked_after_an_edit_and_a_reload(start_turn, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SESSION_SECRET", "made-up-session-value-0001")
    start_turn({"SESSION_SECRET": "made-up-session-value-0002"})
    monkeypatch.setenv("SESSION_SECRET", "made-up-session-value-0002")
    start_turn({"SESSION_SECRET": "made-up-session-value-0002"})
    shown = outputs("made-up-session-value-0001 made-up-session-value-0002")["other command"]
    assert "made-up" not in shown


@pytest.mark.parametrize("name", ["SESSION_SECRET", "TERMINAL_API_TOKEN"])
def test_a_served_profile_does_not_use_the_process_environment(
    start_turn, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    from agent.secret_scope import reset_multiplex_context, set_multiplex_context

    monkeypatch.setenv(name, "made-up-session-value-0001")
    token = set_multiplex_context(True)
    try:
        start_turn({name: "made-up-session-value-0002"})
    finally:
        reset_multiplex_context(token)
    shown = outputs("made-up-session-value-0001 made-up-session-value-0002")["other command"]
    assert "made-up-session-value-0001" in shown
    assert "made-up-session-value-0002" not in shown


def test_a_shared_process_masks_what_it_passes_on_to_commands(start_turn, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.secret_scope import reset_multiplex_context, set_multiplex_context

    monkeypatch.setenv("TERMINAL_API_TOKEN", "made-up-session-value-0001")
    token = set_multiplex_context(True)
    try:
        start_turn({})
    finally:
        reset_multiplex_context(token)
    assert "made-up-session-value-0001" not in outputs("made-up-session-value-0001")["other command"]


def test_a_single_profile_process_masks_its_own_environment(start_turn, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SESSION_SECRET", "made-up-session-value-0001")
    start_turn(None)
    assert "made-up-session-value-0001" not in outputs("made-up-session-value-0001")["other command"]


def test_another_profile_does_not_mask_these_secrets(start_turn, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    start_turn({"SESSION_SECRET": "made-up-session-value-0001"})
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "other"))
    assert outputs("made-up-session-value-0001")["other command"] == "made-up-session-value-0001"


def test_stdio_mcp_servers_do_not_receive_environment_secrets(start_turn, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.mcp.transport import _build_safe_env

    monkeypatch.setenv("VAULT_SECRET_ID", "0000000a-1111-2222-3333-444444444444")
    start_turn({"VAULT_SECRET_ID": "0000000a-1111-2222-3333-444444444444"})
    assert "VAULT_SECRET_ID" not in _build_safe_env(None)
