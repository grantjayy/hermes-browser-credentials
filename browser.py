"""Private CDP transport: secret-bearing calls never use generic tool dispatch."""

from __future__ import annotations

from dataclasses import dataclass
from http.client import HTTPMessage
import json
import logging
from typing import IO
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

JSON = None | bool | int | float | str | list["JSON"] | dict[str, "JSON"]


class Refused(Exception):
    """A fixed, non-secret error suitable for model-visible results."""


def mapping(value: object) -> dict[str, JSON]:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise Refused("Invalid browser response")
    return {k: validate(v) for k, v in value.items()}


def validate(value: object) -> JSON:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, list):
        return [validate(item) for item in value]
    return mapping(value)


def text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise Refused("Missing or invalid required text")
    return value


def origin(value: str) -> str:
    try:
        if "\\" in value or any(character.isspace() for character in value):
            raise ValueError
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise ValueError
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        port = (
            parsed.port
            if parsed.port is not None
            else (443 if parsed.scheme == "https" else 80)
        )
        if ":" in host:
            host = "[" + host + "]"
        suffix = "" if port == (443 if parsed.scheme == "https" else 80) else f":{port}"
        return f"{parsed.scheme}://{host}{suffix}"
    except (ValueError, UnicodeError):
        raise Refused("Expected a valid HTTP(S) origin") from None


# Capturing a Document object pins the realm; navigation makes objectId unusable.
# Both checks run inside that exact realm immediately before setting inputs and submit.
FORM = r"""function(o, us, ps, ss, username, password) {
  const d = this;
  function inspect() {
    if (d !== document || !d.defaultView || location.origin !== o) throw 0;
    const p = d.querySelector(ps);
    const s = ss ? d.querySelector(ss) : null;
    if (!(p instanceof HTMLInputElement) || p.type !== 'password' || p.disabled || !p.isConnected) throw 0;
    const scope = p.form || d;
    const candidates = us ? [] : [...scope.querySelectorAll('input[autocomplete=username], input[type=email], input[name*=username i], input[name*=email i]')];
    const fallback = us || candidates.length ? candidates : [...scope.querySelectorAll('input[type=text], input:not([type])')];
    if (!us && fallback.length > 1) throw 0;
    const u = us ? d.querySelector(us) : fallback[0] || null;
    if (us && !u) throw 0;
    if (u && (!(u instanceof HTMLInputElement) || u.disabled || !u.isConnected)) throw 0;
    if (ss && (!s || s.disabled || !s.isConnected)) throw 0;
    const f = p.form;
    if (u && u.form !== f) throw 0;
    if (s && (!f || s.form !== f || !['submit','image'].includes(s.type))) throw 0;
    if (f && new URL(f.action || d.URL, d.baseURI).origin !== o) throw 0;
    if (s && new URL(s.hasAttribute('formaction') ? s.formAction : f.action || d.URL, d.baseURI).origin !== o) throw 0;
    return {p,u,s};
  }
  try {
    let {p,u,s} = inspect();
    if (password === null) return {ready:true};
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
    if (u) { set.call(u,username); u.dispatchEvent(new Event('input',{bubbles:true})); u.dispatchEvent(new Event('change',{bubbles:true})); }
    let fresh = inspect();
    if (fresh.p !== p || fresh.u !== u || fresh.s !== s) throw 0;
    set.call(p,password);
    p.dispatchEvent(new Event('input',{bubbles:true}));
    p.dispatchEvent(new Event('change',{bubbles:true}));
    fresh = inspect();
    if (fresh.p !== p || fresh.u !== u || fresh.s !== s) throw 0;
    if (s) s.click();
    return {ready:true,filled:true,submitted:!!s};
  } catch (_) { return {ready:false}; }
}"""


@dataclass(frozen=True)
class Selection:
    expected: str
    target: str | None
    username_selector: str | None
    password_selector: str
    submit_selector: str | None


class Browser:
    def __init__(self, endpoint: str, timeout: float):
        from websockets.sync.client import connect

        parts = urlsplit(endpoint)
        if parts.username or parts.password or parts.query or parts.fragment:
            raise Refused("Unsupported browser endpoint configuration")
        if parts.scheme in ("http", "https"):

            class NoRedirect(HTTPRedirectHandler):
                def redirect_request(
                    self,
                    req: Request,
                    fp: IO[bytes],
                    code: int,
                    msg: str,
                    headers: HTTPMessage,
                    newurl: str,
                ) -> None:
                    raise Refused("Browser endpoint redirects are unsupported")

            opener = build_opener(ProxyHandler({}), NoRedirect())
            with opener.open(
                endpoint.rstrip("/") + "/json/version", timeout=timeout
            ) as response:
                endpoint = text(
                    mapping(json.load(response)).get("webSocketDebuggerUrl")
                )
            resolved = urlsplit(endpoint)
            if (
                resolved.hostname != parts.hostname
                or resolved.port != parts.port
                or resolved.scheme != ("wss" if parts.scheme == "https" else "ws")
                or resolved.username
                or resolved.password
                or resolved.query
                or resolved.fragment
            ):
                raise Refused("Browser endpoint discovery mismatch")
        elif parts.scheme not in ("ws", "wss"):
            raise Refused("Unsupported browser endpoint configuration")
        # A private non-propagating logger prevents websockets DEBUG frame payloads.
        logger = logging.Logger(
            "hermes_browser_credentials.transport", level=logging.CRITICAL + 1
        )
        logger.propagate = False
        self.socket = connect(
            endpoint,
            proxy=None,
            logger=logger,
            open_timeout=timeout,
            close_timeout=timeout,
        )
        self.timeout = timeout
        self.counter = 0
        self.session: str | None = None
        self.document: str | None = None

    def close(self) -> None:
        self.socket.close()

    def call(self, method: str, params: dict[str, JSON]) -> dict[str, JSON]:
        self.counter += 1
        request: dict[str, JSON] = {
            "id": self.counter,
            "method": method,
            "params": params,
        }
        if self.session:
            request["sessionId"] = self.session
        self.socket.send(json.dumps(request))
        while True:
            response = mapping(json.loads(self.socket.recv(timeout=self.timeout)))
            if response.get("method") in (
                "Inspector.detached",
                "Runtime.executionContextsCleared",
                "Target.detachedFromTarget",
            ):
                raise Refused(
                    "Browser document changed; navigate and retry with the intended target"
                )
            if response.get("id") == self.counter:
                if "error" in response:
                    raise Refused("Browser operation refused or document became stale")
                return mapping(response.get("result"))

    def inspect(
        self,
        selection: Selection,
        username: str | None = None,
        password: str | None = None,
    ) -> dict[str, JSON]:
        args: list[JSON] = [
            selection.expected,
            selection.username_selector,
            selection.password_selector,
            selection.submit_selector,
            username,
            password,
        ]
        result = self.call(
            "Runtime.callFunctionOn",
            {
                "objectId": self.document,
                "functionDeclaration": FORM,
                "arguments": [{"value": value} for value in args],
                "returnByValue": True,
            },
        )
        if "exceptionDetails" in result:
            raise Refused("Browser document or login form changed")
        value = mapping(mapping(result.get("result")).get("value"))
        if value.get("ready") is not True:
            raise Refused("Origin, login form or submission destination rejected")
        return value

    def select(self, selection: Selection) -> None:
        targets = self.call("Target.getTargets", {}).get("targetInfos")
        if not isinstance(targets, list):
            raise Refused("Invalid browser targets")
        candidates: list[str] = []
        for raw in targets:
            target = mapping(raw)
            if target.get("type") != "page":
                continue
            target_id = text(target.get("targetId"))
            if selection.target and target_id != selection.target:
                continue
            try:
                expected = origin(text(target.get("url")))
            except Refused:
                continue
            if expected == selection.expected:
                candidates.append(target_id)
        if not candidates:
            raise Refused("Intended target missing or origin mismatch")
        matches: list[tuple[str, str]] = []
        for target_id in candidates:
            self.session = None
            attached = self.call(
                "Target.attachToTarget", {"targetId": target_id, "flatten": True}
            )
            self.session = text(attached.get("sessionId"))
            remote = self.call(
                "Runtime.evaluate", {"expression": "document", "returnByValue": False}
            )
            self.document = text(mapping(remote.get("result")).get("objectId"))
            try:
                self.inspect(selection)
            except Refused:
                if selection.target:
                    raise
                continue
            matches.append((self.session, self.document))
        if len(matches) != 1:
            raise Refused(
                "No unique intended login form; agent must supply exact target_id"
            )
        self.session, self.document = matches[0]
