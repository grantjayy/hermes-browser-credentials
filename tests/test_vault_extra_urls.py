"""Vault.read accepts KeePassXC extra URL fields and skips the Recycle Bin.

Runs against a disposable vault. Needs only pykeepass and the host's
``agent.secret_scope``; it does not need the CDP fixture in
``test_browser_credentials.py``.
"""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parent.parent
MASTER = "disposable-fixture-master"


def _vault_module():
    name = "hbc_extra_urls_fixture"
    if name not in sys.modules:
        package = types.ModuleType(name)
        package.__path__ = [str(PLUGIN)]
        sys.modules[name] = package
    return importlib.import_module(f"{name}.keepass")


@pytest.fixture
def vault(tmp_path: Path):
    from pykeepass import create_database
    from agent.secret_scope import reset_secret_scope, set_secret_scope

    path = tmp_path / "fixture.kdbx"
    db = create_database(str(path), password=MASTER)
    main = db.add_entry(
        db.root_group, "Fixture - user", "user", "disposable-a", url="https://payments.example.invalid/account/sign-in/"
    )
    main.set_custom_property("KP2A_URL_1", "https://id.payments.example.invalid/signin")
    main.set_custom_property("KP2A_URL_2", "not a url")
    stale = db.add_entry(
        db.root_group, "Old - user", "user", "disposable-b", url="https://old.example.invalid"
    )
    db.trash_entry(stale)
    db.add_entry(
        db.root_group, "Old - user", "user", "disposable-c", url="https://old.example.invalid"
    )
    db.save()
    token = set_secret_scope({"HERMES_KEEPASS_MASTER_PASSWORD": MASTER})
    try:
        yield _vault_module().Vault(path, None)
    finally:
        reset_secret_scope(token)


def test_extra_url_field_matches_exact_origin(vault) -> None:
    found = vault.read("https://id.payments.example.invalid", "Fixture - user", "user", None, {})
    assert found.password == "disposable-a"
    found = vault.read("https://payments.example.invalid", "Fixture - user", "user", None, {})
    assert found.password == "disposable-a"


def test_extra_url_field_is_not_a_wildcard(vault) -> None:
    refused = _vault_module().Refused
    with pytest.raises(refused):
        vault.read("https://evil.payments.example.invalid", "Fixture - user", "user", None, {})
    with pytest.raises(refused):
        vault.read("http://id.payments.example.invalid", "Fixture - user", "user", None, {})


def test_cross_origin_release_still_needs_configuration(vault) -> None:
    refused = _vault_module().Refused
    with pytest.raises(refused):
        vault.read("https://login.example.invalid", "Fixture - user", "user", "https://id.payments.example.invalid", {})
    allowed = {"https://id.payments.example.invalid": frozenset({"https://login.example.invalid"})}
    found = vault.read(
        "https://login.example.invalid", "Fixture - user", "user", "https://id.payments.example.invalid", allowed
    )
    assert found.password == "disposable-a"


def test_recycle_bin_entries_are_ignored(vault) -> None:
    found = vault.read("https://old.example.invalid", "Old - user", "user", None, {})
    assert found.password == "disposable-c"
