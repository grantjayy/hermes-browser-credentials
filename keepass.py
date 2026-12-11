"""Profile-local KeePass actions with serialized, atomic vault writes."""

from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Iterator
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import secrets
import string
import tempfile

from agent.secret_scope import get_secret
from pykeepass import PyKeePass
from pykeepass.entry import Entry

from .browser import Refused, origin


def _stored_origins(entry: Entry) -> set[str]:
    values = [entry.url or ""] + [
        value
        for key, value in entry.custom_properties.items()
        if key.startswith("KP2A_URL") and value
    ]
    origins: set[str] = set()
    for value in values:
        try:
            origins.add(origin(value))
        except Refused:
            continue
    return origins


def _ancestors(entry: Entry) -> Iterator[object]:
    group = entry.group
    while group is not None:
        yield group
        group = group.parentgroup


@dataclass(frozen=True, repr=False)
class Credential:
    username: str
    password: str


class Vault:
    def __init__(self, path: Path, keyfile: Path | None):
        self.path = path.resolve(strict=True)
        self.keyfile = keyfile

    @contextmanager
    def locked(self) -> Iterator[PyKeePass]:
        master = get_secret("HERMES_KEEPASS_MASTER_PASSWORD")
        if not master:
            raise Refused("Configure the profile KeePass master password secret")
        descriptor = os.open(
            str(self.path) + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield PyKeePass(
                str(self.path),
                password=master,
                keyfile=str(self.keyfile) if self.keyfile else None,
            )
        finally:
            os.close(descriptor)

    def read(
        self,
        expected: str,
        title: str | None,
        username: str | None,
        credential_url: str | None,
        allowed_login_origins: dict[str, frozenset[str]],
    ) -> Credential:
        with self.locked() as database:
            matches: list[Entry] = []
            requested = origin(credential_url) if credential_url else expected
            recycle = database.recyclebin_group
            for entry in database.entries:
                if title is not None and entry.title != title:
                    continue
                if username is not None and entry.username != username:
                    continue
                if recycle is not None and recycle in _ancestors(entry):
                    continue
                # The main URL plus KeePassXC's additional URL fields (KP2A_URL*),
                # each still compared as an exact origin.
                if requested not in _stored_origins(entry):
                    continue
                stored = requested
                # Caller hints select an account; only operator configuration can
                # authorize releasing it to a different login origin.
                if stored != expected and not (
                    title
                    and username
                    and credential_url
                    and expected in allowed_login_origins.get(stored, frozenset())
                ):
                    continue
                matches.append(entry)
            if len(matches) != 1 or not matches[0].password:
                raise Refused(
                    "No unique KeePass login matches the origin and account hints"
                )
            return Credential(matches[0].username or "", matches[0].password)

    def create(
        self,
        title: str,
        username: str,
        url: str,
        group_path: str,
        length: int,
        update: bool,
        notes: str | None,
        tags: list[str] | None,
    ) -> bool:
        expected = origin(url)
        with self.locked() as database:
            matches: list[Entry] = []
            for entry in database.entries:
                if (entry.username or "").casefold() != username.casefold():
                    continue
                same_title = (entry.title or "").casefold() == title.casefold()
                try:
                    same_origin = origin(entry.url or "") == expected
                except Refused:
                    same_origin = False
                if same_title or same_origin:
                    matches.append(entry)
            if len(matches) > 1 or (matches and not update):
                raise Refused(
                    "Matching login exists; explicit update_existing is required for a unique entry"
                )
            groups = [
                string.ascii_lowercase,
                string.ascii_uppercase,
                string.digits,
                "-._~!+,:;=@%",
            ]
            characters = [secrets.choice(group) for group in groups]
            characters.extend(
                secrets.choice("".join(groups)) for _ in range(length - len(characters))
            )
            secrets.SystemRandom().shuffle(characters)
            password = "".join(characters)
            if matches:
                entry = matches[0]
                entry.title, entry.username, entry.url, entry.password = (
                    title,
                    username,
                    url,
                    password,
                )
            else:
                group = database.root_group
                for name in group_path.split("/"):
                    children = [
                        child for child in group.subgroups if child.name == name
                    ]
                    if len(children) > 1:
                        raise Refused("Ambiguous KeePass destination group")
                    group = children[0] if children else database.add_group(group, name)
                entry = database.add_entry(group, title, username, password, url=url)
            if notes is not None:
                entry.notes = notes
            if tags is not None:
                entry.tags = tags
            # KeePassDX writes Meta/HeaderHash. pykeepass does not update it, so
            # Android KeePass apps report the saved file as corrupt. Drop it.
            meta = database.tree.find("Meta")
            stale_hash = meta.find("HeaderHash") if meta is not None else None
            if stale_hash is not None:
                meta.remove(stale_hash)
            # Save beside the vault and replace only after successful serialization.
            fd, temporary = tempfile.mkstemp(prefix=".keepass-", dir=self.path.parent)
            try:
                os.close(fd)
                database.save(temporary)
                with open(temporary, "rb") as stream:
                    os.fsync(stream.fileno())
                os.replace(temporary, self.path)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            return not matches
