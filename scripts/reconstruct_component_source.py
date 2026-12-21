#!/usr/bin/env python3
"""Reconstruct the OS041A manifest from committed objects, never checkout bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

MAX_MANIFEST = 65536
MAX_FILE = 262144
MAX_TOTAL = 1048576
MAX_FILES = 256
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DECIMAL = re.compile(r"0|[1-9][0-9]*")


class Rejection(ValueError):
    """A categorical, path-free failure suitable for public evidence."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise Rejection(code)


def valid_path(value: str) -> None:
    require(
        0 < len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9._/-]+", value) is not None,
        "path",
    )
    require(
        all(
            part not in ("", ".", "..") and part.lower() != ".git"
            for part in value.split("/")
        ),
        "path",
    )


@dataclass(frozen=True)
class Entry:
    mode: str
    length: int
    digest: str
    path: str


@dataclass(frozen=True)
class Manifest:
    subtree: str
    tree: str
    entries: tuple[Entry, ...]


def parse_manifest(data: bytes) -> Manifest:
    require(0 < len(data) <= MAX_MANIFEST and data.isascii(), "manifest")
    require(
        data.endswith(b"\n")
        and not data.endswith(b"\n\n")
        and b"\r" not in data
        and b"\0" not in data,
        "manifest",
    )
    lines = data[:-1].decode("ascii").split("\n")
    require(
        len(lines) >= 6
        and lines[:2]
        == [
            "schema=makopa-source-manifest-v1",
            "repository=git+https://github.com/xsparc/MakopaOS",
        ],
        "manifest",
    )
    require(
        lines[2].startswith("tree-path=")
        and lines[3].startswith("git-tree-sha1=")
        and lines[4].startswith("file-count="),
        "manifest",
    )
    subtree, tree, count_text = lines[2][10:], lines[3][14:], lines[4][11:]
    valid_path(subtree)
    require(
        HEX40.fullmatch(tree) is not None
        and len(count_text) <= 3
        and DECIMAL.fullmatch(count_text) is not None,
        "manifest",
    )
    count = int(count_text)
    require(1 <= count <= MAX_FILES and len(lines) == count + 5, "count")
    entries: list[Entry] = []
    for line in lines[5:]:
        fields = line.split(" ")
        require(len(fields) == 4, "manifest")
        mode, length_text, digest, path = fields
        require(
            mode in ("100644", "100755")
            and len(length_text) <= 6
            and DECIMAL.fullmatch(length_text) is not None
            and HEX64.fullmatch(digest) is not None,
            "manifest",
        )
        valid_path(path)
        require(not entries or entries[-1].path < path, "order")
        require(not any(path.startswith(entry.path + "/") for entry in entries), "path")
        length = int(length_text)
        require(length <= MAX_FILE, "size")
        entries.append(Entry(mode, length, digest, path))
    require(sum(entry.length for entry in entries) <= MAX_TOTAL, "size")
    return Manifest(subtree, tree, tuple(entries))


def bounded_process(
    arguments: list[str],
    *,
    limit: int,
    timeout: float,
    environment: dict[str, str],
    cwd: Path,
) -> bytes:
    """Bound stdout while reading; stderr is discarded, and failures are categorical."""
    require(timeout > 0, "timeout")
    result: list[bytes] = []
    failure: list[Exception] = []
    with subprocess.Popen(
        arguments,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        stdout = process.stdout
        assert stdout is not None

        def read() -> None:
            try:
                result.append(stdout.read(limit + 1))
            except OSError as error:
                failure.append(error)

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        deadline = time.monotonic() + timeout
        try:
            reader.join(timeout)
            require(not reader.is_alive(), "timeout")
            require(not failure and len(result) == 1, "process")
            require(len(result[0]) <= limit, "output-limit")
            try:
                code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as error:
                raise Rejection("timeout") from error
            require(code == 0, "process")
            return result[0]
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            reader.join()


def clean_environment() -> dict[str, str]:
    # Preserve only the Windows loader's required host directory, never Git or credentials.
    environment = {
        name: os.environ[name]
        for name in ("SystemRoot", "WINDIR")
        if name in os.environ
    }
    environment.update(
        {
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_COUNT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_ALLOW_PROTOCOL": "",
        }
    )
    return environment


def reconstruct(
    repository: Path, revision: str, manifest: Manifest
) -> tuple[bytes, ...]:
    return _committed_tree(repository, revision, manifest.subtree, manifest)[1]


def create_manifest(repository: Path, revision: str, subtree: str) -> bytes:
    """Produce unsigned review input from a committed subtree."""
    manifest, _ = _committed_tree(repository, revision, subtree, None)
    lines = [
        "schema=makopa-source-manifest-v1",
        "repository=git+https://github.com/xsparc/MakopaOS",
        f"tree-path={subtree}",
        f"git-tree-sha1={manifest.tree}",
        f"file-count={len(manifest.entries)}",
        *(f"{e.mode} {e.length} {e.digest} {e.path}" for e in manifest.entries),
    ]
    data = ("\n".join(lines) + "\n").encode("ascii")
    require(parse_manifest(data) == manifest, "roundtrip")
    return data


def _committed_tree(
    repository: Path, revision: str, subtree: str, expected: Manifest | None
) -> tuple[Manifest, tuple[bytes, ...]]:
    valid_path(subtree)
    require(HEX40.fullmatch(revision) is not None, "revision")
    git = shutil.which("git")
    require(git is not None, "git-unavailable")
    deadline = time.monotonic() + 60
    environment = clean_environment()

    def command(*arguments: str, limit: int = MAX_MANIFEST) -> bytes:
        return bounded_process(
            [
                str(git),
                "--no-pager",
                "--no-replace-objects",
                "-c",
                "protocol.allow=never",
                "-c",
                "credential.helper=",
                "-c",
                "core.hooksPath=" + os.devnull,
                *arguments,
            ],
            limit=limit,
            timeout=min(10, deadline - time.monotonic()),
            environment=environment,
            cwd=repository,
        )

    require(
        command("rev-parse", "--show-object-format", limit=32) == b"sha1\n",
        "object-format",
    )
    require(command("cat-file", "-t", revision, limit=32) == b"commit\n", "revision")
    tree = command("rev-parse", "--verify", revision + ":" + subtree, limit=64).strip()
    require(re.fullmatch(rb"[0-9a-f]{40}", tree) is not None, "tree")
    tree_id = tree.decode("ascii")
    if expected is not None:
        require(tree_id == expected.tree, "tree")
    require(command("cat-file", "-t", tree_id, limit=32) == b"tree\n", "tree")
    listing = command("ls-tree", "-r", "-z", "-l", "--full-tree", tree_id)
    require(listing.endswith(b"\0"), "inventory")
    records = listing[:-1].split(b"\0")
    require(1 <= len(records) <= MAX_FILES, "inventory")
    if expected is not None:
        require(len(records) == len(expected.entries), "inventory")
    actual: dict[str, tuple[str, int, str]] = {}
    for record in records:
        try:
            header, raw_path = record.split(b"\t", 1)
            mode, kind, oid, size_text = header.decode("ascii").split()
            path = raw_path.decode("ascii")
        except (ValueError, UnicodeError) as error:
            raise Rejection("inventory") from error
        valid_path(path)
        require(
            mode in ("100644", "100755")
            and kind == "blob"
            and HEX40.fullmatch(oid) is not None,
            "object-type",
        )
        require(
            len(size_text) <= 6
            and DECIMAL.fullmatch(size_text) is not None
            and int(size_text) <= MAX_FILE
            and path not in actual,
            "inventory",
        )
        actual[path] = (mode, int(size_text), oid)
    require(sum(size for _, size, _ in actual.values()) <= MAX_TOTAL, "size")
    if expected is not None:
        require(
            sorted(actual) == [entry.path for entry in expected.entries], "inventory"
        )
    result: list[bytes] = []
    entries: list[Entry] = []
    for index, path in enumerate(sorted(actual)):
        mode, size, oid = actual[path]
        if expected is not None:
            entry = expected.entries[index]
            require((mode, size) == (entry.mode, entry.length), "inventory")
        content = command("cat-file", "blob", oid, limit=size)
        require(len(content) == size, "size")
        digest = hashlib.sha256(content).hexdigest()
        if expected is not None:
            require(digest == expected.entries[index].digest, "digest")
        entries.append(Entry(mode, size, digest, path))
        result.append(content)
    return Manifest(subtree, tree_id, tuple(entries)), tuple(result)


def publish_manifest(path: Path, data: bytes) -> None:
    """Publish already validated inventory bytes in a trusted, stable directory."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".inventory-", delete=False
        ) as pending:
            temporary = pending.name
            pending.write(data)
            pending.flush()
            os.fsync(pending.fileno())
        # Exclusive installation keeps a concurrent producer's result intact.
        os.link(temporary, path)
    finally:
        # A cleanup error cannot reverse a successful publication.
        if temporary is not None:
            with suppress(OSError):
                os.unlink(temporary)


def read_manifest_bytes(path: Path) -> bytes:
    require(stat.S_ISREG(path.lstat().st_mode), "manifest-type")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "manifest-type")
        return stream.read(MAX_MANIFEST + 1)


def checked_snapshot(path: Path, expected: Manifest) -> bytes:
    raw = read_manifest_bytes(path)
    require(parse_manifest(raw) == expected, "manifest-changed")
    return raw


def stage_and_verify(
    output: Path,
    manifest_path: Path,
    manifest: Manifest,
    contents: tuple[bytes, ...],
    checker: Path,
) -> None:
    require(
        sys.platform == "linux"
        and hasattr(os, "O_NOFOLLOW")
        and os.open in os.supports_dir_fd,
        "unsupported-staging-platform",
    )
    raw = checked_snapshot(manifest_path, manifest)
    require(len(contents) == len(manifest.entries), "inventory")
    # The caller owns a stable parent; each child walk is descriptor-relative and no-follow.
    parent = output.parent.resolve(strict=True)
    output = parent / output.name
    require(output.name not in ("", ".", ".."), "output")
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created = False
    try:
        os.mkdir(output.name, 0o700, dir_fd=parent_fd)
        created = True
        root_fd = os.open(
            output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd
        )
        try:
            for entry, content in zip(manifest.entries, contents, strict=True):
                valid_path(entry.path)
                require(entry.mode in ("100644", "100755"), "mode")
                require(
                    len(content) == entry.length
                    and hashlib.sha256(content).hexdigest() == entry.digest,
                    "digest",
                )
                directory_fd = os.dup(root_fd)
                try:
                    parts = entry.path.split("/")
                    for part in parts[:-1]:
                        try:
                            os.mkdir(part, 0o700, dir_fd=directory_fd)
                        except FileExistsError:
                            pass
                        next_fd = os.open(
                            part,
                            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory_fd,
                        )
                        os.close(directory_fd)
                        directory_fd = next_fd
                    fd = os.open(
                        parts[-1],
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        0o600,
                        dir_fd=directory_fd,
                    )
                    with os.fdopen(fd, "wb") as file:
                        file.write(content)
                        os.fchmod(
                            file.fileno(), 0o755 if entry.mode == "100755" else 0o644
                        )
                finally:
                    os.close(directory_fd)
        finally:
            os.close(root_fd)
        # Reuse the independently implemented Rust grammar and inventory checker.
        # Do not let a second lookup of the caller's path select different
        # provenance for the independent Rust read-back.
        with tempfile.TemporaryDirectory(dir=parent) as private:
            snapshot = Path(private) / "manifest"
            with snapshot.open("xb") as stream:
                stream.write(raw)
            report = bounded_process(
                [
                    str(checker.resolve(strict=True)),
                    "--manifest",
                    str(snapshot),
                    "--source-root",
                    str(output),
                ],
                limit=1024,
                timeout=10,
                environment=clean_environment(),
                cwd=parent,
            )
        require(
            report
            == b'{"schema_version":1,"scope":"os041a-source-inventory-v1","status":"pass","admission_authority":false}\n',
            "checker",
        )
    except BaseException:
        if created:
            shutil.rmtree(output.name, dir_fd=parent_fd)
        raise
    finally:
        os.close(parent_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument(
        "--revision",
        required=True,
        help="Expected complete lowercase SHA-1 commit ID; no symbolic refs",
    )
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--checker",
        required=True,
        type=Path,
        help="Trusted built makopa-source-inventory binary",
    )
    args = parser.parse_args(argv)
    try:
        require(sys.platform == "linux", "unsupported-staging-platform")
        manifest = parse_manifest(read_manifest_bytes(args.manifest))
        contents = reconstruct(args.repository, args.revision, manifest)
        stage_and_verify(args.output, args.manifest, manifest, contents, args.checker)
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "scope": "os041a-source-reconstruction-v1",
                    "status": "pass",
                    "admission_authority": False,
                    "file_count": len(manifest.entries),
                    "byte_count": sum(entry.length for entry in manifest.entries),
                },
                separators=(",", ":"),
            )
        )
        return 0
    except (OSError, Rejection) as error:
        code = str(error) if isinstance(error, Rejection) else "io"
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "scope": "os041a-source-reconstruction-v1",
                    "status": "fail",
                    "admission_authority": False,
                    "error": code,
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
