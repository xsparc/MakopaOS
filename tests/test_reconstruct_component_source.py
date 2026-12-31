"""Real Git-object reconstruction and Linux no-follow staging regressions."""

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/reconstruct_component_source.py"
SPEC = importlib.util.spec_from_file_location("reconstruct_component_source", SCRIPT)
source = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = source
SPEC.loader.exec_module(source)


class ReconstructionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.git("init", "--quiet")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")
        self.fixture = self.repository / "fixtures/console-component"
        self.fixture.mkdir(parents=True)
        (self.fixture / "main.rs").write_bytes(b"pub fn fixture() {}\n")
        (self.fixture / "run.sh").write_bytes(b"#!/bin/sh\nexit 0\n")
        (self.fixture / "z").mkdir()
        (self.fixture / "z/empty.txt").write_bytes(b"")
        self.git("add", ".")
        self.git("update-index", "--chmod=+x", "fixtures/console-component/run.sh")
        self.git("commit", "--quiet", "-m", "Fixture")
        self.revision = self.git("rev-parse", "HEAD").decode().strip()
        self.manifest_bytes = self.make_manifest()
        self.manifest = source.parse_manifest(self.manifest_bytes)

    def git(self, *args, data=None):
        environment = os.environ.copy()
        environment["GIT_CONFIG_COUNT"] = "0"
        environment["GIT_CONFIG_NOSYSTEM"] = "1"
        environment["GIT_CONFIG_GLOBAL"] = os.devnull
        result = subprocess.run(
            ["git", "-c", "core.hooksPath=" + os.devnull, *args],
            cwd=self.repository,
            env=environment,
            input=data,
            capture_output=True,
            check=True,
        )
        return result.stdout

    def test_compare_inventories_without_materializing(self):
        left, right = self.root / "before", self.root / "after"
        left.write_bytes(self.manifest_bytes)

        def compare(data, code):
            right.write_bytes(data)
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT.with_name("compare_source_manifests.py")),
                    str(left),
                    str(right),
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(left.read_bytes(), self.manifest_bytes)
            self.assertEqual(right.read_bytes(), data)
            return result.stdout

        self.assertEqual(
            json.loads(compare(self.manifest_bytes, 0)),
            {"changes": {}, "tree_changed": False},
        )
        (self.fixture / "z/empty.txt").unlink()
        (self.fixture / "extra").write_bytes(b"new")
        (self.fixture / "main.rs").write_bytes(b"changed")
        self.git("add", ".")
        self.git("update-index", "--chmod=-x", "fixtures/console-component/run.sh")
        self.git("update-index", "--chmod=+x", "fixtures/console-component/main.rs")
        self.git("commit", "--quiet", "-m", "changed")
        new = self.make_manifest()
        self.assertEqual(
            json.loads(compare(new, 1)),
            {
                "tree_changed": True,
                "changes": {
                    "extra": ["added"],
                    "main.rs": ["content", "100644->100755"],
                    "run.sh": ["100755->100644"],
                    "z/empty.txt": ["removed"],
                },
            },
        )
        self.assertEqual(compare(new[:-1], 2), b"")
        self.assertEqual(compare(new.replace(b"console-component", b"other"), 2), b"")

    def make_manifest(self):
        tree = self.git("rev-parse", "HEAD:fixtures/console-component").decode().strip()
        records = self.git("ls-tree", "-rz", "-l", tree)[:-1].split(b"\0")
        lines = []
        for record in records:
            head, path = record.split(b"\t")
            mode, kind, oid, _size = head.split()
            content = (
                self.git("cat-file", "blob", oid.decode()) if kind == b"blob" else b""
            )
            lines.append(
                mode.decode()
                + " "
                + str(len(content))
                + " "
                + hashlib.sha256(content).hexdigest()
                + " "
                + path.decode()
            )
        return (
            "schema=makopa-source-manifest-v1\nrepository=git+https://github.com/xsparc/MakopaOS\n"
            "tree-path=fixtures/console-component\ngit-tree-sha1="
            + tree
            + "\nfile-count="
            + str(len(lines))
            + "\n"
            + "\n".join(sorted(lines, key=lambda line: line.split(" ", 3)[3]))
            + "\n"
        ).encode()

    def reconstruct(self, manifest=None, revision=None):
        return source.reconstruct(
            self.repository, revision or self.revision, manifest or self.manifest
        )

    def test_producer_ignores_dirty_files_and_roundtrips_executable_and_empty(self):
        (self.fixture / "run.sh").unlink()
        (self.fixture / "main.rs").write_bytes(b"private")
        (self.fixture / "extra").write_bytes(b"untracked")
        data = source.create_manifest(
            self.repository, self.revision, self.manifest.subtree
        )
        self.assertEqual(data, self.manifest_bytes)
        self.assertEqual(self.reconstruct(source.parse_manifest(data))[-1], b"")

    def test_producer_rejects_symbolic_revision_unsafe_path_and_oversize(self):
        for rev, path in (
            ("HEAD", self.manifest.subtree),
            (self.revision, "../escape"),
            (self.revision, "fixtures/console-component/main.rs"),
        ):
            with self.subTest(path=path), self.assertRaises(source.Rejection):
                source.create_manifest(self.repository, rev, path)
        with (
            mock.patch.object(source, "MAX_TOTAL", 1),
            self.assertRaises(source.Rejection),
        ):
            source.create_manifest(
                self.repository, self.revision, self.manifest.subtree
            )

    def test_manifest_publication_failure_and_retry(self):
        output = self.root / "candidate"
        for action in ("fsync", "link"):
            with (
                self.subTest(action=action),
                mock.patch.object(source.os, action, side_effect=OSError("injected")),
                self.assertRaises(OSError),
            ):
                source.publish_manifest(output, self.manifest_bytes)
            self.assertFalse(output.exists())
            self.assertEqual(list(self.root.glob(".inventory-*")), [])
        source.publish_manifest(output, self.manifest_bytes)
        self.assertEqual(output.read_bytes(), self.manifest_bytes)

    def test_manifest_published_only_after_sync_preserves_racing_file(self):
        output = self.root / "candidate"

        def concurrent_writer(_descriptor):
            self.assertFalse(output.exists())
            output.write_bytes(b"existing")

        with (
            mock.patch.object(source.os, "fsync", concurrent_writer),
            self.assertRaises(FileExistsError),
        ):
            source.publish_manifest(output, self.manifest_bytes)
        self.assertEqual(output.read_bytes(), b"existing")
        self.assertEqual(list(self.root.glob(".inventory-*")), [])

    def test_manifest_cli_preserves_existing_file(self):
        output = self.root / "manifest"
        args = [
            sys.executable,
            str(SCRIPT.with_name("create_source_manifest.py")),
            "--repository",
            str(self.repository),
            "--revision",
            self.revision,
            "--subtree",
            self.manifest.subtree,
            "--output",
            str(output),
        ]
        subprocess.run(args, check=True, timeout=20)
        self.assertEqual(output.read_bytes(), self.manifest_bytes)
        output.write_bytes(b"keep")
        result = subprocess.run(args, check=False, timeout=20, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(output.read_bytes(), b"keep")
        self.assertEqual(result.stderr.strip(), b"io")

    def test_exact_committed_bytes_ignore_checkout_and_git_environment(self):
        (self.fixture / "main.rs").write_bytes(
            b"modified checkout must not enter staging"
        )
        (self.fixture / "private.txt").write_bytes(b"untracked must not enter staging")
        (self.repository / ".git/info/exclude").write_text("private.txt\n")
        with mock.patch.dict(
            os.environ,
            {
                "GIT_DIR": str(self.root / "wrong"),
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "bad",
                "GIT_CONFIG_VALUE_0": "bad",
                "SECRET_TEST_VALUE": "private",
            },
        ):
            contents = self.reconstruct()
            self.assertNotIn("SECRET_TEST_VALUE", source.clean_environment())
        self.assertEqual(
            contents, (b"pub fn fixture() {}\n", b"#!/bin/sh\nexit 0\n", b"")
        )

    def test_replace_refs_cannot_substitute_bytes(self):
        original = (
            self.git("rev-parse", "HEAD:fixtures/console-component/main.rs")
            .decode()
            .strip()
        )
        replacement = (
            self.git("hash-object", "-w", "--stdin", data=b"replaced").decode().strip()
        )
        self.git("replace", original, replacement)
        self.assertEqual(self.reconstruct()[0], b"pub fn fixture() {}\n")

    def test_manifest_digest_size_mode_path_and_tree_mutations_fail(self):
        mutations = [
            self.manifest_bytes.replace(
                self.manifest.entries[0].digest.encode(), b"0" * 64
            ),
            self.manifest_bytes.replace(b"100644 20 ", b"100644 18 "),
            self.manifest_bytes.replace(b"100644", b"100755", 1),
            self.manifest_bytes.replace(b"main.rs", b"other.rs"),
            self.manifest_bytes.replace(self.manifest.tree.encode(), b"0" * 40),
            self.manifest_bytes.replace(
                b"tree-path=fixtures/console-component", b"tree-path=fixtures/absent"
            ),
        ]
        for data in mutations:
            with self.subTest(data=data), self.assertRaises(source.Rejection):
                self.reconstruct(source.parse_manifest(data))

    def test_explicit_revision_required(self):
        for revision in ("HEAD", "--help", "0" * 40, self.manifest.tree):
            with self.subTest(revision=revision), self.assertRaises(source.Rejection):
                self.reconstruct(revision=revision)

    def test_exact_line_delimiters_and_aggregate_bounds(self):
        for delimiter in (b"\v", b"\f", b"\x1c", b"\x1d", b"\x1e"):
            with self.subTest(delimiter=delimiter), self.assertRaises(source.Rejection):
                source.parse_manifest(self.manifest_bytes.replace(b"\n", delimiter, 1))
        header = self.manifest_bytes.split(b"file-count=")[0]
        digest = hashlib.sha256(b"").hexdigest()
        good = (
            header
            + b"file-count=256\n"
            + "".join(
                "100644 4096 " + digest + " f" + str(i).zfill(3) + "\n"
                for i in range(256)
            ).encode()
        )
        self.assertEqual(len(source.parse_manifest(good).entries), 256)
        with self.assertRaises(source.Rejection):
            source.parse_manifest(good.replace(b"4096", b"4097"))
        for paths in (("a", "a/b"), ("a", "a"), ("b", "a"), ("a" * 129, "z")):
            data = (
                header
                + b"file-count=2\n"
                + "".join("100644 0 " + digest + " " + p + "\n" for p in paths).encode()
            )
            with self.subTest(paths=paths), self.assertRaises(source.Rejection):
                source.parse_manifest(data)

    def test_complete_inventory_required(self):
        (self.fixture / "extra.rs").write_bytes(b"extra")
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "Extra")
        revision = self.git("rev-parse", "HEAD").decode().strip()
        tree = self.git("rev-parse", "HEAD:fixtures/console-component").decode().strip()
        manifest = source.parse_manifest(
            self.manifest_bytes.replace(self.manifest.tree.encode(), tree.encode())
        )
        with self.assertRaises(source.Rejection):
            self.reconstruct(manifest, revision)

    def test_symlink_and_gitlink_modes_rejected(self):
        for mode, oid in (
            (
                "120000",
                self.git("hash-object", "-w", "--stdin", data=b"main.rs")
                .decode()
                .strip(),
            ),
            ("160000", self.revision),
        ):
            self.git(
                "update-index",
                "--add",
                "--cacheinfo",
                mode + "," + oid + ",fixtures/console-component/evil",
            )
            self.git("commit", "--quiet", "-m", "Forbidden mode")
            revision = self.git("rev-parse", "HEAD").decode().strip()
            tree = (
                self.git("rev-parse", "HEAD:fixtures/console-component")
                .decode()
                .strip()
            )
            entries = (
                source.Entry("100644", 0, hashlib.sha256(b"").hexdigest(), "evil"),
                *self.manifest.entries,
            )
            with self.assertRaises(source.Rejection):
                self.reconstruct(
                    source.Manifest(self.manifest.subtree, tree, entries), revision
                )

    def test_canonical_grammar_and_bounds(self):
        for data in (
            b"",
            self.manifest_bytes[:-1],
            self.manifest_bytes + b"\n",
            self.manifest_bytes.replace(b"\n", b"\r\n"),
            self.manifest_bytes.replace(b"main.rs", b"../main.rs"),
            self.manifest_bytes.replace(b"main.rs", b".git/config"),
            self.manifest_bytes.replace(b"file-count=3", b"file-count=03"),
            self.manifest_bytes.replace(b"100644 20 ", b"100644 262145 "),
            self.manifest_bytes.replace(b"file-count=3", b"file-count=" + b"9" * 5000),
            self.manifest_bytes.replace(
                b"repository=git+https://github.com/xsparc/MakopaOS",
                b"repository=other",
            ),
            b"x" * 65537,
        ):
            with self.subTest(data=data[:100]), self.assertRaises(source.Rejection):
                source.parse_manifest(data)

    def test_process_output_and_deadline_bounds(self):
        for code, limit, timeout in (
            ("import sys;sys.stdout.write('x'*8192)", 32, 5),
            ("import time;time.sleep(5)", 32, 0.1),
        ):
            with self.assertRaises(source.Rejection):
                source.bounded_process(
                    [sys.executable, "-c", code],
                    limit=limit,
                    timeout=timeout,
                    environment=source.clean_environment(),
                    cwd=self.root,
                )

    def test_snapshot_binds_provenance_as_well_as_blob_digests(self):
        path = self.root / "manifest"
        path.write_bytes(
            source.create_manifest(
                self.repository, self.revision, self.manifest.subtree
            )
        )
        raw = source.checked_snapshot(path, self.manifest)
        for changed in (
            raw.replace(b"fixtures/console-component", b"fixtures/other"),
            raw.replace(self.manifest.tree.encode(), b"1" * 40),
        ):
            path.write_bytes(changed)
            self.assertEqual(
                source.parse_manifest(changed).entries, self.manifest.entries
            )
            with self.assertRaisesRegex(source.Rejection, "manifest-changed"):
                source.checked_snapshot(path, self.manifest)
        self.assertEqual(raw, self.manifest_bytes)
        with self.assertRaises(source.Rejection):
            source.checked_snapshot(self.root, self.manifest)

    def test_linux_checker_reads_private_snapshot_after_caller_path_changes(self):
        from unittest.mock import patch

        checker = self.checker()
        path = self.root / "manifest.txt"
        path.write_bytes(self.manifest_bytes)
        output = self.root / "verified"
        original = source.bounded_process
        contents = self.reconstruct()
        snapshots = []

        def change_path(command, **kwargs):
            path.write_bytes(b"replaced")
            snapshot = Path(command[command.index("--manifest") + 1])
            self.assertNotEqual(snapshot, path)
            self.assertEqual(snapshot.read_bytes(), self.manifest_bytes)
            self.assertEqual(snapshot.parent.stat().st_mode & 0o077, 0)
            snapshots.append(snapshot)
            return original(command, **kwargs)

        with patch.object(source, "bounded_process", side_effect=change_path):
            source.stage_and_verify(output, path, self.manifest, contents, checker)
        self.assertEqual(len(snapshots), 1)
        self.assertFalse(snapshots[0].parent.exists())
        self.assertEqual(path.read_bytes(), b"replaced")
        self.assertEqual((output / "main.rs").read_bytes(), contents[0])

    def checker(self):
        if sys.platform != "linux":
            self.skipTest(
                "Descriptor-relative staging is Linux-only; CI runs the complete integration gate."
            )
        if "MAKOPA_SOURCE_CHECKER" not in os.environ:
            self.skipTest(
                "Run the post-build integration gate with MAKOPA_SOURCE_CHECKER."
            )
        checker = Path(os.environ["MAKOPA_SOURCE_CHECKER"]).resolve()
        self.assertTrue(checker.is_file())
        return checker

    def test_linux_staging_independent_readback_and_no_overwrite(self):
        checker = self.checker()
        manifest_path = self.root / "manifest.txt"
        manifest_path.write_bytes(self.manifest_bytes)
        output = self.root / "staged"
        source.stage_and_verify(
            output, manifest_path, self.manifest, self.reconstruct(), checker
        )
        self.assertEqual((output / "main.rs").read_bytes(), b"pub fn fixture() {}\n")
        self.assertEqual((output / "run.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual(
            sorted(path.name for path in output.iterdir()), ["main.rs", "run.sh", "z"]
        )
        self.assertEqual((output / "z/empty.txt").read_bytes(), b"")
        with self.assertRaises(FileExistsError):
            source.stage_and_verify(
                output, manifest_path, self.manifest, self.reconstruct(), checker
            )
        self.assertEqual((output / "main.rs").read_bytes(), b"pub fn fixture() {}\n")
        # Independent checker must reject an extra file and a changed source.
        (output / "extra").write_bytes(b"extra")
        result = subprocess.run(
            [
                str(checker),
                "--manifest",
                str(manifest_path),
                "--source-root",
                str(output),
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        (output / "extra").unlink()
        (output / "main.rs").write_bytes(b"changed")
        result = subprocess.run(
            [
                str(checker),
                "--manifest",
                str(manifest_path),
                "--source-root",
                str(output),
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)

    def test_linux_checker_disagreement_rolls_back(self):
        checker = self.checker()
        manifest_path = self.root / "manifest.txt"
        manifest_path.write_bytes(self.manifest_bytes)
        from unittest.mock import patch

        original = source.bounded_process

        def corrupt_staged_file(command, **kwargs):
            (output / "main.rs").write_bytes(b"changed")
            return original(command, **kwargs)

        output = self.root / "staged"
        contents = self.reconstruct()
        with (
            patch.object(source, "bounded_process", side_effect=corrupt_staged_file),
            self.assertRaises(source.Rejection),
        ):
            source.stage_and_verify(
                output, manifest_path, self.manifest, contents, checker
            )
        self.assertFalse(output.exists())
        self.assertEqual(
            (self.fixture / "main.rs").read_bytes(), b"pub fn fixture() {}\n"
        )

    def test_linux_cli_and_existing_symlink(self):
        checker = self.checker()
        manifest_path = self.root / "manifest.txt"
        manifest_path.write_bytes(self.manifest_bytes)
        output = self.root / "staged"
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--repository",
                str(self.repository),
                "--revision",
                self.revision,
                "--manifest",
                str(manifest_path),
                "--output",
                str(output),
                "--checker",
                str(checker),
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'"admission_authority":false', result.stdout)
        link = self.root / "link"
        link.symlink_to(output, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            source.stage_and_verify(
                link, manifest_path, self.manifest, self.reconstruct(), checker
            )
        self.assertTrue((output / "main.rs").is_file())


if __name__ == "__main__":
    unittest.main()
