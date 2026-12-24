import hashlib
import importlib.util
import io
import json
import subprocess
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("offline", Path(__file__).with_name("offline-preview.py"))
offline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(offline)
SOURCE = "a" * 40
ROOT = f"acp-offline-preview-{SOURCE}-linux-amd64"


class ArchiveTests(unittest.TestCase):
    def make_archive(self, parent, change=None):
        archive = parent / (ROOT + ".tar.gz")
        files = {
            "README.md": b"fixture, not executable",
            "BUILD-INFO.txt": (f"tested_commit={SOURCE}\nsource_head={SOURCE}\n"
                f"tree={'b' * 40}\nplatform=linux/amd64\npreview_version=preview-{SOURCE}\n"
                "build_date=2026-12-24T00:00:00Z\nproduction=false\n").encode(),
            "bin/acp-goal": b"fixture",
            "bin/agent-control-panel": b"fixture",
            "docs/examples/issue-goal.example.json": b"{}\n",
        }
        files["SHA256SUMS"] = "".join(
            f"{hashlib.sha256(files[p]).hexdigest()}  ./{p}\n" for p in sorted(files)).encode()
        if change == "checksum":
            files["README.md"] = b"changed after manifest"
        if change == "metadata":
            files["BUILD-INFO.txt"] = files["BUILD-INFO.txt"].replace(b"production=false", b"production=true")
            files["SHA256SUMS"] = "".join(
                f"{hashlib.sha256(files[p]).hexdigest()}  ./{p}\n"
                for p in sorted(files) if p != "SHA256SUMS").encode()
        with tarfile.open(archive, "w:gz") as tar:
            for directory in ("", "bin", "docs", "docs/examples"):
                entry = tarfile.TarInfo(ROOT + ("/" + directory if directory else ""))
                entry.type = tarfile.DIRTYPE
                tar.addfile(entry)
            for path, raw in files.items():
                entry = tarfile.TarInfo(ROOT + "/" + path)
                entry.size = len(raw)
                if change == "link" and path == "bin/acp-goal":
                    entry.type = tarfile.SYMTYPE
                    entry.size = 0
                    entry.linkname = "/etc/passwd"
                    tar.addfile(entry)
                else:
                    tar.addfile(entry, io.BytesIO(raw))
            if change in ("duplicate", "traversal", "extra"):
                path = {"duplicate": ROOT + "/README.md",
                        "traversal": ROOT + "/../outside",
                        "extra": ROOT + "/bin/other"}[change]
                entry = tarfile.TarInfo(path)
                tar.addfile(entry, io.BytesIO(b""))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(archive.name + ".sha256").write_text(f"{digest}  {archive.name}\n")
        return archive, digest

    def test_archive_and_exclusive_extraction(self):
        with tempfile.TemporaryDirectory() as work:
            parent = Path(work)
            archive, digest = self.make_archive(parent)
            name, info, files = offline.archive_payload(archive, SOURCE, digest)
            self.assertEqual(info["tested_commit"], SOURCE)
            self.assertEqual(set(files), offline.FILES)
            self.assertFalse((parent / name).exists(), "doctor must not write")
            installed = offline.materialize(parent, name, files)
            self.assertEqual((installed / "README.md").read_bytes(), files["README.md"])
            with self.assertRaisesRegex(offline.Blocked, "INSTALL_EXISTS"):
                offline.materialize(parent, name, files)
            self.assertEqual((installed / "README.md").read_bytes(), files["README.md"])

    def test_binding_fail_closed(self):
        with tempfile.TemporaryDirectory() as work:
            archive, digest = self.make_archive(Path(work))
            with self.assertRaisesRegex(offline.Blocked, "ARCHIVE_DIGEST_MISMATCH"):
                offline.archive_payload(archive, SOURCE, "0" * 64)
            with self.assertRaisesRegex(offline.Blocked, "TRUSTED_IDENTITY_REQUIRED"):
                offline.archive_payload(archive, "unknown", digest)
            with self.assertRaisesRegex(offline.Blocked, "ARCHIVE_NAME_MISMATCH"):
                offline.archive_payload(archive, "b" * 40, digest)
            archive.with_name(archive.name + ".sha256").write_text("bad")
            with self.assertRaisesRegex(offline.Blocked, "ARCHIVE_SIDECAR_MISMATCH"):
                offline.archive_payload(archive, SOURCE, digest)

    def test_member_and_metadata_rejection(self):
        for change, code in (("checksum", "FILE_CHECKSUM_MISMATCH"),
                             ("metadata", "BUILD_INFO_INVALID"),
                             ("link", "ARCHIVE_LAYOUT_INVALID"),
                             ("traversal", "ARCHIVE_LAYOUT_INVALID"),
                             ("extra", "ARCHIVE_LAYOUT_INVALID"),
                             ("duplicate", "ARCHIVE_DUPLICATE_MEMBER")):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as work:
                archive, digest = self.make_archive(Path(work), change)
                with self.assertRaisesRegex(offline.Blocked, code):
                    offline.archive_payload(archive, SOURCE, digest)
                self.assertFalse((Path(work) / "outside").exists())

    def test_untrusted_install_parent(self):
        with tempfile.TemporaryDirectory() as work:
            parent = Path(work)
            actual = parent / "actual"
            actual.mkdir(mode=0o700)
            link = parent / "link"
            link.symlink_to(actual, target_is_directory=True)
            with self.assertRaisesRegex(offline.Blocked, "INSTALL_PARENT_INVALID"):
                offline.materialize(link, ROOT, {})
            actual.chmod(0o777)
            with self.assertRaisesRegex(offline.Blocked, "INSTALL_PARENT_INVALID"):
                offline.materialize(actual, ROOT, {})


class SourceTests(unittest.TestCase):
    def command_result(self, status=b"", head=SOURCE):
        return [str(offline.SOURCE_ROOT).encode()+b"\n", head.encode()+b"\n",
                status, b"b"*40+b"\n", b"100644 blob "+b"c"*40+b"\tfixture\0"]

    def test_source_identity_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            content = b"pinned fixture"
            (root / "fixture").write_bytes(content)
            entries = b"100644 blob "+hashlib.sha1(b"blob "+str(len(content)).encode()+b"\0"+content).hexdigest().encode()+b"\tfixture\0"
            with patch.object(offline, "SOURCE_ROOT", root):
                values = self.command_result()
                values[-1] = entries
                with patch.object(offline, "source_command", side_effect=values):
                    self.assertEqual(offline.source_identity(SOURCE), "b"*40)
        with patch.object(offline, "source_command") as command:
            with self.assertRaisesRegex(offline.Blocked, "TRUSTED_IDENTITY_REQUIRED"):
                offline.source_identity("main")
            command.assert_not_called()
        for values, code in (
            (self.command_result(head="c"*40), "SOURCE_SHA_MISMATCH"),
            (self.command_result(status=b" M README.md\n"), "SOURCE_NOT_CLEAN"),
            ([b"/other\n"], "SOURCE_CHECKOUT_REQUIRED"),
        ):
            with self.subTest(code=code), patch.object(offline, "source_command", side_effect=values):
                with self.assertRaisesRegex(offline.Blocked, code):
                    offline.source_identity(SOURCE)

    def test_source_rejects_ignored_and_hidden_tracked_inputs(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root,
                                               env=offline.source_environment())
            git("init", "-q")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "Fixture")
            (root / "main.go").write_text("package main\n")
            git("add", "main.go")
            git("commit", "-qm", "fixture")
            source = git("rev-parse", "HEAD").strip().decode()
            with patch.object(offline, "SOURCE_ROOT", root):
                self.assertEqual(offline.source_identity(source),
                                 git("rev-parse", "HEAD^{tree}").strip().decode())
                (root / ".git/info/exclude").write_text("hidden.go\n")
                (root / "hidden.go").write_text("package main\n")
                self.assertEqual(git("status", "--porcelain", "--untracked-files=all"), b"")
                with self.assertRaisesRegex(offline.Blocked, "SOURCE_NOT_CLEAN"):
                    offline.source_identity(source)
                (root / "hidden.go").unlink()
                git("update-index", "--assume-unchanged", "main.go")
                (root / "main.go").write_text("package main // local divergence\n")
                self.assertEqual(git("status", "--porcelain", "--untracked-files=all"), b"")
                with self.assertRaisesRegex(offline.Blocked, "SOURCE_NOT_CLEAN"):
                    offline.source_identity(source)

    def test_source_environment_prevents_checkout_override(self):
        with patch.dict(offline.os.environ, {"GIT_DIR": "/other", "GOFLAGS": "-buildvcs=false",
                                            "GOWORK": "/other", "CGO_ENABLED": "1"}, clear=True):
            env = offline.source_environment()
        self.assertNotIn("GIT_DIR", env)
        self.assertEqual(env["GOFLAGS"], "")
        self.assertEqual(env["GOWORK"], "off")
        self.assertEqual(env["CGO_ENABLED"], "0")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")

    def test_source_uses_only_two_binaries_and_revalidates_source(self):
        seen = []
        good_md = (b"\tbuild\tvcs.revision=" + SOURCE.encode()
                   + b"\n\tbuild\tvcs.modified=false\n\tbuild\tCGO_ENABLED=0\n")
        def build(args, code, **kwargs):
            seen.append(args)
            if args[:2] == ["go", "build"]:
                Path(args[args.index("-o")+1]).write_bytes(b"binary-fixture")
            if args[:3] == ["go", "version", "-m"]:
                return good_md
            return b""
        with tempfile.TemporaryDirectory() as work, \
             patch.object(offline, "source_command", side_effect=build), \
             patch.object(offline, "source_identity", return_value="b"*40) as recheck:
            info, data = offline.build_source(Path(work), SOURCE, "b"*40)
        self.assertEqual(set(data), offline.FILES)
        self.assertEqual(info["tested_commit"], SOURCE)
        self.assertEqual(info["production"], "false")
        self.assertEqual([a[-1] for a in seen if a[:2]==["go","build"]],
                         ["./cmd/agent-control-panel", "./cmd/acp-goal"])
        self.assertTrue(all("-mod=readonly" in a and "-buildvcs=true" in a
                            for a in seen if a[:2]==["go","build"]))
        recheck.assert_called_once_with(SOURCE)

    def test_source_refuses_missing_vcs_metadata(self):
        def command(args, code, **kwargs):
            if args[:2] == ["go", "build"]:
                Path(args[args.index("-o")+1]).write_bytes(b"binary")
            return b""
        with tempfile.TemporaryDirectory() as work, patch.object(offline, "source_command", side_effect=command):
            with self.assertRaisesRegex(offline.Blocked, "SOURCE_BINARY_IDENTITY_INVALID"):
                offline.build_source(Path(work), SOURCE, "b"*40)


if __name__ == "__main__":
    unittest.main()
