import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
