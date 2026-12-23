"""Offline contracts; the workflow also runs the actual process stack twice."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("execution_preview", Path(__file__).with_name("execution-preview.py"))
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)


class PreviewContracts(unittest.TestCase):
    def test_reference_authority_config_private_and_pinned_on_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "operator.json"
            path.write_bytes(b'{"schema":"runtime.reference-authority.v1"}')
            path.chmod(0o600)
            data = preview.reference_authority_bytes(path)
            preview.retain_reference_authority(root, data, fresh=True)
            self.assertEqual((root / "reference-authority.json").stat().st_mode & 0o777, 0o600)
            preview.retain_reference_authority(root, data, fresh=False)
            for changed in (None, b"changed"):
                with self.assertRaisesRegex(RuntimeError, "config changed"):
                    preview.retain_reference_authority(root, changed, fresh=False)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                preview.reference_authority_bytes(path)
            alias = root / "alias"
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                preview.reference_authority_bytes(alias)
            old = root / "old"
            old.mkdir()
            preview.retain_reference_authority(old, None, fresh=False)
            with self.assertRaisesRegex(RuntimeError, "opt-in changed"):
                preview.retain_reference_authority(old, data, fresh=False)

    def test_preview_allocates_distinct_ports_while_all_sockets_are_held(self):
        real_socket = preview.socket.socket
        allocated = []

        def allocate():
            self.assertTrue(all(sock.fileno() >= 0 for sock in allocated),
                            "released a port before allocating the full set")
            sock = real_socket()
            allocated.append(sock)
            return sock

        with patch.object(preview.socket, "socket", side_effect=allocate):
            instance = preview.Preview(Path("/unused"), None)
        ports = (instance.pg_port, instance.temporal_port, instance.runtime_port,
                 instance.ops_port, instance.goal_port)
        self.assertEqual(len(allocated), 5)
        self.assertEqual(len(set(ports)), 5)
        self.assertTrue(all(sock.fileno() == -1 for sock in allocated))

    def test_preview_releases_reserved_ports_on_allocation_failure(self):
        real_socket = preview.socket.socket
        allocated = []

        def allocate():
            if len(allocated) == 2:
                raise OSError("fixture socket failure")
            sock = real_socket()
            allocated.append(sock)
            return sock

        with patch.object(preview.socket, "socket", side_effect=allocate):
            with self.assertRaisesRegex(OSError, "fixture socket failure"):
                preview.Preview(Path("/unused"), None)
        self.assertEqual(len(allocated), 2)
        self.assertTrue(all(sock.fileno() == -1 for sock in allocated))

    def test_runtime_ledger_requires_exact_v25(self):
        def ledger(versions):
            return "\n".join(json.dumps({"version": version}) for version in versions)
        preview.verify_runtime_ledger(ledger(range(1, 26)))
        # The previous preview and intervening v23 are not this install.
        for versions in (range(1, 23), range(1, 24), range(1, 25), range(1, 27),
                         [*range(1, 23), 24], [*range(1, 24), 23, 24],
                         [True, *range(2, 26)]):
            with self.subTest(versions=versions), self.assertRaises(RuntimeError):
                preview.verify_runtime_ledger(ledger(versions))
        with self.assertRaises(RuntimeError):
            preview.verify_runtime_ledger('{"unexpected": 24}')

    def test_stale_poller_is_not_ready(self):
        response = {"pollers": [{"identity": "42@old@"}, {"identity": "1234@host@"}]}
        self.assertFalse(preview.current_poller(response, "123@"))
        self.assertTrue(preview.current_poller(response, "1234@"))
        self.assertFalse(preview.current_poller({"pollers": []}, "1234@"))

    def test_goal_settings_allow_only_explicit_identity_and_scope(self):
        original = {"ACP_GOAL_" + key: "value" for key in preview.GOAL_SETTINGS}
        original.update(ACP_GOAL_OAUTH_CA_FILE="/private/ca",
                        ACP_GOAL_OAUTH_CLIENT_SECRET_FILE="/private/secret",
                        ACP_GOAL_ENV="production", ACP_GOAL_LISTEN_ADDR="0.0.0.0:443",
                        ACP_GOAL_PG_DSN_FILE="/external/db",
                        ACP_GOAL_GITHUB_READ_TOKEN_FILE="/external/token")
        with patch.dict(os.environ, original, clear=True):
            selected = preview.goal_settings()
            self.assertEqual(selected["ACP_GOAL_ENV"], "development")
            for key in ("ACP_GOAL_LISTEN_ADDR", "ACP_GOAL_PG_DSN_FILE", "ACP_GOAL_GITHUB_READ_TOKEN_FILE"):
                self.assertNotIn(key, selected)
            self.assertNotIn("ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH", selected)
            os.environ["ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH"] = "true"
            self.assertEqual(preview.goal_settings()["ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH"], "true")
            del os.environ["ACP_GOAL_OAUTH_ISSUER"]
            with self.assertRaisesRegex(RuntimeError, "ACP_GOAL_OAUTH_ISSUER"):
                preview.goal_settings()

    def test_goal_role_provision_once_and_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "acp-password").write_text("disposable-owner")
            (state / "bootstrap-password").write_text("disposable-bootstrap")
            instance = preview.Preview(state, state)
            with patch.object(preview, "run") as provision, patch.object(instance, "psql", return_value="t") as probe:
                password = instance.goal_database_password()
                self.assertNotEqual(password, "disposable-owner")
                self.assertEqual(instance.goal_database_password(), password)
                provision.assert_called_once()
                self.assertEqual(probe.call_count, 2)
                self.assertEqual(probe.call_args.kwargs, {"user": "acp_goal_dev", "password": password})
                probe.return_value = "f"
                with self.assertRaisesRegex(RuntimeError, "failed privilege checks"):
                    instance.goal_database_password()
                provision.assert_called_once()

    def test_goal_role_partial_provision_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "acp-password").write_text("disposable-owner")
            (state / "bootstrap-password").write_text("disposable-bootstrap")
            instance = preview.Preview(state, state)
            with patch.object(preview, "run", side_effect=RuntimeError("fixture failure")) as provision:
                with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                    instance.goal_database_password()
                with self.assertRaisesRegex(RuntimeError, "initialization incomplete"):
                    instance.goal_database_password()
                provision.assert_called_once()

    def test_review_profile_requires_exact_owner_dsn(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            path = state / "profile.json"
            body = {"schema_version": "acp.local-reviewer-profile.v1", "schema": "public",
                    "database_url_file": str(state / "acp-owner-dsn")}
            path.write_text(json.dumps(body))
            path.chmod(0o600)
            self.assertEqual(json.loads(preview.reviewer_profile_bytes(path, state)), body)
            body["database_url_file"] = "/private/other-database"
            path.write_text(json.dumps(body))
            with self.assertRaisesRegex(RuntimeError, "owner DSN"):
                preview.reviewer_profile_bytes(path, state)

    def test_preview_ports_reused_and_reject_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            path = state / "ports.json"
            ports = [15001, 15002, 15003, 15004, 15005]
            path.write_text(json.dumps(ports))
            path.chmod(0o600)
            instance = preview.Preview(state, state)
            self.assertEqual([instance.pg_port, instance.temporal_port, instance.runtime_port,
                              instance.ops_port, instance.goal_port], ports)
            path.write_text(json.dumps([15001] * 5))
            with self.assertRaisesRegex(RuntimeError, "port state"):
                preview.Preview(state, state)

    def fixture_install(self, root):
        for name in preview.INSTALL_FILES:
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("fixture only\n")
            if name.startswith("bin/"):
                file.chmod(0o700)
        (root / "BUILD-INFO.txt").write_text(preview.install_info("a" * 40, "b" * 40))
        self.rehash(root)

    def rehash(self, root):
        (root / "SHA256SUMS").write_text("".join(
            f"{preview.file_sha256(root / name)}  {name}\n" for name in preview.INSTALL_FILES))

    def test_installed_postfault_delivery_is_explicit_and_required(self):
        required = (
            "bin/acp-postfault-verify",
            "docs/implementation/G05-AGENTD-MTLS-CLIENT.md",
            "migrations/head-acceptance/0001_checkpoint_ledger.sql",
            "migrations/head-acceptance/0002_signed_envelope.sql",
            "migrations/head-acceptance/0003_operation_identity.sql",
        )
        self.assertTrue(set(required).issubset(preview.INSTALL_FILES))
        self.assertIn(("acp", "acp-postfault-verify", "acp-postfault-verify"),
                      preview.BUILD_TARGETS)
        for name in required:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture_install(root)
                path = root / name
                original = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(RuntimeError, "layout"):
                    preview.verify_install(root)
                path.write_bytes(original + b"tampered")
                with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                    preview.verify_install(root)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture_install(root)
            (root / required[0]).chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "missing permission"):
                preview.verify_install(root)

    def test_installed_guard_delivery_is_explicit_and_required(self):
        required = ("bin/guard-local-reference", "bin/guard-risk-authority",
                    "docs/guard/local-reference-install.md")
        self.assertTrue(set(required).issubset(preview.INSTALL_FILES))
        # Source-mode preview still builds only existing ACP/Runtime programs;
        # ordinary launcher startup does not auto-run Guard.
        self.assertNotIn(("guard", "local-reference", "guard-local-reference"),
                         preview.BUILD_TARGETS)
        for name in required:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture_install(root)
                path = root / name
                original = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(RuntimeError, "layout"):
                    preview.verify_install(root)
                path.write_bytes(original + b"tampered")
                with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                    preview.verify_install(root)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture_install(root)
            info = root / "BUILD-INFO.txt"
            info.write_text(info.read_text().replace(preview.GUARD_SHA, "0" * 40))
            self.rehash(root)
            with self.assertRaisesRegex(RuntimeError, "metadata mismatch"):
                preview.verify_install(root)

    def test_installed_manifest_validates_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture_install(root)
            self.assertEqual(preview.verify_install(root), ("a" * 40, "b" * 40))
            (root / "bin/acp-goal").write_text("tampered")
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                preview.verify_install(root)

    def test_installed_manifest_rejects_surplus_and_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture_install(root)
            extra = root / "secret"
            extra.write_text("not part of package")
            with self.assertRaisesRegex(RuntimeError, "layout"):
                preview.verify_install(root)
            extra.unlink()
            file = root / "bin/acp-goal"
            file.unlink()
            file.symlink_to(root / "bin/acp-goal-api")
            with self.assertRaisesRegex(RuntimeError, "link"):
                preview.verify_install(root)

    def test_installed_manifest_rejects_rehashed_wrong_metadata_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture_install(root)
            info = root / "BUILD-INFO.txt"
            info.write_text(info.read_text().replace("dispatch=false", "dispatch=true"))
            self.rehash(root)
            with self.assertRaisesRegex(RuntimeError, "metadata mismatch"):
                preview.verify_install(root)
            info.write_text(preview.install_info("a" * 40, "b" * 40))
            self.rehash(root)
            (root / "bin/acp-goal").chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "missing permission"):
                preview.verify_install(root)

    def test_installed_launch_rejects_corruption_before_state_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            root = work / "install"
            root.mkdir()
            self.fixture_install(root)
            launcher = root / "deploy/dev/execution-preview.py"
            launcher.write_bytes(Path(preview.__file__).read_bytes())
            self.rehash(root)
            (root / "bin/acp-goal").write_text("corrupt")
            state = work / "state"
            result = subprocess.run([sys.executable, "-I", "-B", str(launcher), "--installed",
                                     "--state", str(state), "--check"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checksum mismatch", result.stderr)
            self.assertFalse(state.exists())

    def test_installed_prepare_never_builds(self):
        with patch.object(preview, "build_binaries") as build:
            instance = preview.Preview(Path("/unused"), None, installed=True)
            instance.prepare()
            build.assert_not_called()
            self.assertEqual(instance.bin_dir, preview.ROOT / "bin")

    def test_deployment_settings_are_not_inherited(self):
        original = {"PATH": "/bin", "GOCACHE": "/cache", "PGHOST": "production",
                    "PGPASSWORD": "secret", "RUNTIME_DATABASE_URL": "external",
                    "ACP_GOAL_ENV": "production", "TEMPORAL_ADDRESS": "external",
                    "DECISION_PLUGIN_URL": "external", "OTEL_EXPORTER_OTLP_ENDPOINT": "external",
                    "DATABASE_URL": "external", "LISTEN_ADDR": "0.0.0.0:8080",
                    "HTTP_PROXY": "external", "https_proxy": "external"}
        with patch.dict(os.environ, original, clear=True):
            self.assertEqual(preview.clean_env(), {"PATH": "/bin", "GOCACHE": "/cache"})


if __name__ == "__main__":
    unittest.main()
