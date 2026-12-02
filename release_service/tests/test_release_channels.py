"""Offline intake checks for channel routing and Stable migration repositories."""
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location("channel_intake", Path(__file__).parents[1] / "release_intake.py")
intake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intake)


class ReleaseChannelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        patched = patch.object(intake, "REPO_ROOT", self.root)
        patched.start()
        self.addCleanup(patched.stop)

    def request(self, path, body, channel=None):
        handler = intake.DeployRequestHandler.__new__(intake.DeployRequestHandler)
        handler.path = path
        handler.headers = {"Content-Length": str(len(body)), "X-CI-Target": "linux_amd64"}
        if channel:
            handler.headers["X-CI-Channel"] = channel
        handler.rfile = io.BytesIO(body)
        handler.authenticate = lambda query: True
        handler.send_json = MagicMock()
        handler.do_POST()
        return handler.send_json.call_args.args[0]

    @staticmethod
    def archive(channel, version):
        release = {"signed": {"version": 1, "targets": {}, "release": {
            "channel": channel, "platform": "linux_amd64", "version": version}}}
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name, data in {"Updates.xml": b"<Updates/>", "release.json": json.dumps(release).encode()}.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return output.getvalue()

    def test_beta_is_isolated_and_stable_bridges_legacy(self):
        self.assertEqual(self.request("/ci/deploy/ifw", self.archive("beta", "3.9.2"), "beta"), 200)
        self.assertFalse((self.root / "linux_amd64/release.json").exists())
        self.assertEqual(self.request("/ci/deploy/ifw", self.archive("stable", "3.9.1"), "stable"), 200)
        self.assertEqual((self.root / "stable/linux_amd64/release.json").read_bytes(),
                         (self.root / "linux_amd64/release.json").read_bytes())
        self.assertEqual(json.loads((self.root / "beta/linux_amd64/release.json").read_bytes())["signed"]["release"]["version"], "3.9.2")

    def test_wrong_channel_does_not_publish(self):
        self.assertNotEqual(self.request("/ci/deploy/ifw", self.archive("beta", "3.9.2"), "stable"), 200)
        self.assertFalse((self.root / "stable/linux_amd64/release.json").exists())

    def test_metadata_refresh_cannot_replace_release(self):
        self.request("/ci/deploy/ifw", self.archive("stable", "3.9.1"), "stable")
        file = self.root / "stable/linux_amd64/release.json"
        value = json.loads(file.read_bytes())
        value["signed"].update(version=2, expires="2027-01-01T00:00:00Z")
        self.assertEqual(self.request("/ci/deploy/ifw-metadata", json.dumps(value).encode(), "stable"), 200)
        value["signed"]["version"] = 3
        value["signed"]["release"]["version"] = "3.9.0"
        self.assertEqual(self.request("/ci/deploy/ifw-metadata", json.dumps(value).encode(), "stable"), 400)
        self.assertEqual(json.loads(file.read_bytes())["signed"]["version"], 2)
