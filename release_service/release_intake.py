#!/usr/bin/env python3
"""PornFetch CI/CD Artifact and Repository Deployment Intake Server.

Accepts authenticated uploads from CI/CD runners (GitHub Actions) and atomically
deploys Qt Installer Framework (IFW) repositories, CLI TUF updates, and standalone
installer downloads to /srv/pornfetch-repo.
"""

from __future__ import annotations

import email
import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.parse
import zipfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import BinaryIO

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("pornfetch.deploy")

REPO_ROOT = Path(os.environ.get("PORNFETCH_REPO_ROOT", "/srv/pornfetch-repo"))
LISTEN_HOST = os.environ.get("PORNFETCH_DEPLOY_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("PORNFETCH_DEPLOY_PORT", "18085"))
VALID_TARGETS = frozenset({"linux_amd64", "windows_amd64", "darwin_amd64", "darwin_arm64"})
SAFE_FILENAME = re.compile(r"^[A-Za-z0-9_.-]+$")
CLI_MAX_UPLOAD = 500_000_000
CLI_MAX_EXTRACTED = 1_500_000_000
CLI_MAX_FILES = 10000
CLI_COMPONENT = re.compile(r"^[A-Za-z0-9_.-]+$")


def _cli_path(name: str) -> Path:
    """Accept only repository-relative metadata and target paths."""
    if name.startswith("./"):
        name = name[2:]
    if name.startswith("/") or "\\" in name or "\x00" in name:
        raise ValueError("Unsafe CLI archive path")
    parts = name.rstrip("/").split("/")
    if (len(parts) < 2 or parts[0] not in {"metadata", "targets"}
            or any(part in {"", ".", ".."} or not CLI_COMPONENT.fullmatch(part)
                   for part in parts)):
        raise ValueError("Unexpected CLI archive path")
    if parts[0] == "metadata" and not name.endswith("/") and not parts[-1].endswith(".json"):
        raise ValueError("CLI metadata must be JSON")
    return Path(*parts)


def stage_cli_archive(stream: BinaryIO, length: int, staging: Path) -> list[Path]:
    """Read one gzip tarball, rejecting unsafe members before publishing anything."""
    if length <= 0 or length > CLI_MAX_UPLOAD:
        raise ValueError("Invalid CLI upload size")
    payload = staging / "payload.tar.gz"
    with payload.open("wb") as output:
        remaining = length
        while remaining:
            chunk = stream.read(min(64 * 1024, remaining))
            if not chunk:
                raise ValueError("Incomplete CLI upload")
            output.write(chunk)
            remaining -= len(chunk)

    files: list[Path] = []
    seen: set[Path] = set()
    extracted = 0
    with tarfile.open(payload, "r:gz") as archive:
        for index, member in enumerate(archive):
            if index >= CLI_MAX_FILES * 2:
                raise ValueError("CLI archive has too many members")
            if member.isdir() and member.name.rstrip("/") in {".", "metadata", "targets", "./metadata", "./targets"}:
                continue
            path = _cli_path(member.name)
            if path in seen:
                raise ValueError("Duplicate CLI archive path")
            seen.add(path)
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError("CLI archive contains a link or special file")
            extracted += member.size
            if len(files) >= CLI_MAX_FILES or extracted > CLI_MAX_EXTRACTED:
                raise ValueError("CLI archive exceeds extracted size limits")
            destination = staging / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, destination.open("wb") as output:
                shutil.copyfileobj(source, output)
            destination.chmod(0o644)
            files.append(path)
    payload.unlink()
    if not files:
        raise ValueError("Empty CLI archive")
    return files


def _safe_public_file(root: Path, path: Path) -> Path | None:
    current = root
    for part in path.parts[:-1]:
        current = current / part
        if current.is_symlink() or (current.exists() and not current.is_dir()):
            raise ValueError("Unsafe public CLI path")
    result = root / path
    if result.is_symlink() or (result.exists() and not result.is_file()):
        raise ValueError("Unsafe public CLI file")
    return result if result.is_file() else None


def _metadata(staging: Path, public: Path, path: Path) -> tuple[dict, Path]:
    file = staging / path if (staging / path).is_file() else _safe_public_file(public, path)
    if file is None:
        raise ValueError(f"Missing CLI metadata: {path}")
    try:
        data = json.loads(file.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid CLI metadata: {path}") from exc
    if (not isinstance(data, dict) or not isinstance(data.get("signed"), dict)
            or not isinstance(data.get("signatures"), list) or not data["signatures"]
            or not isinstance(data["signed"].get("version"), int)
            or data["signed"]["version"] < 1):
        raise ValueError(f"Malformed CLI metadata: {path}")
    return data["signed"], file


def _check_reference(file: Path, info: dict) -> None:
    if not isinstance(info, dict) or not isinstance(info.get("length"), int) or info["length"] < 0:
        raise ValueError("Malformed CLI metadata reference")
    hashes = info.get("hashes")
    if not isinstance(hashes, dict) or not isinstance(hashes.get("sha256"), str) or not re.fullmatch(r"[0-9a-fA-F]{64}", hashes["sha256"]):
        raise ValueError("Missing CLI SHA-256 reference")
    digest = hashlib.sha256()
    with file.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    if file.stat().st_size != info["length"] or not hmac.compare_digest(digest.hexdigest(), hashes["sha256"].lower()):
        raise ValueError("CLI metadata reference does not match file")


def validate_cli_release(staging: Path, public: Path, files: list[Path]) -> None:
    """Check the complete repository view before the timestamp can change."""
    incoming = set(files)
    timestamp_path = Path("metadata/timestamp.json")
    if timestamp_path not in incoming:
        raise ValueError("CLI archive must include metadata/timestamp.json")
    timestamp, timestamp_file = _metadata(staging, public, timestamp_path)
    if timestamp.get("_type") != "timestamp":
        raise ValueError("Invalid CLI timestamp role")
    previous = _safe_public_file(public, timestamp_path)
    if previous:
        old, _ = _metadata(public, public, timestamp_path)
        if timestamp["version"] <= old["version"] or timestamp_file.read_bytes() == previous.read_bytes():
            raise ValueError("CLI timestamp does not advance")
    for role in ("root", "snapshot", "targets"):
        signed, base_file = _metadata(staging, public, Path(f"metadata/{role}.json"))
        if signed.get("_type") != role:
            raise ValueError(f"Invalid CLI {role} role")
        versioned = Path(f"metadata/{signed['version']}.{role}.json")
        _, versioned_file = _metadata(staging, public, versioned)
        if base_file.read_bytes() != versioned_file.read_bytes():
            raise ValueError(f"CLI {role} versioned metadata differs")

    timestamp_meta = timestamp.get("meta")
    if not isinstance(timestamp_meta, dict):
        raise ValueError("CLI timestamp has no metadata references")
    snapshot_ref = timestamp_meta.get("snapshot.json")
    snapshot, snapshot_file = _metadata(staging, public, Path("metadata/snapshot.json"))
    if not isinstance(snapshot_ref, dict) or snapshot_ref.get("version") != snapshot["version"]:
        raise ValueError("CLI timestamp references wrong snapshot")
    _check_reference(snapshot_file, snapshot_ref)
    snapshot_meta = snapshot.get("meta")
    if not isinstance(snapshot_meta, dict) or "targets.json" not in snapshot_meta:
        raise ValueError("CLI snapshot lacks targets metadata")
    for name, info in snapshot_meta.items():
        path = _cli_path(f"metadata/{name}")
        signed, file = _metadata(staging, public, path)
        if not isinstance(info, dict) or info.get("version") != signed["version"]:
            raise ValueError("CLI snapshot references wrong metadata")
        _check_reference(file, info)
    targets, _ = _metadata(staging, public, Path("metadata/targets.json"))
    target_refs = targets.get("targets")
    if not isinstance(target_refs, dict):
        raise ValueError("CLI targets metadata is malformed")
    referenced_targets: set[Path] = set()
    for name, info in target_refs.items():
        path = _cli_path(f"targets/{name}")
        hashes = info.get("hashes") if isinstance(info, dict) else None
        digest = hashes.get("sha256") if isinstance(hashes, dict) else None
        candidates = [path]
        if isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            candidates.insert(0, path.with_name(f"{digest}.{path.name}"))
        referenced_targets.update(candidates)
        file = next((staging / candidate for candidate in candidates if (staging / candidate).is_file()), None)
        if file is None:
            for candidate in candidates:
                file = _safe_public_file(public, candidate)
                if file is not None:
                    break
        if file is None:
            raise ValueError("CLI target referenced by metadata is missing")
        _check_reference(file, info)

    if any(path.parts[0] == "targets" and path not in referenced_targets for path in files):
        raise ValueError("CLI archive contains an unreferenced target")

    for path in files:
        if path.parts[0] == "metadata":
            _metadata(staging, public, path)


def publish_cli_release(staging: Path, public: Path, files: list[Path]) -> int:
    """Serialize validation and publication; timestamp is the final commit marker."""
    lock_path = public.parent / ".cli-publish.lock"
    with lock_path.open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        validate_cli_release(staging, public, files)
        public.mkdir(parents=True, exist_ok=True)
        timestamp = Path("metadata/timestamp.json")
        ordered = sorted((p for p in files if p.parts[0] == "targets"), key=str)
        ordered += sorted((p for p in files if p.parts[0] == "metadata" and p != timestamp), key=str)
        ordered.append(timestamp)
        for path in ordered:
            destination = public / path
            _safe_public_file(public, path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staging / path, destination)
        return len(ordered)


def publish_ifw_repository(candidate_root: Path, dest_dir: Path) -> int:
    """Publish payloads first, then Updates.xml and its signed manifest."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    updates_xml, release_json = candidate_root / "Updates.xml", candidate_root / "release.json"
    copied_count = 0
    for item in candidate_root.iterdir():
        if item.is_file() and item.name not in {"Updates.xml", "release.json"}:
            target_file = dest_dir / item.name
            shutil.copy2(item, target_file)
            copied_count += 1
        elif item.is_dir():
            shutil.copytree(item, dest_dir / item.name, dirs_exist_ok=True)
            copied_count += 1

    # 2. Stage metadata with .next suffix and rename atomically
    next_updates = dest_dir / "Updates.xml.next"
    shutil.copy2(updates_xml, next_updates)
    os.replace(next_updates, dest_dir / "Updates.xml")

    if release_json.is_file():
        next_release = dest_dir / "release.json.next"
        shutil.copy2(release_json, next_release)
        os.replace(next_release, dest_dir / "release.json")

    return copied_count


def get_ci_token() -> str:
    """Retrieve CI token from systemd credentials directory or environment."""
    creds_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if creds_dir:
        token_path = Path(creds_dir) / "CI_TOKEN"
        if token_path.is_file():
            return token_path.read_text(encoding="utf-8").strip()

    token = os.environ.get("CI_TOKEN", "").strip()
    if token:
        return token

    # Fallback to direct reading if running in pornfetch user session with unsealed creds
    for candidate in [
        Path(os.path.expanduser("~/.config/containers/systemd/credentials/server_ci_token.cred")),
    ]:
        if candidate.is_file():
            # If not unsealed, systemd LoadCredentialEncrypted unseals to CREDENTIALS_DIRECTORY
            pass

    return ""


class DeployRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # Query parameters can contain legacy CI tokens; never log the request line.
        logger.info("%s - %s %s %s", self.address_string(), self.command,
                    urllib.parse.urlsplit(self.path).path, code)

    def log_message(self, format: str, *args) -> None:
        logger.info("%s - %s", self.address_string(), format % args)

    def send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def authenticate(self, query: dict[str, list[str]]) -> bool:
        expected = get_ci_token()
        if not expected:
            logger.error("CI_TOKEN is not configured on the server")
            return False

        provided = self.headers.get("X-CI-TOKEN")
        if not provided:
            auth_header = self.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                provided = auth_header[7:].strip()
        if not provided:
            tokens = query.get("token", [])
            if tokens:
                provided = tokens[0]

        if not provided:
            return False

        return hmac.compare_digest(provided, expected)

    def extract_stream_to_staging(
        self, stream: BinaryIO, length: int, staging_dir: Path, is_zip: bool = False
    ) -> list[str]:
        """Extract a tarball or zip file safely into the staging directory."""
        temp_file = staging_dir / ".incoming.payload"
        remaining = length
        chunk_size = 64 * 1024

        with open(temp_file, "wb") as f:
            while remaining > 0:
                to_read = min(remaining, chunk_size)
                chunk = stream.read(to_read)
                if not chunk:
                    raise IOError("Premature end of upload stream")
                f.write(chunk)
                remaining -= len(chunk)

        extracted_files: list[str] = []
        staging_dir.mkdir(parents=True, exist_ok=True)

        if is_zip or zipfile.is_zipfile(temp_file):
            with zipfile.ZipFile(temp_file, "r") as zf:
                for member in zf.namelist():
                    norm_name = os.path.normpath(member)
                    if norm_name.startswith("..") or os.path.isabs(norm_name):
                        raise ValueError(f"Path traversal detected in archive: {member}")
                zf.extractall(staging_dir)
                extracted_files = [m for m in zf.namelist() if not m.endswith("/")]
        else:
            with tarfile.open(temp_file, "r:*") as tf:
                for member in tf.getmembers():
                    norm_name = os.path.normpath(member.name)
                    if norm_name.startswith("..") or os.path.isabs(norm_name):
                        raise ValueError(f"Path traversal detected in archive: {member.name}")
                    if member.islnk() or member.issym():
                        target = os.path.normpath(member.linkname)
                        if target.startswith("..") or os.path.isabs(target):
                            raise ValueError(f"Dangerous link detected: {member.name} -> {member.linkname}")
                tf.extractall(staging_dir)
                extracted_files = [m.name for m in tf.getmembers() if m.isfile()]

        if temp_file.exists():
            temp_file.unlink()

        return extracted_files

    def parse_multipart(self, content_type: str, length: int) -> tuple[dict[str, str], bytes]:
        """Parse simple multipart/form-data payload."""
        data = self.rfile.read(length)
        # Wrap in minimal MIME message
        msg_bytes = b"Content-Type: " + content_type.encode("utf-8") + b"\r\n\r\n" + data
        msg = email.message_from_bytes(msg_bytes)

        params: dict[str, str] = {}
        file_bytes: bytes = b""

        if msg.is_multipart():
            for part in msg.get_payload():
                cd = part.get("Content-Disposition", "")
                name_match = re.search(r'name="([^"]+)"', cd)
                filename_match = re.search(r'filename="([^"]+)"', cd)
                if not name_match:
                    continue
                field_name = name_match.group(1)
                payload = part.get_payload(decode=True)
                if filename_match:
                    file_bytes = payload or b""
                    params["filename"] = filename_match.group(1)
                else:
                    params[field_name] = (payload or b"").decode("utf-8", errors="replace").strip()

        return params, file_bytes

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path in {"", "/healthz", "/ci/deploy/healthz"}:
            self.send_json(200, {
                "ok": True,
                "service": "pornfetch-deploy-intake",
                "version": "1.0.0",
                "repo_root": str(REPO_ROOT),
            })
            return

        self.send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = urllib.parse.parse_qs(parsed.query)

        if not self.authenticate(query):
            self.send_json(401, {"error": "Unauthorized: valid X-CI-TOKEN required"})
            return

        content_length_header = self.headers.get("Content-Length")
        if not content_length_header:
            self.send_json(411, {"error": "Length Required"})
            return

        try:
            content_length = int(content_length_header)
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length"})
            return

        if content_length < 0:
            self.send_json(400, {"error": "Invalid Content-Length"})
            return

        content_type = self.headers.get("Content-Type", "")
        channel = self.headers.get("X-CI-Channel")
        if channel is not None and channel not in {"stable", "beta"}:
            self.send_json(400, {"error": "Invalid release channel"})
            return

        if path == "/ci/deploy/ifw-metadata":
            target = self.headers.get("X-CI-Target")
            if target not in VALID_TARGETS or not 0 < content_length <= 1024 * 1024:
                self.send_json(400, {"error": "Invalid desktop metadata request"})
                return
            directory = REPO_ROOT / channel / target if channel else REPO_ROOT / target
            try:
                data = self.rfile.read(content_length)
                old = json.loads((directory / "release.json").read_bytes())["signed"]
                new = json.loads(data)["signed"]
                if (new["version"] <= old["version"]
                        or {k: v for k, v in new.items() if k not in {"version", "expires"}}
                        != {k: v for k, v in old.items() if k not in {"version", "expires"}}):
                    raise ValueError("Refresh must preserve the complete signed release")
                temporary = directory / "release.json.next"
                temporary.write_bytes(data)
                os.replace(temporary, directory / "release.json")
                self.send_json(200, {"ok": True})
            except (ValueError, KeyError, OSError):
                self.send_json(400, {"error": "Desktop refresh failed validation"})
            return

        # Route 1: IFW Repository Deployment
        if path == "/ci/deploy/ifw":
            target = self.headers.get("X-CI-Target") or (query.get("target") or [""])[0]
            if not target or target not in VALID_TARGETS:
                self.send_json(400, {
                    "error": f"Invalid or missing target. Allowed: {sorted(list(VALID_TARGETS))}"
                })
                return

            dest_dir = REPO_ROOT / channel / target if channel else REPO_ROOT / target
            dest_dir.mkdir(parents=True, exist_ok=True)
            staging_dir = REPO_ROOT / ".staging" / f"ifw-{channel or 'legacy'}-{target}-{os.getpid()}"
            staging_dir.mkdir(parents=True, exist_ok=True)

            try:
                if "multipart/form-data" in content_type:
                    params, file_data = self.parse_multipart(content_type, content_length)
                    if not file_data:
                        self.send_json(400, {"error": "No file uploaded in multipart form"})
                        return
                    temp_archive = staging_dir / ".archive"
                    temp_archive.write_bytes(file_data)
                    with open(temp_archive, "rb") as af:
                        files = self.extract_stream_to_staging(af, len(file_data), staging_dir)
                    temp_archive.unlink(missing_ok=True)
                else:
                    is_zip = "zip" in content_type
                    files = self.extract_stream_to_staging(self.rfile, content_length, staging_dir, is_zip)

                # Locate the repo root inside staging (could be flat or in a subfolder)
                candidate_root = staging_dir
                if not (candidate_root / "Updates.xml").is_file():
                    for sub in staging_dir.iterdir():
                        if sub.is_dir() and (sub / "Updates.xml").is_file():
                            candidate_root = sub
                            break

                updates_xml = candidate_root / "Updates.xml"
                release_json = candidate_root / "release.json"

                if not updates_xml.is_file():
                    self.send_json(400, {"error": "Invalid IFW repository: Updates.xml missing in bundle"})
                    return

                if channel:
                    release = json.loads(release_json.read_bytes())["signed"]["release"]
                    if release.get("channel") != channel or release.get("platform") != target:
                        raise ValueError("IFW release does not match the selected channel/platform")
                    old_file = dest_dir / "release.json"
                    if old_file.is_file():
                        old_manifest = json.loads(old_file.read_bytes())["signed"]
                        old = old_manifest["release"]
                        current = tuple(map(int, release["version"].split(".")))
                        previous = tuple(map(int, old["version"].split(".")))
                        if current < previous or (current == previous and (release != old or json.loads(release_json.read_bytes())["signed"]["targets"] != old_manifest["targets"])):
                            raise ValueError("IFW release version must increase or refresh the same release")
                copied_count = publish_ifw_repository(candidate_root, dest_dir)
                if channel == "stable":
                    legacy = REPO_ROOT / target
                    previous_file = legacy / "release.json"
                    previous = (json.loads(previous_file.read_bytes())["signed"]["release"]["version"]
                                if previous_file.is_file() else "0.0.0")
                    if tuple(map(int, release["version"].split("."))) > tuple(map(int, previous.split("."))):
                        publish_ifw_repository(candidate_root, legacy)

                logger.info("Successfully deployed IFW repository for %s (%d files)", target, copied_count + 2)
                self.send_json(200, {
                    "ok": True,
                    "target": target,
                    "files_deployed": copied_count + 2,
                    "message": f"IFW repository for {target} successfully deployed",
                })
            except Exception as e:
                logger.exception("IFW deployment failed")
                self.send_json(500, {"error": f"Deployment failed: {str(e)}"})
            finally:
                shutil.rmtree(staging_dir, ignore_errors=True)
            return

        # Route 2: CLI Update Repository Deployment
        if path == "/ci/deploy/cli":
            if content_length == 0 or content_length > CLI_MAX_UPLOAD:
                self.send_json(413, {"error": "CLI upload size exceeds limit or is empty"})
                return
            staging_parent = REPO_ROOT / ".staging"
            staging_parent.mkdir(parents=True, exist_ok=True)
            staging_dir = Path(tempfile.mkdtemp(prefix="cli-", dir=staging_parent))
            try:
                files = stage_cli_archive(self.rfile, content_length, staging_dir)
                public = REPO_ROOT / "cli" / channel if channel else REPO_ROOT / "cli"
                if channel:
                    targets, _ = _metadata(staging_dir, public, Path("metadata/targets.json"))
                    if any(item.get("custom", {}).get("channel") != channel for item in targets["targets"].values()):
                        raise ValueError("CLI target does not match the selected channel")
                public.parent.mkdir(parents=True, exist_ok=True)
                count = publish_cli_release(staging_dir, public, files)
                logger.info("Successfully deployed CLI TUF updates (%d files)", count)
                self.send_json(200, {
                    "ok": True,
                    "target": "cli",
                    "files_deployed": count,
                    "message": "CLI update repository successfully deployed",
                })
            except (ValueError, tarfile.TarError, OSError) as exc:
                logger.warning("CLI deployment rejected: %s", type(exc).__name__)
                self.send_json(400 if isinstance(exc, (ValueError, tarfile.TarError)) else 500,
                               {"error": "CLI deployment failed validation or publication"})
            finally:
                shutil.rmtree(staging_dir, ignore_errors=True)
            return

        # Route 3: Standalone Download Deployment
        if path == "/ci/deploy/download":
            filename = self.headers.get("X-CI-Filename") or (query.get("filename") or [""])[0]
            if not filename or not SAFE_FILENAME.match(filename):
                self.send_json(400, {"error": "Valid X-CI-Filename header or ?filename= query parameter required"})
                return

            dest_dir = REPO_ROOT / "downloads"
            dest_dir.mkdir(parents=True, exist_ok=True)
            target_file = dest_dir / filename
            temp_file = dest_dir / f"{filename}.next-{os.getpid()}"

            try:
                remaining = content_length
                chunk_size = 64 * 1024
                with open(temp_file, "wb") as f:
                    while remaining > 0:
                        to_read = min(remaining, chunk_size)
                        chunk = self.rfile.read(to_read)
                        if not chunk:
                            raise IOError("Premature end of upload stream")
                        f.write(chunk)
                        remaining -= len(chunk)

                os.replace(temp_file, target_file)
                logger.info("Successfully deployed standalone download %s (%d bytes)", filename, content_length)
                self.send_json(200, {
                    "ok": True,
                    "filename": filename,
                    "bytes": content_length,
                    "message": f"File {filename} successfully published to downloads",
                })
            except Exception as e:
                logger.exception("Download deployment failed")
                if temp_file.exists():
                    temp_file.unlink(missing_ok=True)
                self.send_json(500, {"error": f"Failed to save download: {str(e)}"})
            return

        self.send_json(404, {"error": f"Unknown deploy route: {path}"})


def main() -> None:
    server_address = (LISTEN_HOST, LISTEN_PORT)
    httpd = HTTPServer(server_address, DeployRequestHandler)
    logger.info("PornFetch Deploy Intake Server listening on http://%s:%d", LISTEN_HOST, LISTEN_PORT)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down deploy intake server")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
