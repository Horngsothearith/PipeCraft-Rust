"""Read-only release update checker for PipeCraft Control Center.

Checks GitHub Releases API (or an operator-configured HTTPS / loopback feed)
in the background without ever blocking startup or API reads. Never downloads
or executes binaries automatically.
"""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.11+ includes tomllib
    tomllib = None


DEFAULT_VERSION = "0.2.0"
DEFAULT_REPO = "hstpark/PipeCraft-Rust"
DEFAULT_INTERVAL_SECONDS = 21600  # 6 hours
MIN_INTERVAL_SECONDS = 300
MAX_INTERVAL_SECONDS = 86400
ERROR_RETRY_SECONDS = 900  # 15 minutes
MANUAL_COOLDOWN_SECONDS = 15
MAX_RESPONSE_BYTES = 512 * 1024
REQUEST_TIMEOUT_SECONDS = 8
MAX_NOTES_BYTES = 32 * 1024
MAX_REDIRECTS = 5
MAX_ASSETS = 64

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DISABLED_VALUES = frozenset({"0", "false", "off", "no"})
_REPO_RE = re.compile(r"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_SHA256_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_SEMVER_RE = re.compile(
    r"\A[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)
_CARGO_VERSION_RE = re.compile(r'\Aversion\s*=\s*"([^"]+)"\s*\Z')


def _normalize_version_str(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("invalid_version")
    text = raw.strip()
    if not _SEMVER_RE.fullmatch(text):
        raise ValueError("invalid_version")
    if text[0] in ("v", "V"):
        text = text[1:]
    return text


def parse_semver(raw: str) -> tuple[int, int, int, tuple[str, ...]]:
    """Parse a SemVer 2.0 version string into a comparable tuple.

    Allows an optional single leading ``v``/``V`` and ignores ``+build``
    metadata for precedence comparisons. Raises ``ValueError`` if invalid.
    """
    if not isinstance(raw, str):
        raise ValueError("invalid_version")
    text = raw.strip()
    match = _SEMVER_RE.fullmatch(text)
    if not match:
        raise ValueError("invalid_version")
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3))
    pre_raw = match.group(4)
    prerelease = tuple(pre_raw.split(".")) if pre_raw else ()
    return (major, minor, patch, prerelease)


def _coerce_semver(value) -> tuple[int, int, int, tuple[str, ...]]:
    if isinstance(value, str):
        return parse_semver(value)
    if (
        isinstance(value, tuple)
        and len(value) == 4
        and all(type(part) is int and part >= 0 for part in value[:3])
        and isinstance(value[3], tuple)
        and all(isinstance(item, str) and item for item in value[3])
    ):
        return value
    raise ValueError("invalid_version")


def compare_semver(a, b) -> int:
    """Compare two SemVer 2.0 versions returning -1, 0, or 1."""
    pa = _coerce_semver(a)
    pb = _coerce_semver(b)
    if pa[:3] != pb[:3]:
        return -1 if pa[:3] < pb[:3] else 1
    pre_a = pa[3]
    pre_b = pb[3]
    if pre_a == pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    for id_a, id_b in zip(pre_a, pre_b):
        if id_a == id_b:
            continue
        num_a = id_a.isascii() and id_a.isdigit()
        num_b = id_b.isascii() and id_b.isdigit()
        if num_a and num_b:
            return -1 if int(id_a) < int(id_b) else 1
        if num_a != num_b:
            return -1 if num_a else 1
        return -1 if id_a < id_b else 1
    return -1 if len(pre_a) < len(pre_b) else 1


def is_newer_version(current: str, latest: str) -> bool:
    """Return True if ``latest`` has strictly higher SemVer 2.0 precedence."""
    try:
        return compare_semver(latest, current) > 0
    except ValueError:
        return False


def _read_cargo_workspace_version() -> str | None:
    cargo_path = Path(__file__).resolve().parents[2] / "Cargo.toml"
    if not cargo_path.is_file():
        return None
    try:
        raw_bytes = cargo_path.read_bytes()
        if tomllib is not None:
            data = tomllib.loads(raw_bytes.decode("utf-8"))
            version = data.get("workspace", {}).get("package", {}).get("version")
            if isinstance(version, str):
                return _normalize_version_str(version)
            return None
        in_section = False
        for line in raw_bytes.decode("utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_section = stripped == "[workspace.package]"
                continue
            if in_section:
                match = _CARGO_VERSION_RE.fullmatch(stripped)
                if match:
                    return _normalize_version_str(match.group(1))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return None


def resolve_current_version() -> str:
    """Resolve the running PipeCraft version from env, Cargo.toml, or default."""
    env_raw = os.environ.get("PIPECRAFT_VERSION")
    if isinstance(env_raw, str) and env_raw.strip():
        try:
            return _normalize_version_str(env_raw)
        except ValueError:
            pass
    cargo_ver = _read_cargo_workspace_version()
    if cargo_ver is not None:
        return cargo_ver
    return DEFAULT_VERSION


def is_safe_url(raw: str) -> bool:
    """Allow only HTTPS URLs or loopback HTTP URLs without userinfo or control chars."""
    if not isinstance(raw, str):
        return False
    if not raw or "\\" in raw:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return False
    if raw != raw.strip():
        return False
    try:
        parsed = urllib.parse.urlsplit(raw)
        _ = parsed.port
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if scheme == "https":
        return True
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        return True
    return False


def categorize_asset(name: str) -> str:
    """Classify a PipeCraft release asset filename into a display category."""
    if not isinstance(name, str):
        return "other"
    lowered = name.strip().lower()
    if not lowered:
        return "other"
    if lowered == "sha256sums.txt":
        return "checksums"
    if fnmatch.fnmatchcase(lowered, "pipecraft-studio-setup-*-x64.exe"):
        return "studio_windows"
    if fnmatch.fnmatchcase(lowered, "pipecraft-agent-windows-*.zip"):
        return "agent_windows"
    if fnmatch.fnmatchcase(lowered, "pipecraft-agent-linux-*.tar.gz"):
        return "agent_linux"
    if fnmatch.fnmatchcase(lowered, "pipecraft-agent-docker*.zip"):
        return "agent_docker"
    return "other"


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _extract_sha256(item: dict) -> str | None:
    for key in ("digest", "sha256"):
        raw = item.get(key)
        if not isinstance(raw, str):
            continue
        candidate = raw.strip()
        if candidate.lower().startswith("sha256:"):
            candidate = candidate[7:].strip()
        if _SHA256_RE.fullmatch(candidate):
            return candidate.lower()
    return None


def _clean_text(raw, *, max_len: int | None = None) -> str:
    if not isinstance(raw, str):
        return ""
    text = raw.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if max_len is not None:
        return text[:max_len]
    return text


def _is_valid_asset_name(name) -> bool:
    if not isinstance(name, str):
        return False
    stripped = name.strip()
    if not stripped or len(stripped) > 255:
        return False
    if "/" in stripped or "\\" in stripped:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
        return False
    return True


def parse_release_payload(data: dict) -> dict:
    """Normalize a GitHub Releases API response or simple custom manifest JSON."""
    if not isinstance(data, dict):
        raise ValueError("invalid_release_payload")
    if bool(data.get("draft")) or bool(data.get("prerelease")):
        raise ValueError("ignored_prerelease_or_draft")

    raw_tag = data.get("tag_name")
    raw_ver = data.get("version")
    version = None
    tag_name = None

    if isinstance(raw_ver, str) and raw_ver.strip():
        version = _normalize_version_str(raw_ver)
    if isinstance(raw_tag, str) and raw_tag.strip():
        tag_ver = _normalize_version_str(raw_tag)
        tag_name = raw_tag.strip()
        if version is None:
            version = tag_ver
    if version is None:
        raise ValueError("invalid_release_version")
    if tag_name is None:
        tag_name = f"v{version}"

    name = _clean_text(data.get("name"), max_len=200) or tag_name

    raw_notes = data.get("body") if isinstance(data.get("body"), str) else data.get("notes")
    notes = _truncate_utf8(_clean_text(raw_notes), MAX_NOTES_BYTES)

    raw_url = data.get("html_url") if "html_url" in data else data.get("release_url")
    if raw_url is None and isinstance(data.get("release_url"), str):
        raw_url = data.get("release_url")
    html_url = ""
    if isinstance(raw_url, str):
        candidate_url = raw_url.strip()
        if is_safe_url(candidate_url):
            html_url = candidate_url

    published_at = _clean_text(data.get("published_at"), max_len=64)

    assets = []
    raw_assets = data.get("assets")
    if isinstance(raw_assets, list):
        for item in raw_assets[:MAX_ASSETS]:
            if not isinstance(item, dict):
                continue
            asset_name = item.get("name")
            if not _is_valid_asset_name(asset_name):
                continue
            clean_name = asset_name.strip()
            raw_dl = (
                item.get("browser_download_url")
                if "browser_download_url" in item
                else item.get("download_url", item.get("url"))
            )
            if not isinstance(raw_dl, str):
                continue
            dl_url = raw_dl.strip()
            if not is_safe_url(dl_url):
                continue
            raw_size = item.get("size", 0)
            size = raw_size if type(raw_size) is int and raw_size >= 0 else 0
            assets.append({
                "name": clean_name,
                "size": size,
                "download_url": dl_url,
                "sha256": _extract_sha256(item),
                "category": categorize_asset(clean_name),
            })

    return {
        "tag_name": tag_name,
        "version": version,
        "name": name,
        "notes": notes,
        "html_url": html_url,
        "published_at": published_at,
        "assets": assets,
    }


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, max_redirects: int = MAX_REDIRECTS):
        super().__init__()
        self._max_redirects = max_redirects
        self._redirects = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code not in (301, 302, 303, 307, 308):
            raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
        self._redirects += 1
        if self._redirects > self._max_redirects:
            raise ValueError("too_many_redirects")
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not is_safe_url(resolved):
            raise ValueError("unsafe_redirect_url")
        old_scheme = (urllib.parse.urlsplit(req.full_url).scheme or "").lower()
        new_scheme = (urllib.parse.urlsplit(resolved).scheme or "").lower()
        if old_scheme == "https" and new_scheme == "http":
            raise ValueError("unsafe_redirect_downgrade")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def fetch_release_json(
    url: str,
    *,
    current_version: str = DEFAULT_VERSION,
    ca_file: str | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict:
    """Fetch and decode a release JSON document using safe HTTPS/loopback rules."""
    if not is_safe_url(url):
        raise ValueError("unsafe_update_url")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()

    ssl_ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    handlers = [
        _SafeRedirectHandler(MAX_REDIRECTS),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    ]
    if host in _LOOPBACK_HOSTS:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"PipeCraft-ControlCenter/{current_version}",
            "Accept": "application/vnd.github+json",
        },
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("update_response_too_large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid_release_json") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid_release_payload")
    return payload


def _clone_release(release: dict | None) -> dict | None:
    if release is None:
        return None
    cloned = dict(release)
    cloned["assets"] = [dict(asset) for asset in release.get("assets", ())]
    return cloned


def _safe_error_code(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"http_{exc.code}"
    if isinstance(exc, (TimeoutError,)):
        return "timeout"
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, TimeoutError):
            return "timeout"
        return "network_error"
    if isinstance(exc, ValueError):
        code = str(exc)
        if re.fullmatch(r"[a-z0-9_]{1,48}", code):
            return code
        return "invalid_release_payload"
    return "update_check_failed"


def _clamp_interval(value) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return DEFAULT_INTERVAL_SECONDS
    return max(MIN_INTERVAL_SECONDS, min(MAX_INTERVAL_SECONDS, parsed))


def _is_valid_repo(repo: str) -> bool:
    if not isinstance(repo, str):
        return False
    stripped = repo.strip()
    if not _REPO_RE.fullmatch(stripped):
        return False
    owner, name = stripped.split("/", 1)
    return owner not in (".", "..") and name not in (".", "..")


class UpdateChecker:
    """Thread-safe, non-blocking cache for PipeCraft release availability."""

    def __init__(
        self,
        current_version: str | None = None,
        *,
        enabled: bool = True,
        repo: str = DEFAULT_REPO,
        feed_url: str | None = None,
        interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
        ca_file: str | None = None,
        clock=time.time,
        fetcher=None,
    ):
        if current_version is not None:
            try:
                self.current_version = _normalize_version_str(current_version)
            except ValueError:
                self.current_version = resolve_current_version()
        else:
            self.current_version = resolve_current_version()

        self.interval_seconds = _clamp_interval(interval_seconds)
        self.ca_file = ca_file or None
        self._clock = clock
        self._custom_fetcher = fetcher
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)

        self._url: str | None = None
        self.source = ""
        self.enabled = bool(enabled)
        self._error: str | None = None

        if feed_url is not None and str(feed_url).strip() != "":
            candidate = str(feed_url).strip()
            if is_safe_url(candidate):
                self._url = candidate
                self.source = candidate
            else:
                self.enabled = False
                self.source = "invalid_feed"
                self._error = "invalid_update_url"
        else:
            clean_repo = repo.strip() if isinstance(repo, str) else ""
            if _is_valid_repo(clean_repo):
                self._url = f"https://api.github.com/repos/{clean_repo}/releases/latest"
                self.source = f"github:{clean_repo}"
            else:
                self.enabled = False
                self.source = "invalid_repo"
                self._error = "invalid_update_repo"

        self._latest_version: str | None = None
        self._update_available = False
        self._status = "idle" if self.enabled else "disabled"
        self._checked_at: int | None = None
        self._next_check_at: int | None = None
        self._last_attempt_at: float | None = None
        self._release: dict | None = None
        self._inflight = False

    @classmethod
    def from_env(cls, *, start_background: bool = False) -> UpdateChecker:
        raw_enabled = os.environ.get("PIPECRAFT_UPDATE_CHECK")
        enabled = True
        if isinstance(raw_enabled, str) and raw_enabled.strip().lower() in _DISABLED_VALUES:
            enabled = False
        repo = (os.environ.get("PIPECRAFT_UPDATE_REPO") or "").strip() or DEFAULT_REPO
        feed_url = (os.environ.get("PIPECRAFT_UPDATE_URL") or "").strip() or None
        raw_interval = os.environ.get("PIPECRAFT_UPDATE_INTERVAL_SECONDS")
        interval = _clamp_interval(raw_interval) if raw_interval else DEFAULT_INTERVAL_SECONDS
        ca_file = (os.environ.get("PIPECRAFT_UPDATE_CA_FILE") or "").strip() or None
        checker = cls(
            current_version=resolve_current_version(),
            enabled=enabled,
            repo=repo,
            feed_url=feed_url,
            interval_seconds=interval,
            ca_file=ca_file,
        )
        if start_background and checker.enabled:
            checker.start_background_check()
        return checker

    def _snapshot_locked(self) -> dict:
        return {
            "current_version": self.current_version,
            "latest_version": self._latest_version,
            "update_available": self._update_available,
            "status": self._status,
            "checked_at": self._checked_at,
            "next_check_at": self._next_check_at,
            "release": _clone_release(self._release),
            "error": self._error,
            "source": self.source,
            "enabled": self.enabled,
        }

    def _fetch_once(self) -> dict:
        url = self._url or ""
        if self._custom_fetcher is not None:
            return self._custom_fetcher(url)
        return fetch_release_json(
            url,
            current_version=self.current_version,
            ca_file=self.ca_file,
            timeout=REQUEST_TIMEOUT_SECONDS,
            max_bytes=MAX_RESPONSE_BYTES,
        )

    def _record_error(self, exc: Exception) -> None:
        code = _safe_error_code(exc)
        now = float(self._clock())
        with self._cond:
            self._status = "error"
            self._error = code
            self._checked_at = int(now)
            self._next_check_at = int(now) + ERROR_RETRY_SECONDS
            self._last_attempt_at = now
            self._inflight = False
            self._cond.notify_all()

    def _run_fetch_and_record(self) -> None:
        try:
            payload = self._fetch_once()
            release = parse_release_payload(payload)
        except Exception as exc:
            self._record_error(exc)
            return
        now = float(self._clock())
        latest = release["version"]
        available = is_newer_version(self.current_version, latest)
        with self._cond:
            self._release = release
            self._latest_version = latest
            self._update_available = available
            self._status = "update_available" if available else "up_to_date"
            self._error = None
            self._checked_at = int(now)
            self._next_check_at = int(now) + self.interval_seconds
            self._last_attempt_at = now
            self._inflight = False
            self._cond.notify_all()

    def _spawn_worker(self) -> None:
        thread = threading.Thread(
            target=self._run_fetch_and_record,
            name="pipecraft-update-check",
            daemon=True,
        )
        thread.start()

    def start_background_check(self) -> bool:
        """Launch an initial non-blocking background check if enabled and idle."""
        with self._lock:
            if not self.enabled or self._inflight or not self._url:
                return False
            self._inflight = True
            self._status = "checking"
            self._last_attempt_at = float(self._clock())
        self._spawn_worker()
        return True

    def snapshot(self) -> dict:
        """Return cached update state without blocking; refreshes asynchronously if stale."""
        spawn = False
        with self._lock:
            now = float(self._clock())
            if (
                self.enabled
                and self._url
                and not self._inflight
                and self._next_check_at is not None
                and now >= self._next_check_at
            ):
                self._inflight = True
                self._status = "checking"
                self._last_attempt_at = now
                spawn = True
            snap = self._snapshot_locked()
        if spawn:
            self._spawn_worker()
        return snap

    def summary(self) -> dict:
        """Return a compact update status summary suitable for /api/overview."""
        snap = self.snapshot()
        release = snap["release"]
        return {
            "current_version": snap["current_version"],
            "latest_version": snap["latest_version"],
            "update_available": snap["update_available"],
            "status": snap["status"],
            "checked_at": snap["checked_at"],
            "release_tag": release["tag_name"] if release else None,
            "release_name": release["name"] if release else None,
            "release_url": release["html_url"] if release else None,
            "published_at": release["published_at"] if release else None,
            "enabled": snap["enabled"],
        }

    def check_now(self, *, force: bool = False) -> dict:
        """Perform a synchronous release check unless disabled or in cooldown."""
        with self._cond:
            if not self.enabled or not self._url:
                return self._snapshot_locked()
            now = float(self._clock())
            if (
                not force
                and self._checked_at is not None
                and self._last_attempt_at is not None
                and (now - self._last_attempt_at) < MANUAL_COOLDOWN_SECONDS
            ):
                return self._snapshot_locked()
            if self._inflight:
                deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS + 2
                while self._inflight:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._cond.wait(timeout=remaining)
                return self._snapshot_locked()
            self._inflight = True
            self._status = "checking"
            self._last_attempt_at = now

        self._run_fetch_and_record()
        with self._lock:
            return self._snapshot_locked()
