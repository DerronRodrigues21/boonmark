from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import psycopg
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

# ---------------------------------------------------------------------------
# Paths & stdlib .env loader (no extra dependency)
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
COVERS_DIR = (BASE_DIR / "covers").resolve()
STATIC_DIR = (BASE_DIR / "static").resolve()
ENV_FILE = BASE_DIR / ".env"


def _load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


_load_env_file(ENV_FILE)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
API_KEY = os.environ.get("API_KEY", "").strip()

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be set in .env")
if not API_KEY or len(API_KEY) < 32 or API_KEY.startswith("REPLACE_WITH"):
    raise RuntimeError("API_KEY must be set to a strong secret (>=32 chars) in .env")

COVERS_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Safe logger (never logs bodies, titles, tags, query strings, or secrets)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("boonmark")

# ---------------------------------------------------------------------------
# Security constants & optional Tailscale Host/Origin config
# ---------------------------------------------------------------------------
_BASE_HOSTS = {"127.0.0.1:8000", "localhost:8000"}
_BASE_ORIGINS = {"http://127.0.0.1:8000", "http://localhost:8000"}

for _extra_host in os.environ.get("EXTRA_ALLOWED_HOSTS", "").split(","):
    _h = _extra_host.strip().lower().rstrip("/")
    if _h and "*" not in _h and " " not in _h and "/" not in _h:
        _BASE_HOSTS.add(_h)

for _extra_origin in os.environ.get("EXTRA_ALLOWED_ORIGINS", "").split(","):
    _o = _extra_origin.strip().rstrip("/")
    if not _o or "*" in _o or " " in _o:
        continue
    _parsed_o = urlparse(_o)
    if _parsed_o.scheme == "https" and _parsed_o.netloc and not _parsed_o.path:
        _BASE_ORIGINS.add(f"https://{_parsed_o.netloc.lower()}")

ALLOWED_HOSTS = frozenset(_BASE_HOSTS)
ALLOWED_ORIGINS = frozenset(_BASE_ORIGINS)

SESSION_COOKIE_NAME = "boonmark_session"
SESSION_TTL_SECONDS = 30 * 24 * 60 * 60  # 30 days
MAX_REQUEST_BODY_BYTES = 65_536  # 64 KB
MAX_COVER_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_ENTRY_ID = 999_999_999_999

COVER_FILENAME_RE = re.compile(r"^\d+\.(jpg|png|webp)$")
PUBLIC_FQDN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,48}$")
FORBIDDEN_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".arpa")

COVER_MEDIA_TYPES = {
    "jpg": "image/jpeg",
    "png": "image/png",
    "webp": "image/webp",
}

SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (
        b"content-security-policy",
        b"default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; "
        b"frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ),
    (b"referrer-policy", b"no-referrer"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
]

SORT_CLAUSES = {
    "last_read": "last_read_at DESC, id DESC",
    "first_read": "first_read_at DESC, id DESC",
    "most_read": "read_count DESC, last_read_at DESC",
    "rating": "rating DESC NULLS LAST, last_read_at DESC",
    "id": "id DESC",
}

STATIC_ASSET_MAP = {
    "styles.css": ("styles.css", "text/css; charset=utf-8"),
    "app.js": ("app.js", "application/javascript; charset=utf-8"),
}

# ---------------------------------------------------------------------------
# Pure ASGI Security Middlewares
# ---------------------------------------------------------------------------


class _BodyTooLarge(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Request body too large")


async def _send_json_error(send: Any, status_code: int, detail: str) -> None:
    body = JSONResponse({"detail": detail}, status_code=status_code).body
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *SECURITY_HEADERS,
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class SecurityHeadersAndLogMiddleware:
    """Adds strict security headers and logs method/path/status without query strings or bodies."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        status_holder = [500]

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder[0] = message["status"]
                existing = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in existing}
                for h_name, h_val in SECURITY_HEADERS:
                    if h_name not in existing_names:
                        existing.append((h_name, h_val))
                message = {**message, "headers": existing}
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        finally:
            method = scope.get("method", "?")
            path = scope.get("path", "?")
            logger.info("%s %s -> %d", method, path, status_holder[0])


class HostAllowlistMiddleware:
    """Blocks DNS-rebinding by allowing only exact localhost/127.0.0.1:8000 or configured hosts."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        host = ""
        for k, v in scope.get("headers", ()):
            if k.lower() == b"host":
                host = v.decode("latin-1").strip().lower()
                break

        if host not in ALLOWED_HOSTS:
            await _send_json_error(send, 400, "Invalid Host header")
            return

        await self.app(scope, receive, send)


class BodySizeLimitMiddleware:
    """Enforces MAX_REQUEST_BODY_BYTES on both Content-Length and streamed request bodies."""

    def __init__(self, app: Any, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for k, v in scope.get("headers", ()):
            if k.lower() == b"content-length":
                try:
                    declared = int(v.decode("ascii").strip())
                except ValueError:
                    await _send_json_error(send, 400, "Invalid Content-Length")
                    return
                if declared < 0 or declared > self.max_bytes:
                    await _send_json_error(send, 413, "Request body too large")
                    return
                break

        received_bytes = 0
        response_started = False

        async def limited_receive() -> dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        async def tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not response_started:
                await _send_json_error(send, 413, "Request body too large")


# ---------------------------------------------------------------------------
# FastAPI app setup (docs/openapi/debug disabled)
# ---------------------------------------------------------------------------
app = FastAPI(
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    debug=False,
)

app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_REQUEST_BODY_BYTES)
app.add_middleware(HostAllowlistMiddleware)
app.add_middleware(SecurityHeadersAndLogMiddleware)


@app.exception_handler(_BodyTooLarge)
async def body_too_large_handler(_request: Request, _exc: _BodyTooLarge) -> JSONResponse:
    return JSONResponse(status_code=413, content={"detail": "Request body too large"})


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    fields = sorted({str(err["loc"][-1]) for err in exc.errors() if err.get("loc")})
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid request payload", "fields": fields},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled error: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# ---------------------------------------------------------------------------
# Auth & Signed HttpOnly Session helpers
# ---------------------------------------------------------------------------
def _reject_query_key(request: Request) -> None:
    lowered = {k.lower() for k in request.query_params.keys()}
    if "api_key" in lowered or "key" in lowered or "x-api-key" in lowered:
        raise HTTPException(status_code=400, detail="API key must not be sent in query string")


def _make_session_token() -> str:
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    payload = f"{ts}.{nonce}"
    sig = hmac.new(API_KEY.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _has_valid_session_cookie(request: Request) -> bool:
    token = request.cookies.get(SESSION_COOKIE_NAME, "")
    parts = token.split(".")
    if len(parts) != 3:
        return False
    ts_str, nonce, provided_sig = parts
    if not ts_str.isdigit() or len(nonce) != 32 or len(provided_sig) != 64:
        return False
    issued_at = int(ts_str)
    now = int(time.time())
    if issued_at > now + 60 or now - issued_at > SESSION_TTL_SECONDS:
        return False
    payload = f"{ts_str}.{nonce}"
    expected_sig = hmac.new(
        API_KEY.encode("utf-8"), payload.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(provided_sig, expected_sig)


def _has_valid_api_key(request: Request) -> bool:
    provided = request.headers.get("x-api-key", "")
    return bool(provided) and hmac.compare_digest(provided, API_KEY)


def _enforce_browser_csrf(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin is not None:
        if origin not in ALLOWED_ORIGINS:
            raise HTTPException(status_code=403, detail="Forbidden origin")
        if request.headers.get("x-requested-with") != "boonmark":
            raise HTTPException(status_code=403, detail="Missing required header")


def require_api_key(request: Request) -> None:
    _reject_query_key(request)
    if not _has_valid_api_key(request):
        raise HTTPException(status_code=401, detail="Unauthorized")


def require_read_auth(request: Request) -> None:
    """All data & cover reads require a valid X-API-Key header or signed HttpOnly session cookie."""
    _reject_query_key(request)
    if not (_has_valid_api_key(request) or _has_valid_session_cookie(request)):
        raise HTTPException(status_code=401, detail="Unauthorized")


def require_ui_write_auth(request: Request) -> None:
    """
    PATCH/DELETE and site mutations require:
    1) Valid X-API-Key header OR valid signed HttpOnly session cookie, AND
    2) If an Origin header is present (browser request), Origin MUST match the strict
       allowlist AND X-Requested-With: boonmark must be sent.
    3) If authenticated via session cookie (without X-API-Key), X-Requested-With: boonmark
       is always required even if Origin is absent.
    """
    _reject_query_key(request)
    has_key = _has_valid_api_key(request)
    has_cookie = _has_valid_session_cookie(request)
    if not (has_key or has_cookie):
        raise HTTPException(status_code=401, detail="Unauthorized")
    _enforce_browser_csrf(request)
    if not has_key and request.headers.get("x-requested-with") != "boonmark":
        raise HTTPException(status_code=403, detail="Missing required header")


# ---------------------------------------------------------------------------
# Hostname, SSRF & Site Rule Validators
# ---------------------------------------------------------------------------
def _is_valid_public_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if host == "localhost" or host.endswith(FORBIDDEN_LOCAL_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return bool(PUBLIC_FQDN_RE.fullmatch(host))


def _is_valid_cover_host_rule(rule: str) -> bool:
    if not rule or "*" in rule:
        return False
    if rule.startswith("."):
        return _is_valid_public_hostname(rule[1:])
    return _is_valid_public_hostname(rule)


def _normalize_site_host(v: str) -> str:
    host = v.strip().lower().rstrip(".")
    if not _is_valid_public_hostname(host):
        raise ValueError("Invalid public hostname")
    return host


def _normalize_cover_hosts(values: list[str]) -> list[str]:
    if len(values) > 20:
        raise ValueError("Too many cover host rules (max 20)")
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        rule = raw.strip().lower().rstrip(".")
        if not rule:
            continue
        if not _is_valid_cover_host_rule(rule):
            raise ValueError("Invalid cover host rule")
        if rule not in seen:
            seen.add(rule)
            out.append(rule)
    return out


def _validate_path_pattern(v: str) -> str:
    pattern = v.strip()
    if not pattern or len(pattern) > 120:
        raise ValueError("Path pattern must be 1-120 characters")
    if not pattern.startswith("/") or ".." in pattern:
        raise ValueError("Path pattern must start with '/' and cannot contain '..'")
    if any(ch.isspace() or ord(ch) < 32 for ch in pattern):
        raise ValueError("Path pattern cannot contain whitespace or control characters")
    return pattern


def _validate_site_referer(referer: str | None, site_host: str) -> str | None:
    if referer is None:
        return None
    cleaned = referer.strip()
    if not cleaned:
        return None
    if len(cleaned) > 300:
        raise ValueError("Referer exceeds 300 characters")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
        raise ValueError("Referer must be an https:// URL without credentials")
    if parsed.port not in (None, 443) or not parsed.hostname:
        raise ValueError("Referer must use standard HTTPS port")
    ref_host = parsed.hostname.lower().rstrip(".")
    if ref_host != site_host and not ref_host.endswith(f".{site_host}"):
        raise ValueError("Referer host must match site_host")
    return cleaned


def _validate_source_url(v: str | None) -> str | None:
    if v is None:
        return None
    cleaned = v.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("source_url must be an https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("source_url must not contain credentials")
    if not _is_valid_public_hostname(parsed.hostname.lower().rstrip(".")):
        raise ValueError("source_url must reference a public hostname")
    return cleaned


# ---------------------------------------------------------------------------
# Cached enabled sites lookup (invalidated on /api/sites writes)
# ---------------------------------------------------------------------------
_SITES_CACHE_LOCK = threading.Lock()
_SITES_CACHE_TTL_SEC = 30.0
_sites_cache_ts: float = 0.0
_sites_cache_rows: list[dict[str, Any]] = []


def _invalidate_sites_cache() -> None:
    global _sites_cache_ts
    with _SITES_CACHE_LOCK:
        _sites_cache_ts = 0.0


def _get_enabled_sites() -> list[dict[str, Any]]:
    global _sites_cache_ts, _sites_cache_rows
    now = time.monotonic()
    with _SITES_CACHE_LOCK:
        if now - _sites_cache_ts < _SITES_CACHE_TTL_SEC and _sites_cache_rows:
            return _sites_cache_rows

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        rows = conn.execute(
            """
            SELECT slug, site_host, cover_hosts, referer, adapter_type
            FROM allowed_sites
            WHERE enabled = true
            ORDER BY id ASC
            """
        ).fetchall()
    result = [dict(r) for r in rows]
    with _SITES_CACHE_LOCK:
        _sites_cache_rows = result
        _sites_cache_ts = time.monotonic()
    return result


# ---------------------------------------------------------------------------
# Pydantic Models with strict bounds
# ---------------------------------------------------------------------------
def _clean_str(v: str | None) -> str | None:
    if v is None:
        return None
    cleaned = v.strip()
    return cleaned if cleaned else None


def _clean_str_list(values: list[str], *, max_items: int, max_len: int = 100) -> list[str]:
    if len(values) > max_items:
        raise ValueError(f"List exceeds maximum length of {max_items}")
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        item = raw.strip().lower()
        if not item:
            continue
        if len(item) > max_len:
            raise ValueError(f"List item exceeds maximum length of {max_len}")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


class AuthLoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_key: str = Field(min_length=32, max_length=256)


class EntryLogIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    site: str = Field(default="example-reader", pattern=r"^[a-z0-9][a-z0-9-]{0,48}$")
    external_id: str | None = Field(default=None, min_length=1, max_length=200)
    id: int | None = Field(default=None, ge=1, le=MAX_ENTRY_ID)
    source_url: str | None = Field(default=None, max_length=1000)
    title: str | None = Field(default=None, max_length=500)
    english_title: str | None = Field(default=None, max_length=500)
    authors: list[str] = Field(default_factory=list)
    publishers: list[str] = Field(default_factory=list)
    series: list[str] = Field(default_factory=list)
    characters: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    page_count: int | None = Field(default=None, ge=1, le=10_000)
    cover_url: str | None = Field(default=None, max_length=1000)
    source: Literal["browser", "firefox_android", "manual"] = "browser"

    @field_validator("title", "english_title", "cover_url", "external_id")
    @classmethod
    def _strip_optional(cls, v: str | None) -> str | None:
        return _clean_str(v)

    @field_validator("source_url")
    @classmethod
    def _check_source_url(cls, v: str | None) -> str | None:
        return _validate_source_url(v)

    @field_validator("authors", "publishers", "series", "characters", "languages", "categories")
    @classmethod
    def _validate_small_lists(cls, v: list[str]) -> list[str]:
        return _clean_str_list(v, max_items=50, max_len=100)

    @field_validator("tags")
    @classmethod
    def _validate_tags(cls, v: list[str]) -> list[str]:
        return _clean_str_list(v, max_items=200, max_len=100)

    @model_validator(mode="after")
    def _ensure_external_id(self) -> "EntryLogIn":
        if not self.external_id:
            if self.id is None:
                raise ValueError("Either external_id or id is required")
            self.external_id = str(self.id)
        return self


class EntryPatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rating: int | None = Field(default=None, ge=1, le=5)
    favorite: bool | None = None
    notes: str | None = Field(default=None, max_length=5000)

    @field_validator("notes")
    @classmethod
    def _strip_notes(cls, v: str | None) -> str | None:
        return _clean_str(v)


class SiteAdapterConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title_selector: str | None = Field(default=None, max_length=200)
    tags_selector: str | None = Field(default=None, max_length=200)
    authors_selector: str | None = Field(default=None, max_length=200)
    cover_selector: str | None = Field(default=None, max_length=200)
    auto_log_path_regex: str | None = Field(default=None, max_length=200)
    id_path_regex: str | None = Field(default=None, max_length=200)

    @field_validator(
        "title_selector",
        "tags_selector",
        "authors_selector",
        "cover_selector",
        "auto_log_path_regex",
        "id_path_regex",
    )
    @classmethod
    def _strip_cfg(cls, v: str | None) -> str | None:
        return _clean_str(v)

    @field_validator("auto_log_path_regex", "id_path_regex")
    @classmethod
    def _validate_regex(cls, v: str | None) -> str | None:
        if v is None:
            return None
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError("Invalid regex pattern") from exc
        return v


class SiteCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=49)
    label: str = Field(min_length=1, max_length=80)
    site_host: str = Field(min_length=3, max_length=253)
    path_pattern: str = Field(default="/*", max_length=120)
    cover_hosts: list[str] = Field(default_factory=list)
    referer: str | None = Field(default=None, max_length=300)
    adapter_type: Literal["custom_css", "generic"] = "generic"
    adapter_config: SiteAdapterConfig = Field(default_factory=SiteAdapterConfig)
    enabled: bool = True

    @field_validator("slug")
    @classmethod
    def _check_slug(cls, v: str) -> str:
        s = v.strip().lower()
        if not SLUG_RE.fullmatch(s):
            raise ValueError("Slug must match ^[a-z0-9][a-z0-9-]{0,48}$")
        return s

    @field_validator("label")
    @classmethod
    def _check_label(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Label is required")
        return cleaned

    @field_validator("site_host")
    @classmethod
    def _check_site_host(cls, v: str) -> str:
        return _normalize_site_host(v)

    @field_validator("path_pattern")
    @classmethod
    def _check_path_pattern(cls, v: str) -> str:
        return _validate_path_pattern(v)

    @field_validator("cover_hosts")
    @classmethod
    def _check_cover_hosts(cls, v: list[str]) -> list[str]:
        return _normalize_cover_hosts(v)

    @model_validator(mode="after")
    def _check_referer(self) -> "SiteCreateIn":
        self.referer = _validate_site_referer(self.referer, self.site_host)
        return self


class SitePatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = Field(default=None, min_length=1, max_length=80)
    site_host: str | None = Field(default=None, min_length=3, max_length=253)
    path_pattern: str | None = Field(default=None, max_length=120)
    cover_hosts: list[str] | None = None
    referer: str | None = Field(default=None, max_length=300)
    adapter_type: Literal["custom_css", "generic"] | None = None
    adapter_config: SiteAdapterConfig | None = None
    enabled: bool | None = None

    @field_validator("label")
    @classmethod
    def _check_label(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Label cannot be empty")
        return cleaned

    @field_validator("site_host")
    @classmethod
    def _check_site_host(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _normalize_site_host(v)

    @field_validator("path_pattern")
    @classmethod
    def _check_path_pattern(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_path_pattern(v)

    @field_validator("cover_hosts")
    @classmethod
    def _check_cover_hosts(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return _normalize_cover_hosts(v)


# ---------------------------------------------------------------------------
# SSRF-Hardened Cover Downloader (dynamic allowlist + 5 MB streaming cap)
# ---------------------------------------------------------------------------
def _is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _match_cover_host_rules(host: str, rules: list[str]) -> bool:
    for rule in rules:
        if rule.startswith("."):
            if host.endswith(rule) and len(host) > len(rule):
                return True
        elif host == rule:
            return True
    return False


def _validate_cover_url(url: str, site_slug: str) -> tuple[str | None, str | None]:
    """
    Validates cover_url against strict SSRF controls:
    - https only, default port 443, no credentials
    - exact or dot-prefixed match against enabled allowed_sites.cover_hosts
    - DNS resolution must yield only public global IPs
    Returns (validated_url, referer) or (None, None).
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return None, None

    if parsed.scheme != "https":
        return None, None
    if parsed.username is not None or parsed.password is not None:
        return None, None
    if parsed.port not in (None, 443):
        return None, None
    if not parsed.hostname:
        return None, None

    host = parsed.hostname.lower().rstrip(".")
    if not _is_valid_public_hostname(host):
        return None, None

    enabled_sites = _get_enabled_sites()
    matched_referer: str | None = None
    host_allowed = False

    ordered = sorted(enabled_sites, key=lambda s: 0 if s["slug"] == site_slug else 1)
    for site in ordered:
        rules = site.get("cover_hosts") or []
        if _match_cover_host_rules(host, rules):
            host_allowed = True
            matched_referer = site.get("referer")
            break

    if not host_allowed:
        return None, None

    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return None, None

    if not infos:
        return None, None

    for info in infos:
        addr = info[4][0]
        try:
            if not _is_public_ip(addr):
                return None, None
        except ValueError:
            return None, None

    return url, matched_referer


def _detect_image_ext(data: bytes) -> str | None:
    if len(data) < 12:
        return None
    if data[:3] == b"\xff\xd8\xff":
        return "jpg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def download_cover_task(entry_id: int, cover_url: str, site_slug: str) -> None:
    validated_url, referer = _validate_cover_url(cover_url, site_slug)
    if not validated_url:
        logger.warning("Cover download skipped (URL failed SSRF validation) for id=%d", entry_id)
        return

    timeout = httpx.Timeout(12.0, connect=5.0)
    headers: dict[str, str] = {"User-Agent": "Mozilla/5.0"}
    if referer:
        headers["Referer"] = referer

    try:
        with httpx.Client(follow_redirects=False, timeout=timeout) as client:
            with client.stream("GET", validated_url, headers=headers) as resp:
                if resp.status_code != 200:
                    logger.warning("Cover fetch HTTP %d for id=%d", resp.status_code, entry_id)
                    return

                content_length = resp.headers.get("content-length")
                if content_length is not None:
                    try:
                        if int(content_length) > MAX_COVER_BYTES:
                            logger.warning("Cover rejected (Content-Length > 5MB) for id=%d", entry_id)
                            return
                    except ValueError:
                        return

                buf = bytearray()
                for chunk in resp.iter_bytes(chunk_size=65_536):
                    buf.extend(chunk)
                    if len(buf) > MAX_COVER_BYTES:
                        logger.warning("Cover aborted (stream exceeded 5MB) for id=%d", entry_id)
                        return
    except httpx.HTTPError as exc:
        logger.warning("Cover fetch failed (%s) for id=%d", type(exc).__name__, entry_id)
        return

    data = bytes(buf)
    ext = _detect_image_ext(data)
    if ext is None:
        logger.warning("Cover rejected (invalid magic bytes) for id=%d", entry_id)
        return

    filename = f"{entry_id}.{ext}"
    if not COVER_FILENAME_RE.fullmatch(filename):
        return

    target = (COVERS_DIR / filename).resolve()
    if target.parent != COVERS_DIR:
        return

    tmp_path = COVERS_DIR / f".tmp_{entry_id}_{secrets.token_hex(6)}"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
    except OSError as exc:
        logger.warning("Cover write failed (%s) for id=%d", type(exc).__name__, entry_id)
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        return

    try:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                "UPDATE entries SET cover_file = %s WHERE id = %s",
                (filename, entry_id),
            )
    except psycopg.Error as exc:
        logger.warning("Cover DB update failed (%s) for id=%d", type(exc).__name__, entry_id)


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------
def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_ENTRY_SELECT_COLS = """
    id, site, external_id, source_url, title, english_title,
    authors, publishers, series, characters, tags, languages, categories,
    page_count, cover_file, rating, favorite, notes, read_count,
    first_read_at, last_read_at
"""


def _serialize_entry(row: dict[str, Any]) -> dict[str, Any]:
    item = dict(row)
    for dt_field in ("first_read_at", "last_read_at"):
        if item.get(dt_field) is not None:
            item[dt_field] = item[dt_field].isoformat()
    cover_file = item.get("cover_file")
    item["cover_src"] = f"/covers/{cover_file}" if cover_file else None
    item.pop("cover_url", None)
    return item


def _serialize_site(row: dict[str, Any]) -> dict[str, Any]:
    item = dict(row)
    if item.get("created_at") is not None:
        item["created_at"] = item["created_at"].isoformat()
    return item


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health() -> dict[str, Any]:
    with psycopg.connect(DATABASE_URL) as conn:
        conn.execute("SELECT 1").fetchone()
    return {"ok": True}


@app.get("/api/auth/status")
def auth_status(request: Request) -> JSONResponse:
    _reject_query_key(request)
    authenticated = _has_valid_api_key(request) or _has_valid_session_cookie(request)
    return JSONResponse({"authenticated": authenticated}, headers={"Cache-Control": "no-store"})


@app.post("/api/auth/login")
def auth_login(body: AuthLoginIn, request: Request) -> JSONResponse:
    _reject_query_key(request)
    _enforce_browser_csrf(request)
    if not hmac.compare_digest(body.api_key.strip(), API_KEY):
        raise HTTPException(status_code=401, detail="Unauthorized")
    is_https = (
        request.headers.get("x-forwarded-proto", "").lower() == "https"
        or request.url.scheme == "https"
    )
    resp = JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=_make_session_token(),
        max_age=SESSION_TTL_SECONDS,
        path="/",
        httponly=True,
        samesite="strict",
        secure=is_https,
    )
    return resp


@app.post("/api/auth/logout")
def auth_logout(request: Request) -> JSONResponse:
    _enforce_browser_csrf(request)
    if (
        _has_valid_session_cookie(request)
        and not _has_valid_api_key(request)
        and request.headers.get("x-requested-with") != "boonmark"
    ):
        raise HTTPException(status_code=403, detail="Missing required header")
    is_https = (
        request.headers.get("x-forwarded-proto", "").lower() == "https"
        or request.url.scheme == "https"
    )
    resp = JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
    resp.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
        secure=is_https,
    )
    return resp


@app.post("/log", dependencies=[Depends(require_api_key)])
def log_entry(entry: EntryLogIn, background_tasks: BackgroundTasks) -> dict[str, Any]:
    params = entry.model_dump()
    status: str
    row_id: int
    effective_cover_url: str | None = entry.cover_url
    needs_cover = False

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        site_row = conn.execute(
            "SELECT enabled FROM allowed_sites WHERE slug = %s",
            (entry.site,),
        ).fetchone()
        if site_row is None or not site_row["enabled"]:
            raise HTTPException(status_code=403, detail="Site is not enabled")

        existing = conn.execute(
            """
            SELECT id, cover_file, cover_url,
                   (last_read_at < now() - interval '30 minutes') AS due_for_read
            FROM entries
            WHERE site = %s AND external_id = %s
            FOR UPDATE
            """,
            (entry.site, entry.external_id),
        ).fetchone()

        if existing is None:
            seq_row = conn.execute("SELECT nextval('entries_id_seq') AS next_id").fetchone()
            row_id = int(seq_row["next_id"])
            insert_params = {**params, "row_id": row_id}
            conn.execute(
                """
                INSERT INTO entries (
                  id, site, external_id, source_url, title, english_title,
                  authors, publishers, series, characters, tags, languages,
                  categories, page_count, cover_url
                )
                VALUES (
                  %(row_id)s, %(site)s, %(external_id)s, %(source_url)s, %(title)s, %(english_title)s,
                  %(authors)s, %(publishers)s, %(series)s, %(characters)s, %(tags)s, %(languages)s,
                  %(categories)s, %(page_count)s, %(cover_url)s
                )
                """,
                insert_params,
            )
            conn.execute(
                "INSERT INTO read_events (entry_id, source) VALUES (%s, %s)",
                (row_id, entry.source),
            )
            status = "created"
            needs_cover = bool(effective_cover_url)
        else:
            row_id = int(existing["id"])
            effective_cover_url = existing["cover_url"] or entry.cover_url
            update_params = {**params, "row_id": row_id}

            if existing["due_for_read"]:
                conn.execute(
                    """
                    UPDATE entries
                    SET
                      read_count    = read_count + 1,
                      last_read_at  = now(),
                      source_url    = COALESCE(NULLIF(source_url, ''), %(source_url)s),
                      title         = COALESCE(NULLIF(title, ''), %(title)s),
                      english_title = COALESCE(NULLIF(english_title, ''), %(english_title)s),
                      authors       = CASE WHEN cardinality(authors) = 0 THEN %(authors)s ELSE authors END,
                      publishers    = CASE WHEN cardinality(publishers) = 0 THEN %(publishers)s ELSE publishers END,
                      series        = CASE WHEN cardinality(series) = 0 THEN %(series)s ELSE series END,
                      characters    = CASE WHEN cardinality(characters) = 0 THEN %(characters)s ELSE characters END,
                      tags          = CASE WHEN cardinality(tags) = 0 THEN %(tags)s ELSE tags END,
                      languages     = CASE WHEN cardinality(languages) = 0 THEN %(languages)s ELSE languages END,
                      categories    = CASE WHEN cardinality(categories) = 0 THEN %(categories)s ELSE categories END,
                      page_count    = COALESCE(page_count, %(page_count)s),
                      cover_url     = COALESCE(cover_url, %(cover_url)s)
                    WHERE id = %(row_id)s
                    """,
                    update_params,
                )
                conn.execute(
                    "INSERT INTO read_events (entry_id, source) VALUES (%s, %s)",
                    (row_id, entry.source),
                )
                status = "updated"
            else:
                conn.execute(
                    """
                    UPDATE entries
                    SET
                      source_url    = COALESCE(NULLIF(source_url, ''), %(source_url)s),
                      title         = COALESCE(NULLIF(title, ''), %(title)s),
                      english_title = COALESCE(NULLIF(english_title, ''), %(english_title)s),
                      authors       = CASE WHEN cardinality(authors) = 0 THEN %(authors)s ELSE authors END,
                      publishers    = CASE WHEN cardinality(publishers) = 0 THEN %(publishers)s ELSE publishers END,
                      series        = CASE WHEN cardinality(series) = 0 THEN %(series)s ELSE series END,
                      characters    = CASE WHEN cardinality(characters) = 0 THEN %(characters)s ELSE characters END,
                      tags          = CASE WHEN cardinality(tags) = 0 THEN %(tags)s ELSE tags END,
                      languages     = CASE WHEN cardinality(languages) = 0 THEN %(languages)s ELSE languages END,
                      categories    = CASE WHEN cardinality(categories) = 0 THEN %(categories)s ELSE categories END,
                      page_count    = COALESCE(page_count, %(page_count)s),
                      cover_url     = COALESCE(cover_url, %(cover_url)s)
                    WHERE id = %(row_id)s
                    """,
                    update_params,
                )
                status = "debounced"

            needs_cover = existing["cover_file"] is None and bool(effective_cover_url)

    if needs_cover and effective_cover_url:
        background_tasks.add_task(download_cover_task, row_id, effective_cover_url, entry.site)

    return {"ok": True, "id": row_id, "site": entry.site, "external_id": entry.external_id, "status": status}


@app.get("/api/entries", dependencies=[Depends(require_read_auth)])
def list_entries(
    q: str | None = Query(default=None, max_length=200),
    site: str | None = Query(default=None, max_length=50),
    tag: str | None = Query(default=None, max_length=100),
    author: str | None = Query(default=None, max_length=100),
    series: str | None = Query(default=None, max_length=100),
    character: str | None = Query(default=None, max_length=100),
    language: str | None = Query(default=None, max_length=100),
    category: str | None = Query(default=None, max_length=100),
    favorite: bool | None = None,
    unrated: bool | None = None,
    min_rating: int | None = Query(default=None, ge=1, le=5),
    sort: Literal["last_read", "first_read", "most_read", "rating", "id"] = "last_read",
    limit: int = Query(default=48, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
) -> dict[str, Any]:
    where_clauses: list[str] = []
    params: list[Any] = []

    if q:
        q_clean = q.strip()
        if q_clean:
            pattern = f"%{_escape_like(q_clean)}%"
            if q_clean.isdigit() and len(q_clean) <= 12:
                where_clauses.append(
                    "("
                    "id = %s OR "
                    "external_id = %s OR "
                    "title ILIKE %s ESCAPE '\\' OR "
                    "english_title ILIKE %s ESCAPE '\\' OR "
                    "notes ILIKE %s ESCAPE '\\' OR "
                    "EXISTS (SELECT 1 FROM unnest(tags) t WHERE t ILIKE %s ESCAPE '\\') OR "
                    "EXISTS (SELECT 1 FROM unnest(authors) a WHERE a ILIKE %s ESCAPE '\\') OR "
                    "EXISTS (SELECT 1 FROM unnest(series) s WHERE s ILIKE %s ESCAPE '\\') OR "
                    "EXISTS (SELECT 1 FROM unnest(characters) c WHERE c ILIKE %s ESCAPE '\\')"
                    ")"
                )
                params.extend(
                    [int(q_clean), q_clean, pattern, pattern, pattern, pattern, pattern, pattern, pattern]
                )
            else:
                where_clauses.append(
                    "("
                    "external_id = %s OR "
                    "title ILIKE %s ESCAPE '\\' OR "
                    "english_title ILIKE %s ESCAPE '\\' OR "
                    "notes ILIKE %s ESCAPE '\\' OR "
                    "EXISTS (SELECT 1 FROM unnest(tags) t WHERE t ILIKE %s ESCAPE '\\') OR "
                    "EXISTS (SELECT 1 FROM unnest(authors) a WHERE a ILIKE %s ESCAPE '\\') OR "
                    "EXISTS (SELECT 1 FROM unnest(series) s WHERE s ILIKE %s ESCAPE '\\') OR "
                    "EXISTS (SELECT 1 FROM unnest(characters) c WHERE c ILIKE %s ESCAPE '\\')"
                    ")"
                )
                params.extend([q_clean, pattern, pattern, pattern, pattern, pattern, pattern, pattern])

    if site and site.strip():
        where_clauses.append("site = %s")
        params.append(site.strip().lower())

    array_filters = (
        ("tags", tag),
        ("authors", author),
        ("series", series),
        ("characters", character),
        ("languages", language),
        ("categories", category),
    )
    for col, val in array_filters:
        if val and val.strip():
            where_clauses.append(f"{col} @> ARRAY[%s]::text[]")
            params.append(val.strip().lower())

    if favorite is True:
        where_clauses.append("favorite = true")
    if unrated is True:
        where_clauses.append("rating IS NULL")
    if min_rating is not None:
        where_clauses.append("rating >= %s")
        params.append(min_rating)

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    order_sql = SORT_CLAUSES[sort]

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        total_row = conn.execute(
            f"SELECT count(*) AS total FROM entries {where_sql}",
            params,
        ).fetchone()
        total = int(total_row["total"]) if total_row else 0

        rows = conn.execute(
            f"""
            SELECT {_ENTRY_SELECT_COLS}
            FROM entries
            {where_sql}
            ORDER BY {order_sql}
            LIMIT %s OFFSET %s
            """,
            [*params, limit, offset],
        ).fetchall()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_serialize_entry(r) for r in rows],
    }


@app.get("/api/entries/{entry_id}", dependencies=[Depends(require_read_auth)])
def get_entry(entry_id: int) -> dict[str, Any]:
    if entry_id < 1 or entry_id > MAX_ENTRY_ID:
        raise HTTPException(status_code=404, detail="Not found")

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        row = conn.execute(
            f"""
            SELECT {_ENTRY_SELECT_COLS}
            FROM entries
            WHERE id = %s
            """,
            (entry_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Not found")

        events = conn.execute(
            """
            SELECT read_at, source
            FROM read_events
            WHERE entry_id = %s
            ORDER BY read_at DESC
            LIMIT 50
            """,
            (entry_id,),
        ).fetchall()

    item = _serialize_entry(row)
    item["read_events"] = [
        {"read_at": e["read_at"].isoformat(), "source": e["source"]}
        for e in events
    ]
    return item


@app.patch("/api/entries/{entry_id}", dependencies=[Depends(require_ui_write_auth)])
def patch_entry(entry_id: int, body: EntryPatchIn) -> dict[str, Any]:
    if entry_id < 1 or entry_id > MAX_ENTRY_ID:
        raise HTTPException(status_code=404, detail="Not found")

    updates: list[str] = []
    params: list[Any] = []

    if "rating" in body.model_fields_set:
        updates.append("rating = %s")
        params.append(body.rating)
    if "favorite" in body.model_fields_set and body.favorite is not None:
        updates.append("favorite = %s")
        params.append(body.favorite)
    if "notes" in body.model_fields_set:
        updates.append("notes = %s")
        params.append(body.notes)

    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")

    params.append(entry_id)
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        row = conn.execute(
            f"""
            UPDATE entries
            SET {', '.join(updates)}
            WHERE id = %s
            RETURNING {_ENTRY_SELECT_COLS}
            """,
            params,
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Not found")

    return _serialize_entry(row)


@app.delete("/api/entries/{entry_id}", dependencies=[Depends(require_ui_write_auth)])
def delete_entry(entry_id: int) -> dict[str, Any]:
    if entry_id < 1 or entry_id > MAX_ENTRY_ID:
        raise HTTPException(status_code=404, detail="Not found")

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        row = conn.execute(
            "DELETE FROM entries WHERE id = %s RETURNING cover_file",
            (entry_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Not found")

    cover_file = row.get("cover_file")
    if cover_file and COVER_FILENAME_RE.fullmatch(cover_file):
        target = (COVERS_DIR / cover_file).resolve()
        if target.parent == COVERS_DIR and target.is_file():
            target.unlink(missing_ok=True)

    return {"ok": True, "deleted": entry_id}


@app.get("/api/facets", dependencies=[Depends(require_read_auth)])
def get_facets() -> dict[str, Any]:
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        stats = conn.execute(
            """
            SELECT
              count(*) AS total_entries,
              COALESCE(sum(read_count), 0) AS total_reads,
              count(*) FILTER (WHERE favorite) AS favorites,
              count(*) FILTER (WHERE rating IS NULL) AS unrated
            FROM entries
            """
        ).fetchone()

        site_rows = conn.execute(
            """
            SELECT site AS name, count(*) AS count
            FROM entries
            GROUP BY site
            ORDER BY count DESC, name ASC
            """
        ).fetchall()

        def top_values(col: str, limit: int = 30) -> list[dict[str, Any]]:
            rows = conn.execute(
                f"""
                SELECT val AS name, count(*) AS count
                FROM entries, unnest({col}) AS val
                GROUP BY val
                ORDER BY count DESC, val ASC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
            return [{"name": r["name"], "count": int(r["count"])} for r in rows]

        return {
            "stats": {
                "total_entries": int(stats["total_entries"]) if stats else 0,
                "total_reads": int(stats["total_reads"]) if stats else 0,
                "favorites": int(stats["favorites"]) if stats else 0,
                "unrated": int(stats["unrated"]) if stats else 0,
            },
            "sites": [{"name": r["name"], "count": int(r["count"])} for r in site_rows],
            "tags": top_values("tags", 40),
            "authors": top_values("authors", 30),
            "series": top_values("series", 25),
            "languages": top_values("languages", 15),
        }


# ---------------------------------------------------------------------------
# Dynamic Allowed-Sites Management Endpoints
# ---------------------------------------------------------------------------
_SITE_SELECT_COLS = """
    id, slug, label, site_host, path_pattern, cover_hosts,
    referer, adapter_type, adapter_config, enabled, created_at
"""


@app.get("/api/sites", dependencies=[Depends(require_read_auth)])
def list_sites() -> dict[str, Any]:
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        rows = conn.execute(
            f"SELECT {_SITE_SELECT_COLS} FROM allowed_sites ORDER BY id ASC"
        ).fetchall()
    return {"items": [_serialize_site(r) for r in rows]}


@app.post("/api/sites", status_code=201, dependencies=[Depends(require_ui_write_auth)])
def create_site(body: SiteCreateIn) -> dict[str, Any]:
    cfg = body.adapter_config.model_dump(exclude_none=True)
    try:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
            row = conn.execute(
                f"""
                INSERT INTO allowed_sites (
                  slug, label, site_host, path_pattern, cover_hosts,
                  referer, adapter_type, adapter_config, enabled
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING {_SITE_SELECT_COLS}
                """,
                (
                    body.slug,
                    body.label,
                    body.site_host,
                    body.path_pattern,
                    body.cover_hosts,
                    body.referer,
                    body.adapter_type,
                    Jsonb(cfg),
                    body.enabled,
                ),
            ).fetchone()
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="Site slug already exists") from exc

    _invalidate_sites_cache()
    return _serialize_site(row)


@app.patch("/api/sites/{site_id}", dependencies=[Depends(require_ui_write_auth)])
def patch_site(site_id: int, body: SitePatchIn) -> dict[str, Any]:
    if site_id < 1:
        raise HTTPException(status_code=404, detail="Not found")

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        existing = conn.execute(
            f"SELECT {_SITE_SELECT_COLS} FROM allowed_sites WHERE id = %s FOR UPDATE",
            (site_id,),
        ).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="Not found")

        effective_host = body.site_host if body.site_host is not None else existing["site_host"]

        updates: list[str] = []
        params: list[Any] = []

        if "label" in body.model_fields_set and body.label is not None:
            updates.append("label = %s")
            params.append(body.label)
        if "site_host" in body.model_fields_set and body.site_host is not None:
            updates.append("site_host = %s")
            params.append(body.site_host)
        if "path_pattern" in body.model_fields_set and body.path_pattern is not None:
            updates.append("path_pattern = %s")
            params.append(body.path_pattern)
        if "cover_hosts" in body.model_fields_set and body.cover_hosts is not None:
            updates.append("cover_hosts = %s")
            params.append(body.cover_hosts)
        if "referer" in body.model_fields_set:
            try:
                validated_ref = _validate_site_referer(body.referer, effective_host)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            updates.append("referer = %s")
            params.append(validated_ref)
        elif body.site_host is not None and existing.get("referer"):
            try:
                _validate_site_referer(existing["referer"], effective_host)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        if "adapter_type" in body.model_fields_set and body.adapter_type is not None:
            updates.append("adapter_type = %s")
            params.append(body.adapter_type)
        if "adapter_config" in body.model_fields_set and body.adapter_config is not None:
            updates.append("adapter_config = %s")
            params.append(Jsonb(body.adapter_config.model_dump(exclude_none=True)))
        if "enabled" in body.model_fields_set and body.enabled is not None:
            updates.append("enabled = %s")
            params.append(body.enabled)

        if not updates:
            raise HTTPException(status_code=400, detail="No fields to update")

        params.append(site_id)
        row = conn.execute(
            f"""
            UPDATE allowed_sites
            SET {', '.join(updates)}
            WHERE id = %s
            RETURNING {_SITE_SELECT_COLS}
            """,
            params,
        ).fetchone()

    _invalidate_sites_cache()
    return _serialize_site(row)


@app.delete("/api/sites/{site_id}", dependencies=[Depends(require_ui_write_auth)])
def delete_site(site_id: int) -> dict[str, Any]:
    if site_id < 1:
        raise HTTPException(status_code=404, detail="Not found")

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        row = conn.execute(
            "DELETE FROM allowed_sites WHERE id = %s RETURNING id",
            (site_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Not found")

    _invalidate_sites_cache()
    return {"ok": True, "deleted": site_id}


# ---------------------------------------------------------------------------
# Static & Cover Routes
# ---------------------------------------------------------------------------
@app.get("/covers/{filename}", dependencies=[Depends(require_read_auth)])
def serve_cover(filename: str) -> FileResponse:
    if not COVER_FILENAME_RE.fullmatch(filename):
        raise HTTPException(status_code=404, detail="Not found")

    target = (COVERS_DIR / filename).resolve()
    if target.parent != COVERS_DIR or not target.is_file():
        raise HTTPException(status_code=404, detail="Not found")

    ext = filename.rsplit(".", 1)[1]
    return FileResponse(
        path=target,
        media_type=COVER_MEDIA_TYPES[ext],
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@app.get("/")
def serve_index() -> FileResponse:
    index_path = (STATIC_DIR / "index.html").resolve()
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="UI not installed")
    return FileResponse(path=index_path, media_type="text/html; charset=utf-8")


@app.get("/static/{asset}")
def serve_static(asset: str) -> FileResponse:
    entry = STATIC_ASSET_MAP.get(asset)
    if entry is None:
        raise HTTPException(status_code=404, detail="Not found")
    filename, media_type = entry
    target = (STATIC_DIR / filename).resolve()
    if target.parent != STATIC_DIR or not target.is_file():
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(path=target, media_type=media_type)
