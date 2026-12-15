from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import socket
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

# Configure safe test env vars BEFORE importing server.py (no live DB required)
TEST_API_KEY = "a" * 64
os.environ["DATABASE_URL"] = "postgresql://test_user:test_pass@127.0.0.1:5432/test_db"
os.environ["API_KEY"] = TEST_API_KEY

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fastapi.testclient import TestClient  # noqa: E402
import server  # noqa: E402


class SecurityMiddlewareAndAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(server.app, base_url="http://127.0.0.1:8000")
        self.auth_headers = {
            "X-API-Key": TEST_API_KEY,
            "Origin": "http://127.0.0.1:8000",
            "X-Requested-With": "boonmark",
        }

    def test_docs_and_openapi_disabled(self) -> None:
        for path in ("/docs", "/redoc", "/openapi.json"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 404, f"Expected 404 for {path}")

    def test_security_headers_present_on_ok_and_error(self) -> None:
        ok_resp = self.client.get("/")
        self.assertEqual(ok_resp.status_code, 200)
        for resp in (ok_resp, self.client.get("/health", headers={"Host": "evil.example"})):
            self.assertIn("default-src 'self'", resp.headers.get("content-security-policy", ""))
            self.assertIn("frame-ancestors 'none'", resp.headers.get("content-security-policy", ""))
            self.assertEqual(resp.headers.get("referrer-policy"), "no-referrer")
            self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(resp.headers.get("x-frame-options"), "DENY")

    def test_host_header_allowlist_blocks_dns_rebinding(self) -> None:
        for bad_host in ("evil.example", "127.0.0.1:9999", "localhost.evil.example"):
            resp = self.client.get("/health", headers={"Host": bad_host})
            self.assertEqual(resp.status_code, 400, f"Host {bad_host} should be rejected")
            self.assertEqual(resp.json(), {"detail": "Invalid Host header"})

    def test_body_size_limit_rejects_oversized_content_length(self) -> None:
        oversized = b'{"title":"' + (b"a" * 70_000) + b'"}'
        resp = self.client.post(
            "/log",
            headers={"X-API-Key": TEST_API_KEY, "Content-Type": "application/json"},
            content=oversized,
        )
        self.assertEqual(resp.status_code, 413)

    def test_body_size_limit_rejects_oversized_chunked_stream(self) -> None:
        def chunk_gen():
            for _ in range(8):
                yield b"a" * 10_000

        resp = self.client.post(
            "/log",
            headers={"X-API-Key": TEST_API_KEY, "Content-Type": "application/json"},
            content=chunk_gen(),
        )
        self.assertEqual(resp.status_code, 413)

    def test_log_requires_valid_api_key_in_header_only(self) -> None:
        payload = {"site": "example-reader", "external_id": "123"}

        # Missing key -> 401
        r_missing = self.client.post("/log", json=payload)
        self.assertEqual(r_missing.status_code, 401)

        # Wrong key -> 401
        r_wrong = self.client.post("/log", json=payload, headers={"X-API-Key": "b" * 64})
        self.assertEqual(r_wrong.status_code, 401)

        # Key in query string -> 400
        r_query = self.client.post(f"/log?api_key={TEST_API_KEY}", json=payload)
        self.assertEqual(r_query.status_code, 400)

    def test_ui_write_routes_enforce_origin_and_custom_header(self) -> None:
        # Foreign origin -> 403
        r_origin = self.client.patch(
            "/api/entries/1",
            json={"favorite": True},
            headers={
                "X-API-Key": TEST_API_KEY,
                "Origin": "https://evil.example",
                "X-Requested-With": "boonmark",
            },
        )
        self.assertEqual(r_origin.status_code, 403)

        # Same origin without X-Requested-With -> 403
        r_header = self.client.patch(
            "/api/entries/1",
            json={"favorite": True},
            headers={
                "X-API-Key": TEST_API_KEY,
                "Origin": "http://127.0.0.1:8000",
            },
        )
        self.assertEqual(r_header.status_code, 403)

    def test_pydantic_rejects_extra_fields_and_non_https_source_url(self) -> None:
        r_extra = self.client.post(
            "/log",
            headers={"X-API-Key": TEST_API_KEY},
            json={"site": "example-reader", "external_id": "1", "unexpected": "boom"},
        )
        self.assertEqual(r_extra.status_code, 422)

        r_http = self.client.post(
            "/log",
            headers={"X-API-Key": TEST_API_KEY},
            json={
                "site": "example-reader",
                "external_id": "1",
                "source_url": "http://example.com/read/1",
            },
        )
        self.assertEqual(r_http.status_code, 422)

    def test_site_creation_rejects_ssrf_and_traversal_rules(self) -> None:
        invalid_payloads = [
            {"slug": "bad1", "label": "Bad", "site_host": "127.0.0.1"},
            {"slug": "bad2", "label": "Bad", "site_host": "localhost"},
            {"slug": "bad3", "label": "Bad", "site_host": "printer.local"},
            {"slug": "bad4", "label": "Bad", "site_host": "*.example.com"},
            {"slug": "bad5", "label": "Bad", "site_host": "example.com", "cover_hosts": [".com"]},
            {"slug": "bad6", "label": "Bad", "site_host": "example.com", "cover_hosts": ["169.254.169.254"]},
            {"slug": "bad7", "label": "Bad", "site_host": "example.com", "cover_hosts": ["*.cdn.example.com"]},
            {"slug": "bad8", "label": "Bad", "site_host": "example.com", "referer": "https://other.com/"},
            {"slug": "bad9", "label": "Bad", "site_host": "example.com", "path_pattern": "/read/../admin"},
        ]
        for body in invalid_payloads:
            resp = self.client.post("/api/sites", json=body, headers=self.auth_headers)
            self.assertEqual(resp.status_code, 422, f"Payload should fail validation: {body}")

    def test_cover_route_blocks_svg_and_path_traversal(self) -> None:
        for bad_name in ("1.svg", "abc.jpg", "../server.py", "..%2fserver.py", "1.jpg.svg"):
            resp = self.client.get(f"/covers/{bad_name}", headers={"X-API-Key": TEST_API_KEY})
            self.assertEqual(resp.status_code, 404, f"Expected 404 for /covers/{bad_name}")

    def test_all_data_and_cover_reads_require_auth(self) -> None:
        protected_paths = (
            "/api/entries",
            "/api/entries/1",
            "/api/facets",
            "/api/sites",
            "/covers/1.jpg",
        )
        for path in protected_paths:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 401, f"Expected 401 without auth for {path}")

        # Wrong key -> 401
        r_wrong = self.client.get("/api/entries", headers={"X-API-Key": "b" * 64})
        self.assertEqual(r_wrong.status_code, 401)

        # Key in query string -> 400
        r_query = self.client.get(f"/api/entries?api_key={TEST_API_KEY}")
        self.assertEqual(r_query.status_code, 400)

    def test_auth_status_login_cookie_and_logout_lifecycle(self) -> None:
        # Unauthenticated status
        r_status0 = self.client.get("/api/auth/status")
        self.assertEqual(r_status0.status_code, 200)
        self.assertEqual(r_status0.json(), {"authenticated": False})
        self.assertEqual(r_status0.headers.get("cache-control"), "no-store")

        # Status with X-API-Key header
        r_status_key = self.client.get("/api/auth/status", headers={"X-API-Key": TEST_API_KEY})
        self.assertEqual(r_status_key.status_code, 200)
        self.assertEqual(r_status_key.json(), {"authenticated": True})

        # Login with wrong key -> 401
        r_bad_login = self.client.post(
            "/api/auth/login",
            json={"api_key": "b" * 64},
            headers={"Origin": "http://127.0.0.1:8000", "X-Requested-With": "boonmark"},
        )
        self.assertEqual(r_bad_login.status_code, 401)
        self.assertIsNone(r_bad_login.headers.get("set-cookie"))

        # Login CSRF checks (foreign Origin / missing X-Requested-With) -> 403
        r_bad_origin = self.client.post(
            "/api/auth/login",
            json={"api_key": TEST_API_KEY},
            headers={"Origin": "https://evil.example", "X-Requested-With": "boonmark"},
        )
        self.assertEqual(r_bad_origin.status_code, 403)

        r_no_hdr = self.client.post(
            "/api/auth/login",
            json={"api_key": TEST_API_KEY},
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        self.assertEqual(r_no_hdr.status_code, 403)

        # Valid login sets HttpOnly; SameSite=Strict cookie
        r_login = self.client.post(
            "/api/auth/login",
            json={"api_key": TEST_API_KEY},
            headers={"Origin": "http://127.0.0.1:8000", "X-Requested-With": "boonmark"},
        )
        self.assertEqual(r_login.status_code, 200)
        set_cookie = r_login.headers.get("set-cookie", "").lower()
        self.assertIn(f"{server.SESSION_COOKIE_NAME}=", set_cookie)
        self.assertIn("httponly", set_cookie)
        self.assertIn("samesite=strict", set_cookie)

        # Over reverse-proxied HTTPS (Tailscale serve), Secure flag is also set
        https_client = TestClient(server.app, base_url="http://127.0.0.1:8000")
        r_https_login = https_client.post(
            "/api/auth/login",
            json={"api_key": TEST_API_KEY},
            headers={
                "Origin": "http://127.0.0.1:8000",
                "X-Requested-With": "boonmark",
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(r_https_login.status_code, 200)
        self.assertIn("secure", r_https_login.headers.get("set-cookie", "").lower())

        # Session cookie authenticates status, cover route, and UI writes (with CSRF header)
        r_status1 = self.client.get("/api/auth/status")
        self.assertEqual(r_status1.json(), {"authenticated": True})

        r_cover = self.client.get("/covers/999999.jpg")
        self.assertEqual(r_cover.status_code, 404)

        # Cookie-authenticated write without X-Requested-With -> 403 (even without Origin)
        r_write_no_hdr = self.client.patch(
            "/api/entries/1",
            json={"favorite": True},
        )
        self.assertEqual(r_write_no_hdr.status_code, 403)

        # Cookie-authenticated write with Origin + X-Requested-With passes auth -> reaches 422 validation
        r_write_ok_auth = self.client.post(
            "/api/sites",
            json={"slug": "bad1", "label": "Bad", "site_host": "127.0.0.1"},
            headers={"Origin": "http://127.0.0.1:8000", "X-Requested-With": "boonmark"},
        )
        self.assertEqual(r_write_ok_auth.status_code, 422)

        # Logout without X-Requested-With while cookie-authenticated -> 403
        r_logout_no_hdr = self.client.post("/api/auth/logout")
        self.assertEqual(r_logout_no_hdr.status_code, 403)

        # Valid logout clears session cookie
        r_logout = self.client.post(
            "/api/auth/logout",
            headers={"Origin": "http://127.0.0.1:8000", "X-Requested-With": "boonmark"},
        )
        self.assertEqual(r_logout.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/status").json(), {"authenticated": False})
        self.assertEqual(self.client.get("/api/entries").status_code, 401)

    def test_tampered_and_expired_session_cookies_rejected(self) -> None:
        valid_token = server._make_session_token()
        tampered = valid_token[:-1] + ("0" if valid_token[-1] != "0" else "1")

        expired_ts = str(int(time.time()) - server.SESSION_TTL_SECONDS - 10)
        expired_nonce = secrets.token_hex(16)
        expired_payload = f"{expired_ts}.{expired_nonce}"
        expired_sig = hmac.new(
            TEST_API_KEY.encode("utf-8"), expired_payload.encode("ascii"), hashlib.sha256
        ).hexdigest()
        expired_token = f"{expired_payload}.{expired_sig}"

        future_ts = str(int(time.time()) + 3600)
        future_nonce = secrets.token_hex(16)
        future_payload = f"{future_ts}.{future_nonce}"
        future_sig = hmac.new(
            TEST_API_KEY.encode("utf-8"), future_payload.encode("ascii"), hashlib.sha256
        ).hexdigest()
        future_token = f"{future_payload}.{future_sig}"

        for bad_cookie in (tampered, expired_token, future_token, "malformed", "123.short.sig"):
            fresh = TestClient(server.app, base_url="http://127.0.0.1:8000")
            hdr = {"Cookie": f"{server.SESSION_COOKIE_NAME}={bad_cookie}"}
            self.assertEqual(fresh.get("/api/entries", headers=hdr).status_code, 401)
            self.assertEqual(fresh.get("/covers/1.jpg", headers=hdr).status_code, 401)
            self.assertEqual(fresh.get("/api/auth/status", headers=hdr).json(), {"authenticated": False})


class SSRFAndSanitizerUnitTests(unittest.TestCase):
    def test_cover_cap_is_5mb(self) -> None:
        self.assertEqual(server.MAX_COVER_BYTES, 5 * 1024 * 1024)

    def test_is_public_ip_blocks_non_global_addresses(self) -> None:
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ]
        for addr in blocked:
            self.assertFalse(server._is_public_ip(addr), f"{addr} must be blocked")
        self.assertTrue(server._is_public_ip("93.184.216.34"))

    def test_validate_cover_url_enforces_allowlist_and_public_dns(self) -> None:
        fake_sites = [
            {
                "slug": "example-reader",
                "site_host": "example.com",
                "cover_hosts": ["cdn.example.com", ".images.example.com"],
                "referer": "https://example.com/",
                "adapter_type": "generic",
            }
        ]
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        private_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

        with patch.object(server, "_get_enabled_sites", return_value=fake_sites):
            with patch.object(server.socket, "getaddrinfo", return_value=public_dns):
                # Valid exact host and dot-prefixed subdomain
                url, ref = server._validate_cover_url("https://cdn.example.com/1.webp", "example-reader")
                self.assertEqual(url, "https://cdn.example.com/1.webp")
                self.assertEqual(ref, "https://example.com/")

                url2, _ = server._validate_cover_url("https://s1.images.example.com/1.jpg", "example-reader")
                self.assertEqual(url2, "https://s1.images.example.com/1.jpg")

                # Rejected: http, non-443 port, credentials, suffix spoofing
                for bad_url in (
                    "http://cdn.example.com/1.jpg",
                    "https://cdn.example.com:8443/1.jpg",
                    "https://user:pass@cdn.example.com/1.jpg",
                    "https://cdn.example.com.evil.example/1.jpg",
                    "https://images.example.com/1.jpg",  # dot-prefixed requires a subdomain
                ):
                    res_url, _ = server._validate_cover_url(bad_url, "example-reader")
                    self.assertIsNone(res_url, f"Expected SSRF rejection for {bad_url}")

            # Rejected when DNS resolves to loopback/private IP
            with patch.object(server.socket, "getaddrinfo", return_value=private_dns):
                res_url, _ = server._validate_cover_url("https://cdn.example.com/1.jpg", "example-reader")
                self.assertIsNone(res_url)

    def test_magic_bytes_allow_only_jpg_png_webp(self) -> None:
        self.assertEqual(server._detect_image_ext(b"\xff\xd8\xff" + b"\x00" * 16), "jpg")
        self.assertEqual(server._detect_image_ext(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16), "png")
        self.assertEqual(server._detect_image_ext(b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 8), "webp")
        self.assertIsNone(server._detect_image_ext(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"))
        self.assertIsNone(server._detect_image_ext(b"<!DOCTYPE html><html></html>"))

    def test_escape_like_escapes_wildcards_and_backslash(self) -> None:
        self.assertEqual(server._escape_like(r"100%_test\x"), r"100\%\_test\\x")


if __name__ == "__main__":
    unittest.main()
