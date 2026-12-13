from __future__ import annotations

import os
import socket
import sys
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
            resp = self.client.get(f"/covers/{bad_name}")
            self.assertEqual(resp.status_code, 404, f"Expected 404 for /covers/{bad_name}")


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
