import asyncio
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.checker import MonitoringCheckRequest, perform_batch_checks, perform_check
from app.config import settings
from app.domain_checker import extract_registrable_domain, parse_rdap_payload
from app.main import app
from app.performance_checker import parse_pagespeed_results
from app.ssl_checker import SslCheckRequest, check_ssl_certificate, classify_ssl_expiry_status
from app.security import DNSResolutionFailedError, SSRFBlockedError, validate_and_resolve_url


class _TestHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ok":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
        elif self.path == "/redirect":
            self.send_response(301)
            self.send_header("Location", "/ok")
            self.end_headers()
        elif self.path == "/redirect-ssrf":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif self.path == "/not-found":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")
        elif self.path == "/error":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"Internal Server Error")
        elif self.path == "/slow":
            time.sleep(2.5)
            self.send_response(200)
            self.end_headers()
        elif self.path == "/contact":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Welcome to our website! Contact us anytime.")
        elif self.path == "/db-broken":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html><body>Error establishing a database connection: Database connection failed</body></html>")
        elif self.path == "/blank":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"   ")
        else:
            self.send_response(200)
            self.end_headers()

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        return


@pytest.fixture(scope="module")
def local_test_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TestHTTPHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def test_ssrf_blocks_private_and_metadata_ips():
    for bad_url in [
        "http://127.0.0.1:8000",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/",
        "ftp://example.com/file",
        "http://[::1]/",
    ]:
        with pytest.raises(SSRFBlockedError):
            validate_and_resolve_url(bad_url, allow_private=False)


def test_ssrf_always_blocks_cloud_metadata_even_with_allow_private():
    with pytest.raises(SSRFBlockedError):
        validate_and_resolve_url("http://169.254.169.254/latest/meta-data/", allow_private=True)


def test_dns_resolution_failure():
    with pytest.raises(DNSResolutionFailedError):
        validate_and_resolve_url("https://nonexistent.invalid.ncriptech.test", allow_private=False)


@pytest.mark.asyncio
async def test_monitoring_scenarios(local_test_server):
    with patch.object(settings, "ALLOW_PRIVATE_NETWORKS", True):
        # 1. HTTP 200 - Online
        res_ok = await perform_check(MonitoringCheckRequest(website_id=1, url=f"{local_test_server}/ok"))
        assert res_ok.is_up is True
        assert res_ok.http_status_code == 200
        assert res_ok.response_time_ms is not None

        # 2. HTTP 301 - Redirect to /ok
        res_redir = await perform_check(MonitoringCheckRequest(website_id=2, url=f"{local_test_server}/redirect"))
        assert res_redir.is_up is True
        assert res_redir.http_status_code == 200
        assert res_redir.redirect_count == 1
        assert res_redir.final_url.endswith("/ok")

        # 3. Redirect SSRF blocked
        res_redir_ssrf = await perform_check(MonitoringCheckRequest(website_id=3, url=f"{local_test_server}/redirect-ssrf"))
        assert res_redir_ssrf.is_up is False

        # 4. HTTP 404 - Unexpected status
        res_404 = await perform_check(MonitoringCheckRequest(website_id=4, url=f"{local_test_server}/not-found"))
        assert res_404.is_up is False
        assert res_404.http_status_code == 404
        assert res_404.failure_category == "HTTP 4xx"

        # 5. HTTP 500 - Server error
        res_500 = await perform_check(MonitoringCheckRequest(website_id=5, url=f"{local_test_server}/error"))
        assert res_500.is_up is False
        assert res_500.http_status_code == 500
        assert res_500.failure_category == "HTTP 5xx"

        # 6. Connection timeout
        res_timeout = await perform_check(MonitoringCheckRequest(website_id=6, url=f"{local_test_server}/slow", timeout=1))
        assert res_timeout.is_up is False
        assert res_timeout.failure_category == "Connection Timeout"

        # 7. Connection refused
        res_refused = await perform_check(MonitoringCheckRequest(website_id=7, url="http://127.0.0.1:59999/test", timeout=5))
        assert res_refused.is_up is False
        assert res_refused.failure_category in ("Connection Refused", "Connection Error")

        # 8. Concurrent batch checks
        batch = await perform_batch_checks([
            MonitoringCheckRequest(website_id=10, url=f"{local_test_server}/ok"),
            MonitoringCheckRequest(website_id=11, url=f"{local_test_server}/not-found"),
            MonitoringCheckRequest(website_id=12, url=f"{local_test_server}/error"),
        ])
        assert len(batch) == 3
        assert batch[0].is_up is True
        assert batch[1].is_up is False
        assert batch[2].is_up is False

        # 9. Content & Availability Checks (keyword exists, keyword missing, blank page, check_path, redirect check)
        res_kw_ok = await perform_check(MonitoringCheckRequest(
            website_id=20,
            url=local_test_server,
            check_path="/contact",
            required_keyword="Welcome to our website",
            forbidden_keyword="Database connection failed",
        ))
        assert res_kw_ok.is_up is True
        assert res_kw_ok.content_check_passed is True

        res_kw_forbidden = await perform_check(MonitoringCheckRequest(
            website_id=21,
            url=f"{local_test_server}/db-broken",
            forbidden_keyword="Database connection failed",
        ))
        assert res_kw_forbidden.is_up is False
        assert res_kw_forbidden.http_status_code == 200
        assert res_kw_forbidden.content_check_passed is False
        assert res_kw_forbidden.failure_category == "Content Check Failed"

        res_blank = await perform_check(MonitoringCheckRequest(
            website_id=22,
            url=f"{local_test_server}/blank",
            required_keyword="Welcome to our website",
        ))
        assert res_blank.is_up is False
        assert res_blank.failure_category == "Content Check Failed"

        res_redir_match = await perform_check(MonitoringCheckRequest(
            website_id=23,
            url=f"{local_test_server}/redirect",
            expected_redirect_url=f"{local_test_server}/ok",
        ))
        assert res_redir_match.is_up is True
        assert res_redir_match.content_check_passed is True

        res_redir_mismatch = await perform_check(MonitoringCheckRequest(
            website_id=24,
            url=f"{local_test_server}/redirect",
            expected_redirect_url=f"{local_test_server}/contact",
        ))
        assert res_redir_mismatch.is_up is False
        assert res_redir_mismatch.failure_category == "Redirect Mismatch"


def test_fastapi_secret_and_health(local_test_server):
    client = TestClient(app)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    unauth = client.post("/api/v1/check", json={"website_id": 1, "url": f"{local_test_server}/ok"})
    assert unauth.status_code == 401

    with patch.object(settings, "ALLOW_PRIVATE_NETWORKS", True):
        auth = client.post(
            "/api/v1/check",
            headers={"X-Monitoring-Secret": settings.MONITORING_ENGINE_SECRET},
            json={"website_id": 1, "url": f"{local_test_server}/ok"},
        )
        assert auth.status_code == 200
        assert auth.json()["is_up"] is True


def test_rdap_domain_parsing_and_verification_states():
    assert extract_registrable_domain("https://sub.example.com/path") == "example.com"
    assert extract_registrable_domain("https://shop.portal.co.uk/home") == "portal.co.uk"
    assert extract_registrable_domain("http://127.0.0.1:8000") is None

    verified_rdap = {
        "events": [{"eventAction": "expiration", "eventDate": "2027-06-15T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Namecheap, Inc."]]]}],
    }
    res_verified = parse_rdap_payload(verified_rdap, "example.com", website_id=1)
    assert res_verified.expiry_status == "verified"
    assert res_verified.registrar == "Namecheap, Inc."
    assert res_verified.days_remaining is not None

    unverified_rdap = {
        "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
        "entities": [],
    }
    res_unverified = parse_rdap_payload(unverified_rdap, "example.de", website_id=2)
    assert res_unverified.expiry_status == "unverified"
    assert res_unverified.expires_at is None


@pytest.mark.asyncio
async def test_ssl_classification_and_http_handling():
    assert classify_ssl_expiry_status(45, is_valid=True, hostname_match=True) == "valid"
    assert classify_ssl_expiry_status(8, is_valid=True, hostname_match=True) == "expiring"
    assert classify_ssl_expiry_status(3, is_valid=True, hostname_match=True) == "critical"
    assert classify_ssl_expiry_status(45, is_valid=False, hostname_match=True) == "critical"
    assert classify_ssl_expiry_status(45, is_valid=True, hostname_match=False) == "critical"

    res_http = await check_ssl_certificate(SslCheckRequest(website_id=1, url="http://example.com"))
    assert res_http.ssl_status == "not_applicable"
    assert res_http.is_valid is False

    res_ssrf = await check_ssl_certificate(SslCheckRequest(website_id=2, url="https://127.0.0.1:8443"))
    assert res_ssrf.ssl_status == "critical"
    assert res_ssrf.is_valid is False


def test_pagespeed_payload_parsing():
    mobile_payload = {
        "lighthouseResult": {
            "categories": {"performance": {"score": 0.78}},
            "audits": {
                "largest-contentful-paint": {"numericValue": 2450.2},
                "interaction-to-next-paint": {"numericValue": 140.0},
                "cumulative-layout-shift": {"numericValue": 0.042},
                "interactive": {"numericValue": 3100.5},
                "server-response-time": {"numericValue": 180.0},
            },
        }
    }
    desktop_payload = {
        "lighthouseResult": {
            "categories": {"performance": {"score": 0.96}},
            "audits": {},
        }
    }

    res = parse_pagespeed_results(mobile_payload, desktop_payload, website_id=99)
    assert res.mobile_score == 78
    assert res.desktop_score == 96
    assert res.lcp_ms == 2450
    assert res.inp_ms == 140
    assert res.cls == 0.042
    assert res.load_time_ms == 3100
    assert res.ttfb_ms == 180
