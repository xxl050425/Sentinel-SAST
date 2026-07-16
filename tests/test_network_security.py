import http.server
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from network_utils import (  # noqa: E402
    PRIVATE_TARGETS_ENV,
    UnsafeTargetError,
    secure_urlopen,
    validate_target_url,
)
from advanced_engine import _clone_repository, scan_remote_url  # noqa: E402


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    location = ""

    def do_GET(self):  # noqa: N802
        self.send_response(302)
        self.send_header("Location", self.location)
        self.end_headers()

    def log_message(self, *_args):
        return


class NetworkSecurityTests(unittest.TestCase):
    def test_literal_private_target_is_blocked_by_default(self):
        with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "0"}):
            with self.assertRaises(UnsafeTargetError):
                validate_target_url("http://127.0.0.1:8080/")

    def test_dns_resolution_checks_every_address(self):
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]
        with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "0"}), \
                mock.patch("network_utils.socket.getaddrinfo", return_value=answers):
            with self.assertRaises(UnsafeTargetError):
                validate_target_url("https://example.test/")

    def test_explicit_opt_in_allows_private_target(self):
        with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "1"}):
            self.assertEqual(validate_target_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080/")

    def test_userinfo_in_url_is_rejected_even_when_opted_in(self):
        with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "1"}):
            with self.assertRaises(ValueError):
                validate_target_url("http://user:pass@127.0.0.1:8080/")

    def test_redirect_destination_is_revalidated(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        _RedirectHandler.location = "http://127.0.0.1:9/private"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = "http://127.0.0.1:%d/start" % server.server_port
            # The local HTTP server must be reachable so urllib can process its
            # 302 response. The validator mock supplies the redirect policy
            # failure that this test is specifically exercising.
            with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "1"}), \
                    mock.patch("network_utils.validate_target_url", side_effect=[None, UnsafeTargetError("blocked")]) as validate:
                with self.assertRaises(UnsafeTargetError):
                    request = __import__("urllib.request", fromlist=["Request"]).Request(url)
                    secure_urlopen(request, timeout=3)
            self.assertEqual(validate.call_count, 2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_repository_scan_validates_target_before_git_clone(self):
        with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "0"}), \
                mock.patch("advanced_engine._clone_repository") as clone:
            with self.assertRaises(UnsafeTargetError):
                scan_remote_url("http://127.0.0.1/private.git", online=False)
        clone.assert_not_called()

    def test_git_clone_disables_http_redirects(self):
        process = mock.Mock(returncode=1)
        process.communicate.return_value = ("", "clone failed")
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch("advanced_engine.subprocess.Popen", return_value=process) as popen:
            cloned, _error = _clone_repository(
                "https://example.test/repository.git", Path(temp) / "repository", None,
            )
        self.assertFalse(cloned)
        self.assertEqual(popen.call_count, 2)
        for call in popen.call_args_list:
            command = call.args[0]
            self.assertEqual(command[:4], ["git", "-c", "http.followRedirects=false", "clone"])


if __name__ == "__main__":
    unittest.main()
