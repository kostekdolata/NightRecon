"""Scope and display regression tests for read-only local diagnostics."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import socket
import ssl
import sys
from threading import Thread
import unittest
from unittest.mock import patch

from red_night_app.local_checks import check_loopback_http, format_inventory, loopback_endpoint, windows_inventory


class LocalChecksTests(unittest.TestCase):
    def test_inventory_distinguishes_bindings_from_reachability(self):
        result = format_inventory({
            "firewall": [{"Name": "Public", "Enabled": "True"}, {"Name": "Private", "Enabled": "False"}],
            "tcp": [{"LocalAddress": "::", "LocalPort": 80}, {"LocalAddress": "127.0.0.1", "LocalPort": 8080},
                    {"LocalAddress": "::ffff:127.0.0.1", "LocalPort": 8080},
                    {"LocalAddress": "192.0.2.1", "LocalPort": 5432}, {"LocalAddress": "bad", "LocalPort": 25}],
            "udp": None,
        })
        for label in ("Public: On", "Private: Off", "Domain: Unavailable", "All interfaces", "Non-loopback interface",
                      "127.0.0.1:8080  (Loopback only)", f"[{ipaddress.ip_address('::ffff:127.0.0.1')}]:8080  (Loopback only)", "UDP: unavailable",
                      "not proof of network reachability"):
            self.assertIn(label, result)
        self.assertNotIn(":25 ", result)

    def test_listener_list_is_bounded(self):
        report = format_inventory({"tcp": [{"LocalAddress": "0.0.0.0", "LocalPort": i} for i in range(1, 202)]})
        self.assertIn("limited to the first 200", report)
        self.assertNotIn("0.0.0.0:201", report)

    def test_rejected_addresses_never_open_a_socket(self):
        with patch("red_night_app.local_checks.socket.create_connection") as connect:
            for url in ("http://192.0.2.1", "http://localhost.example", "http://localhost@127.0.0.1",
                        "http://127.1", "http://2130706433", "http://[::ffff:127.0.0.1]",
                        "file://localhost", "http://localhost:0", "http://localhost:99999",
                        "http://localhost/?token=x", "http://localhost/#x", "http://localhost /", "http://\nlocalhost"):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    check_loopback_http(url)
            connect.assert_not_called()
        self.assertEqual(loopback_endpoint("https://[::1]:8443/health"), ("https", "::1", 8443, "/health"))

    def test_head_reports_headers_without_following_redirect_or_exposing_values(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                requests.append((self.command, self.path, self.headers["Host"]))
                self.send_response(302)
                self.send_header("Location", "http://192.0.2.1/private")
                self.send_header("Content-Security-Policy", "private-test-value")
                self.end_headers()

            def log_message(self, *_args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_port
                with patch.dict("os.environ", {"http_proxy": "http://192.0.2.10:8080"}):
                    result = check_loopback_http(f"http://localhost:{port}/health")
                self.assertEqual(requests, [("HEAD", "/health", f"localhost:{port}")])
                self.assertIn("HTTP status: 302", result)
                self.assertIn("Content-Security-Policy: present", result)
                self.assertIn("Redirect not followed", result)
                self.assertNotIn("192.0.2.1", result)
                self.assertNotIn("private-test-value", result)
            finally:
                server.shutdown()
                thread.join()

    def test_untrusted_tls_stops_before_http(self):
        with patch("red_night_app.local_checks.socket.create_connection") as connect, \
                patch("red_night_app.local_checks.ssl.create_default_context") as tls, \
                patch("red_night_app.local_checks.HTTPConnection") as http:
            tls.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError()
            result = check_loopback_http("https://localhost:8443")
            connect.assert_called_once_with(("127.0.0.1", 8443), timeout=3)
            tls.return_value.wrap_socket.assert_called_once_with(connect.return_value, server_hostname="localhost")
            http.return_value.request.assert_not_called()
            self.assertIn("No HTTP request was sent", result)

    @unittest.skipUnless(sys.platform == "win32", "requires Windows local OS APIs")
    def test_runner_reads_real_windows_inventory(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            report = windows_inventory()
        self.assertIn(f"TCP  127.0.0.1:{port}  (Loopback only)", report)
        self.assertIn("Windows Firewall (effective profile settings):", report)
        self.assertIn("Local TCP listeners and UDP bindings:", report)
        self.assertRegex(report, r"(?m)^  TCP  \S+:\d+")
