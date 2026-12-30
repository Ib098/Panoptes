from __future__ import annotations

import http.client
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

BRIDGE_DIR = Path(__file__).resolve().parent.parent
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from presets import ConcurrencyLimitError, PresetRunner, get_capabilities  # noqa: E402
from security import (  # noqa: E402
    SecurityValidationError,
    is_public_ip,
    redact_set_cookie_values,
    resolve_and_verify_public_host,
    strip_ansi_and_controls,
    validate_host_header,
    validate_origin_header,
    validate_public_hostname_or_ip,
    validate_public_url,
    verify_token,
)
from server import create_bridge_server  # noqa: E402


class TestBridgeSecurityHelpers(unittest.TestCase):
    def test_verify_token_constant_time(self) -> None:
        self.assertTrue(verify_token("abc123", "abc123"))
        self.assertFalse(verify_token("abc124", "abc123"))
        self.assertFalse(verify_token(None, "abc123"))
        self.assertFalse(verify_token("", "abc123"))

    def test_validate_host_header_strict(self) -> None:
        self.assertTrue(validate_host_header("127.0.0.1:8765", 8765))
        self.assertFalse(validate_host_header("localhost:8765", 8765))
        self.assertFalse(validate_host_header("evil.rebind.example:8765", 8765))
        self.assertFalse(validate_host_header("0.0.0.0:8765", 8765))
        self.assertFalse(validate_host_header("127.0.0.1:9999", 8765))

    def test_validate_origin_header(self) -> None:
        valid_ext = "chrome-extension://" + ("a" * 32)
        self.assertEqual(validate_origin_header(None), (True, None))
        self.assertEqual(validate_origin_header(valid_ext), (True, valid_ext))
        self.assertEqual(validate_origin_header(valid_ext, "a" * 32), (True, valid_ext))
        self.assertEqual(validate_origin_header(valid_ext, "b" * 32), (False, None))
        self.assertEqual(validate_origin_header("https://evil.com"), (False, None))
        self.assertEqual(validate_origin_header("http://127.0.0.1:8765"), (False, None))
        self.assertEqual(validate_origin_header("null"), (False, None))
        self.assertEqual(validate_origin_header(""), (False, None))
        self.assertEqual(validate_origin_header("   "), (False, None))

    def test_is_public_ip_blocks_private_and_special_ranges(self) -> None:
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("1.1.1.1"))
        for bad in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ):
            self.assertFalse(is_public_ip(bad), f"Expected blocked IP: {bad}")

    def test_validate_target_rejects_injection_and_private_hosts(self) -> None:
        self.assertEqual(validate_public_hostname_or_ip("example.com"), "example.com")
        for bad in (
            "-p-",
            "/etc/passwd",
            "example.com;id",
            "example.com && whoami",
            "localhost",
            "router.local",
            "db.internal",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "[::1]",
        ):
            with self.assertRaises(SecurityValidationError, msg=f"Should reject: {bad}"):
                validate_public_hostname_or_ip(bad)

    def test_validate_public_url(self) -> None:
        url, host = validate_public_url("https://example.com/path")
        self.assertEqual(url, "https://example.com/path")
        self.assertEqual(host, "example.com")
        for bad in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@example.com/",
            "http://127.0.0.1:8080/",
            "http://169.254.169.254/latest/meta-data/",
        ):
            with self.assertRaises(SecurityValidationError, msg=f"Should reject URL: {bad}"):
                validate_public_url(bad)

    def test_dns_anti_ssrf_blocks_private_resolution(self) -> None:
        fake_private = [(2, 1, 6, "", ("169.254.169.254", 0))]
        with self.assertRaises(SecurityValidationError):
            resolve_and_verify_public_host("rebind.example.com", resolver=lambda *_: fake_private)

        fake_public = [(2, 1, 6, "", ("93.184.216.34", 0))]
        self.assertEqual(
            resolve_and_verify_public_host("example.com", resolver=lambda *_: fake_public),
            ["93.184.216.34"],
        )

    def test_strip_ansi_and_redact_set_cookie(self) -> None:
        dirty = "HTTP/1.1 200 OK\r\n\x1b[31mSet-Cookie: PHPSESSID=supersecret123; HttpOnly; Secure\x1b[0m\x00\nX-Test: ok"
        cleaned = strip_ansi_and_controls(dirty)
        redacted = redact_set_cookie_values(cleaned)
        self.assertNotIn("\x1b", redacted)
        self.assertNotIn("\x00", redacted)
        self.assertNotIn("supersecret123", redacted)
        self.assertIn("Set-Cookie: PHPSESSID=<redacted>; HttpOnly; Secure", redacted)


class TestBridgePresetsAndHttp(unittest.TestCase):
    def setUp(self) -> None:
        self.token = "test-token-" + ("x" * 32)
        self.server, _ = create_bridge_server(port=0, token=self.token)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, object]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = headers.copy() if headers is not None else {}
            if "Host" not in hdrs:
                hdrs["Host"] = f"127.0.0.1:{self.port}"
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw) if raw else {}
            return resp.status, parsed
        finally:
            conn.close()

    def test_auth_host_and_origin_enforcement(self) -> None:
        # Missing token -> 401
        status, _ = self._request("GET", "/health")
        self.assertEqual(status, 401)

        # Invalid token -> 401
        status, _ = self._request("GET", "/health", headers={"X-Panoptes-Token": "wrong"})
        self.assertEqual(status, 401)

        # Bad Host (DNS rebinding) -> 403
        status, _ = self._request(
            "GET",
            "/health",
            headers={"Host": f"evil.example:{self.port}", "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 403)

        # Web Origin -> 403
        status, _ = self._request(
            "GET",
            "/health",
            headers={"Origin": "https://evil.com", "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 403)

        # Present but empty Origin -> 403
        status, _ = self._request(
            "GET",
            "/health",
            headers={"Origin": "", "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 403)

        # Valid extension Origin + valid token -> 200
        ext_origin = "chrome-extension://" + ("a" * 32)
        status, data = self._request(
            "GET",
            "/health",
            headers={"Origin": ext_origin, "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok"))

    def test_capabilities_never_exposes_binary_paths(self) -> None:
        status, data = self._request(
            "GET",
            "/capabilities",
            headers={"X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 200)
        presets = data.get("presets")
        self.assertIsInstance(presets, dict)
        assert isinstance(presets, dict)
        self.assertEqual(
            set(presets.keys()),
            {"BRG-01", "BRG-02", "BRG-03", "BRG-04", "BRG-05", "BRG-06", "BRG-07", "BRG-08"},
        )
        self.assertEqual(presets["BRG-06"]["tool"], "sslyze")
        self.assertEqual(presets["BRG-07"]["tool"], "dnstwist")
        self.assertEqual(presets["BRG-08"]["tool"], "tcptraceroute")
        for item in presets.values():
            self.assertNotIn("path", item)
            self.assertNotIn("binary", item)

    def test_payload_size_and_allowlist_rejection(self) -> None:
        # Payload > 4096 -> 413
        big_body = json.dumps({"presetId": "BRG-05", "target": "https://example.com/" + ("a" * 4200)}).encode("utf-8")
        status, _ = self._request(
            "POST",
            "/recon/run",
            body=big_body,
            headers={"Content-Type": "application/json", "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 413)

        # Unknown field 'command' -> 400
        bad_keys = json.dumps({"presetId": "BRG-01", "target": "example.com", "command": "id"}).encode("utf-8")
        status, _ = self._request(
            "POST",
            "/recon/run",
            body=bad_keys,
            headers={"Content-Type": "application/json", "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 400)

        # Forbidden preset -> 400
        bad_preset = json.dumps({"presetId": "sqlmap", "target": "example.com"}).encode("utf-8")
        status, _ = self._request(
            "POST",
            "/recon/run",
            body=bad_preset,
            headers={"Content-Type": "application/json", "X-Panoptes-Token": self.token},
        )
        self.assertEqual(status, 400)

    def test_curl_redirect_loop_blocks_ssrf_location(self) -> None:
        runner = PresetRunner()
        calls: list[list[str]] = []

        def fake_proc(args: list[str], _timeout: float, _cap: int):
            calls.append(args)
            out = (
                "HTTP/1.1 302 Found\n"
                "Set-Cookie: sid=mysecretvalue; HttpOnly\n"
                "Location: http://169.254.169.254/latest/meta-data/\n"
            )
            return 0, out, "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="curl"),
            mock.patch("presets.resolve_and_verify_public_host", return_value=["93.184.216.34"]),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-05", "https://example.com")

        self.assertEqual(len(calls), 1)
        self.assertIn("--max-redirs", calls[0])
        self.assertIn("0", calls[0])
        self.assertIn("--resolve", calls[0])
        resolve_idx = calls[0].index("--resolve")
        self.assertEqual(calls[0][resolve_idx + 1], "example.com:443:93.184.216.34")
        self.assertNotIn("mysecretvalue", res["output"])
        self.assertIn("<redacted>", res["output"])
        self.assertIn("anti-SSRF", res["output"])

    def test_concurrency_semaphore_limit(self) -> None:
        runner = PresetRunner(max_concurrency=2)
        self.assertTrue(runner._semaphore.acquire(blocking=False))
        self.assertTrue(runner._semaphore.acquire(blocking=False))
        try:
            with mock.patch("presets.find_preset_binary", return_value="curl"):
                with self.assertRaises(ConcurrencyLimitError):
                    runner.run("BRG-05", "https://example.com")
        finally:
            runner._semaphore.release()
            runner._semaphore.release()

    def test_whatweb_disables_redirects(self) -> None:
        runner = PresetRunner()
        calls: list[tuple[list[str], float]] = []

        def fake_proc(args: list[str], timeout: float, _cap: int):
            calls.append((args, timeout))
            return 0, "https://example.com [200 OK]", "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="whatweb"),
            mock.patch("presets.resolve_and_verify_public_host", return_value=["93.184.216.34"]),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-02", "https://example.com")

        self.assertEqual(res["exitCode"], 0)
        self.assertEqual(len(calls), 1)
        args, timeout = calls[0]
        self.assertEqual(timeout, 45)
        self.assertIn("--follow-redirect=never", args)
        self.assertIn("--max-redirects=0", args)
        self.assertNotIn("--max-redirects", args)

    def test_nmap_uses_validated_public_ip(self) -> None:
        runner = PresetRunner()
        calls: list[list[str]] = []

        def fake_proc(args: list[str], _timeout: float, _cap: int):
            calls.append(args)
            return 0, "Nmap scan report", "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="nmap"),
            mock.patch("presets.resolve_and_verify_public_host", return_value=["93.184.216.34"]),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-01", "example.com")

        self.assertEqual(res["target"], "example.com")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][-2:], ["--", "93.184.216.34"])

    def test_curl_resolve_pins_ip_port_ipv6_and_redirects(self) -> None:
        self.assertEqual(
            PresetRunner._format_curl_resolve("http://example.com/a", "example.com", "93.184.216.34"),
            "example.com:80:93.184.216.34",
        )
        self.assertEqual(
            PresetRunner._format_curl_resolve("https://example.com:8443/a", "example.com", "2001:db8::1"),
            "example.com:8443:[2001:db8::1]",
        )

        runner = PresetRunner()
        calls: list[list[str]] = []

        def fake_proc(args: list[str], _timeout: float, _cap: int):
            calls.append(args)
            if len(calls) == 1:
                return 0, "HTTP/1.1 301 Moved Permanently\nLocation: https://www.example.org/\n", "", False, False
            return 0, "HTTP/1.1 200 OK\n", "", False, False

        def fake_resolve(host: str) -> list[str]:
            return ["93.184.216.34"] if host == "example.com" else ["2001:db8::10"]

        with (
            mock.patch("presets.find_preset_binary", return_value="curl"),
            mock.patch("presets.resolve_and_verify_public_host", side_effect=fake_resolve),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-05", "http://example.com")

        self.assertEqual(res["summary"]["hops"], 2)
        self.assertEqual(calls[0][calls[0].index("--resolve") + 1], "example.com:80:93.184.216.34")
        self.assertEqual(calls[1][calls[1].index("--resolve") + 1], "www.example.org:443:[2001:db8::10]")

    def test_handler_timeout_and_generic_500_on_unexpected_error(self) -> None:
        self.assertEqual(self.server.RequestHandlerClass.timeout, 15)
        failing_runner = mock.Mock()
        failing_runner.run.side_effect = RuntimeError("internal-secret-boom")
        server, token = create_bridge_server(port=0, token=self.token, runner=failing_runner)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                body = json.dumps({"presetId": "BRG-05", "target": "https://example.com"}).encode("utf-8")
                conn.request(
                    "POST",
                    "/recon/run",
                    body=body,
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Content-Type": "application/json",
                        "X-Panoptes-Token": token,
                    },
                )
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8")
                data = json.loads(raw)
                self.assertEqual(resp.status, 500)
                self.assertFalse(data.get("ok"))
                self.assertNotIn("internal-secret-boom", raw)
                self.assertNotIn("Traceback", raw)
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dig_omits_double_dash_separator(self) -> None:
        runner = PresetRunner()
        calls: list[list[str]] = []

        def fake_proc(args: list[str], _timeout: float, _cap: int):
            calls.append(args)
            return 0, "example.com. 300 IN A 93.184.216.34", "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="dig"),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-04", "example.com")

        self.assertEqual(res["exitCode"], 0)
        self.assertEqual(len(calls), 6)
        for args in calls:
            self.assertNotIn("--", args)
            self.assertEqual(args[:5], ["dig", "+noall", "+answer", "+tries=2", "+time=4"])
        self.assertEqual(calls[0][5:], ["example.com", "A"])
        self.assertEqual(calls[-1][5:], ["_dmarc.example.com", "TXT"])

    def test_sslyze_readonly_flags_and_anti_ssrf(self) -> None:
        runner = PresetRunner()
        calls: list[tuple[list[str], float]] = []

        def fake_proc(args: list[str], timeout: float, _cap: int):
            calls.append((args, timeout))
            return 0, "SCAN RESULTS: TLS 1.3 OK", "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="sslyze"),
            mock.patch("presets.resolve_and_verify_public_host", return_value=["93.184.216.34"]),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-06", "example.com")

        self.assertEqual(res["target"], "example.com")
        self.assertEqual(res["tool"], "sslyze")
        self.assertEqual(len(calls), 1)
        args, timeout = calls[0]
        self.assertEqual(timeout, 60)
        self.assertEqual(
            args,
            [
                "sslyze",
                "--certinfo",
                "--sslv2",
                "--sslv3",
                "--tlsv1",
                "--tlsv1_1",
                "--tlsv1_2",
                "--tlsv1_3",
                "--",
                "example.com:443",
            ],
        )
        for invasive in ("--heartbleed", "--robot", "--openssl_ccs", "--reneg"):
            self.assertNotIn(invasive, args)

        with (
            mock.patch("presets.find_preset_binary", return_value="sslyze"),
            mock.patch(
                "presets.resolve_and_verify_public_host",
                side_effect=SecurityValidationError("IP privado bloqueado"),
            ),
        ):
            with self.assertRaises(SecurityValidationError):
                runner.run("BRG-06", "rebind.example.com")

    def test_dnstwist_root_domain_conservative_flags_and_anti_ssrf(self) -> None:
        runner = PresetRunner()
        calls: list[tuple[list[str], float]] = []

        def fake_proc(args: list[str], timeout: float, _cap: int):
            calls.append((args, timeout))
            return 0, "fuzzer,domain,dns_a\noriginal,example.com,93.184.216.34\n", "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="dnstwist"),
            mock.patch("presets.resolve_and_verify_public_host", return_value=["93.184.216.34"]),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-07", "app.example.com", root_domain="example.com")

        self.assertEqual(res["target"], "example.com")
        self.assertEqual(res["tool"], "dnstwist")
        self.assertEqual(len(calls), 1)
        args, timeout = calls[0]
        self.assertEqual(timeout, 75)
        self.assertEqual(args, ["dnstwist", "--registered", "--format", "csv", "example.com"])

        with (
            mock.patch("presets.find_preset_binary", return_value="dnstwist"),
            mock.patch(
                "presets.resolve_and_verify_public_host",
                side_effect=SecurityValidationError("IP privado bloqueado"),
            ),
        ):
            with self.assertRaises(SecurityValidationError):
                runner.run("BRG-07", "rebind.example.com")

    def test_tcptraceroute_pins_validated_ip_and_blocks_ssrf(self) -> None:
        runner = PresetRunner()
        calls: list[tuple[list[str], float]] = []

        def fake_proc(args: list[str], timeout: float, _cap: int):
            calls.append((args, timeout))
            return 0, "1  93.184.216.34  10.2 ms [open]", "", False, False

        with (
            mock.patch("presets.find_preset_binary", return_value="tcptraceroute"),
            mock.patch("presets.resolve_and_verify_public_host", return_value=["93.184.216.34"]),
            mock.patch.object(runner, "_run_capped_process", side_effect=fake_proc),
        ):
            res = runner.run("BRG-08", "example.com")

        self.assertEqual(res["target"], "example.com")
        self.assertEqual(res["tool"], "tcptraceroute")
        self.assertEqual(res["summary"], {"resolvedIp": "93.184.216.34", "port": 443})
        self.assertEqual(len(calls), 1)
        args, timeout = calls[0]
        self.assertEqual(timeout, 30)
        self.assertEqual(args, ["tcptraceroute", "-m", "20", "-q", "1", "93.184.216.34", "443"])

        with (
            mock.patch("presets.find_preset_binary", return_value="tcptraceroute"),
            mock.patch(
                "presets.resolve_and_verify_public_host",
                side_effect=SecurityValidationError("IP privado bloqueado"),
            ),
        ):
            with self.assertRaises(SecurityValidationError):
                runner.run("BRG-08", "rebind.example.com")

    def test_get_capabilities_keys(self) -> None:
        caps = get_capabilities()
        self.assertEqual(
            sorted(caps.keys()),
            ["BRG-01", "BRG-02", "BRG-03", "BRG-04", "BRG-05", "BRG-06", "BRG-07", "BRG-08"],
        )
        for pid in ("BRG-06", "BRG-07", "BRG-08"):
            self.assertNotIn("path", caps[pid])
            self.assertNotIn("binary", caps[pid])


if __name__ == "__main__":
    unittest.main()
