import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from spoofable_ip_detector.cli import main
from spoofable_ip_detector.scanner import scan_path


class ScannerTests(unittest.TestCase):
    def test_unchecked_cloudflare_header_reaches_allowlist(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "app.py"
            source.write_text(
                'client_ip = request.headers.get("CF-Connecting-IP")\n'
                'if client_ip not in ALLOWED_IPS:\n'
                '    abort(403)\n', encoding="utf-8"
            )
            findings = scan_path(Path(directory))
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0].path, findings[0].line, findings[0].restriction_line),
                         ("app.py", 1, 2))

    def test_visible_peer_range_check_excludes_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "app.py"
            source.write_text(
                'peer = ipaddress.ip_address(request.remote_addr)\n'
                'if not any(peer in cidr for cidr in CLOUDFLARE_CIDRS):\n'
                '    abort(403)\n'
                'client_ip = request.headers.get("CF-Connecting-IP")\n'
                'if client_ip not in ALLOWED_IPS:\n'
                '    abort(403)\n', encoding="utf-8"
            )
            self.assertEqual(scan_path(Path(directory)), [])

    def test_peer_check_after_restriction_does_not_hide_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "app.py"
            source.write_text(
                'client_ip = request.headers.get("CF-Connecting-IP")\n'
                'if client_ip not in ALLOWED_IPS: abort(403)\n'
                'peer = ipaddress.ip_address(request.remote_addr)\n'
                'if peer in CLOUDFLARE_CIDRS: log("trusted")\n', encoding="utf-8"
            )
            self.assertEqual(len(scan_path(Path(directory))), 1)

    def test_comments_and_unrelated_header_use_are_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "app.js"
            source.write_text(
                '// req.headers["CF-Connecting-IP"]\n'
                'const ip = req.headers["X-Original-IP"];\n'
                'console.log(ip);\n', encoding="utf-8"
            )
            self.assertEqual(scan_path(Path(directory)), [])

    def test_symlink_outside_scan_root_is_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside.py"
            outside.write_text('x = h["CF-Connecting-IP"]\nif x in ALLOWED_IPS: pass\n')
            scan_root = root / "scan"
            scan_root.mkdir()
            (scan_root / "link.py").symlink_to(outside)
            self.assertEqual(scan_path(scan_root), [])

    def test_json_cli_and_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "app.go"
            source.write_text('ip := r.Header.Get("CF-Connecting-IP")\n'
                              'if blocked_ips[ip] { return }\n', encoding="utf-8")
            from io import StringIO
            output = StringIO()
            with patch("sys.stdout", output):
                status = main([directory, "--format", "json", "--fail-on-findings"])
            data = json.loads(output.getvalue())
        self.assertEqual(status, 1)
        self.assertEqual(data["finding_count"], 1)


if __name__ == "__main__":
    unittest.main()
