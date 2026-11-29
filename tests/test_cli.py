"""Unit tests for wsproject.cli using synthetic PDML fixtures (no real captures)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from wsproject import cli

try:
    from tests.test_dns_flags_regression import _MASKED_DNS_PDML
except ImportError:
    from test_dns_flags_regression import _MASKED_DNS_PDML

_GREETING_HEX = b"220 mail.example.test ESMTP\r\n".hex()
_SMTP_PDML = f"""<?xml version="1.0" encoding="utf-8"?>
<pdml version="0">
  <packet>
    <proto name="frame">
      <field name="frame.number" show="1"/>
      <field name="frame.time_epoch" show="1700000001.000"/>
      <field name="frame.time_relative" show="0.000"/>
      <field name="frame.len" show="66"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="10.0.0.2"/>
      <field name="ip.dst" show="10.0.0.10"/>
    </proto>
    <proto name="tcp">
      <field name="tcp.stream" show="0"/>
      <field name="tcp.srcport" show="50000"/>
      <field name="tcp.dstport" show="25"/>
      <field name="tcp.seq" show="0"/>
      <field name="tcp.seq_raw" show="1000"/>
      <field name="tcp.ack" show="0"/>
      <field name="tcp.ack_raw" show="0"/>
      <field name="tcp.len" show="0"/>
      <field name="tcp.hdr_len" show="32"/>
      <field name="tcp.flags" show="0x0002"/>
      <field name="tcp.flags.syn" show="1"/>
      <field name="tcp.flags.ack" show="0"/>
      <field name="tcp.options.mss_val" show="1460"/>
    </proto>
  </packet>
  <packet>
    <proto name="frame">
      <field name="frame.number" show="2"/>
      <field name="frame.time_epoch" show="1700000001.010"/>
      <field name="frame.time_relative" show="0.010"/>
      <field name="frame.len" show="66"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="10.0.0.10"/>
      <field name="ip.dst" show="10.0.0.2"/>
    </proto>
    <proto name="tcp">
      <field name="tcp.stream" show="0"/>
      <field name="tcp.srcport" show="25"/>
      <field name="tcp.dstport" show="50000"/>
      <field name="tcp.seq" show="0"/>
      <field name="tcp.seq_raw" show="2000"/>
      <field name="tcp.ack" show="1"/>
      <field name="tcp.ack_raw" show="1001"/>
      <field name="tcp.len" show="0"/>
      <field name="tcp.hdr_len" show="32"/>
      <field name="tcp.flags" show="0x0012"/>
      <field name="tcp.flags.syn" show="1"/>
      <field name="tcp.flags.ack" show="1"/>
      <field name="tcp.options.mss_val" show="1460"/>
    </proto>
  </packet>
  <packet>
    <proto name="frame">
      <field name="frame.number" show="3"/>
      <field name="frame.time_epoch" show="1700000001.020"/>
      <field name="frame.time_relative" show="0.020"/>
      <field name="frame.len" show="54"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="10.0.0.2"/>
      <field name="ip.dst" show="10.0.0.10"/>
    </proto>
    <proto name="tcp">
      <field name="tcp.stream" show="0"/>
      <field name="tcp.srcport" show="50000"/>
      <field name="tcp.dstport" show="25"/>
      <field name="tcp.seq" show="1"/>
      <field name="tcp.seq_raw" show="1001"/>
      <field name="tcp.ack" show="1"/>
      <field name="tcp.ack_raw" show="2001"/>
      <field name="tcp.len" show="0"/>
      <field name="tcp.hdr_len" show="20"/>
      <field name="tcp.flags" show="0x0010"/>
      <field name="tcp.flags.ack" show="1"/>
    </proto>
  </packet>
  <packet>
    <proto name="frame">
      <field name="frame.number" show="4"/>
      <field name="frame.time_epoch" show="1700000001.050"/>
      <field name="frame.time_relative" show="0.050"/>
      <field name="frame.len" show="83"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="10.0.0.10"/>
      <field name="ip.dst" show="10.0.0.2"/>
    </proto>
    <proto name="tcp">
      <field name="tcp.stream" show="0"/>
      <field name="tcp.srcport" show="25"/>
      <field name="tcp.dstport" show="50000"/>
      <field name="tcp.seq" show="1"/>
      <field name="tcp.seq_raw" show="2001"/>
      <field name="tcp.ack" show="1"/>
      <field name="tcp.ack_raw" show="1001"/>
      <field name="tcp.len" show="29"/>
      <field name="tcp.hdr_len" show="20"/>
      <field name="tcp.flags" show="0x0018"/>
      <field name="tcp.flags.push" show="1"/>
      <field name="tcp.flags.ack" show="1"/>
      <field name="tcp.payload" value="{_GREETING_HEX}"/>
    </proto>
    <proto name="smtp">
      <field name="smtp.response.code" show="220"/>
    </proto>
  </packet>
</pdml>
""".encode("utf-8")

_TRACE_FILL_HEX = b"@ABCDEFGHIJKLMNO".hex()
_TRACE_PDML = f"""<?xml version="1.0" encoding="utf-8"?>
<pdml version="0">
  <packet>
    <proto name="frame">
      <field name="frame.number" show="1"/>
      <field name="frame.time_epoch" show="1700000002.000"/>
      <field name="frame.time_relative" show="0.000"/>
      <field name="frame.len" show="60"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="192.168.1.10"/>
      <field name="ip.dst" show="8.8.8.8"/>
      <field name="ip.ttl" show="1"/>
      <field name="ip.id" show="0x1111"/>
    </proto>
    <proto name="udp">
      <field name="udp.srcport" show="40001"/>
      <field name="udp.dstport" show="53"/>
      <field name="udp.length" show="24"/>
      <field name="udp.payload" value="{_TRACE_FILL_HEX}"/>
    </proto>
    <proto name="dns"/>
  </packet>
  <packet>
    <proto name="frame">
      <field name="frame.number" show="2"/>
      <field name="frame.time_epoch" show="1700000002.005"/>
      <field name="frame.time_relative" show="0.005"/>
      <field name="frame.len" show="70"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="192.168.1.1"/>
      <field name="ip.dst" show="192.168.1.10"/>
      <field name="ip.ttl" show="64"/>
      <field name="ip.id" show="0x2222"/>
    </proto>
    <proto name="icmp">
      <field name="icmp.type" show="11"/>
      <field name="icmp.code" show="0"/>
      <proto name="ip">
        <field name="ip.src" show="192.168.1.10"/>
        <field name="ip.dst" show="8.8.8.8"/>
        <field name="ip.proto" show="17"/>
        <field name="ip.id" show="0x1111"/>
        <field name="ip.ttl" show="1"/>
      </proto>
      <proto name="udp">
        <field name="udp.srcport" show="40001"/>
        <field name="udp.dstport" show="53"/>
        <field name="udp.length" show="24"/>
      </proto>
    </proto>
  </packet>
</pdml>
""".encode("utf-8")


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_doctor_and_capture_dispatch(self) -> None:
        with mock.patch.object(cli, "run_doctor", return_value={"ok": True}), \
                mock.patch.object(cli, "format_doctor_report", return_value="doctor-ok"):
            code, out, err = _run_cli(["doctor"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "doctor-ok")
        self.assertEqual(err, "")

        fake_manifest = {"files": {"pcapng": {"path": "/tmp/out.pcapng"}}}
        with mock.patch.object(cli, "capture_dns", return_value=fake_manifest) as m_dns, \
                mock.patch.object(cli, "capture_trace", return_value=fake_manifest) as m_tr:
            self.assertEqual(_run_cli(["capture", "dns", "--out", "out", "--interface", "eth0"])[0], 0)
            m_dns.assert_called_once_with(Path("out"), interface="eth0")

            self.assertEqual(_run_cli(["capture", "trace", "--out", "out", "--interface", "eth0"])[0], 0)
            m_tr.assert_called_with(Path("out"), interface="eth0", use_sudo_for_icmp=True)

            self.assertEqual(_run_cli(["capture", "trace", "--out", "out", "--interface", "eth0", "--no-sudo"])[0], 0)
            m_tr.assert_called_with(Path("out"), interface="eth0", use_sudo_for_icmp=False)

    def test_analyze_verify_and_images(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            smtp_in = root / "smtp.pdml"
            dns_in = root / "dns.pdml"
            trace_in = root / "trace.pdml"
            out_dir = root / "out"
            smtp_in.write_bytes(_SMTP_PDML)
            dns_in.write_bytes(_MASKED_DNS_PDML)
            trace_in.write_bytes(_TRACE_PDML)

            code, _, err = _run_cli(["analyze", "smtp", "--out", str(out_dir)])
            self.assertNotEqual(code, 0)
            self.assertIn("--smtp", err)

            code, _, err = _run_cli([
                "analyze", "all",
                "--smtp", str(smtp_in),
                "--dns", str(dns_in),
                "--trace", str(trace_in),
                "--out", str(out_dir),
                "--query-name", "example.com",
                "--target", "8.8.8.8",
            ])
            self.assertEqual(code, 0, err)

            code, out, err = _run_cli(["verify", "--out", str(out_dir)])
            self.assertEqual(code, 0, err)
            self.assertIn("verify: OK", out)

            # Marked images 01..13 check
            img_dir = root / "images"
            img_dir.mkdir()
            for i in range(1, 14):
                (img_dir / f"{i:02d}_shot.png").write_bytes(b"PNG")
            self.assertEqual(_run_cli(["verify", "--out", str(out_dir), "--images", str(img_dir)])[0], 0)

            (img_dir / "07_shot.png").unlink()
            (img_dir / "070_not_07.png").write_bytes(b"PNG")
            code, _, err = _run_cli(["verify", "--out", str(out_dir), "--images", str(img_dir)])
            self.assertNotEqual(code, 0)
            self.assertIn("07", err)

            # Nonexistent evidence frame fails verify
            smtp_json = out_dir / "smtp" / "smtp_analysis.json"
            orig_smtp = smtp_json.read_text(encoding="utf-8")
            tampered = json.loads(orig_smtp)
            tampered["evidence"][0]["frames"].append(999)
            smtp_json.write_text(json.dumps(tampered), encoding="utf-8")
            code, _, err = _run_cli(["verify", "--out", str(out_dir)])
            self.assertNotEqual(code, 0)
            self.assertIn("999", err)
            smtp_json.write_text(orig_smtp, encoding="utf-8")

            # Hash mismatch fails verify
            dns_in.write_bytes(_MASKED_DNS_PDML + b"\n")
            code, _, err = _run_cli(["verify", "--out", str(out_dir)])
            self.assertNotEqual(code, 0)
            self.assertIn("SHA-256", err)
            dns_in.write_bytes(_MASKED_DNS_PDML)

            # Missing trace CSV fails verify
            (out_dir / "trace" / "trace_hops.csv").unlink()
            code, _, err = _run_cli(["verify", "--out", str(out_dir)])
            self.assertNotEqual(code, 0)
            self.assertIn("trace_hops.csv", err)

    def test_package_paths_validation_and_non_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir()
            (out_dir / "dns_udp_tcp.pcapng").write_bytes(b"DNS")
            (out_dir / "traceroute.pcapng").write_bytes(b"TRACE")
            (out_dir / "unrelated.log").write_bytes(b"IGNORE")
            pdf_path = Path(tmp) / "report.pdf"
            pdf_path.write_bytes(b"%PDF-1.4\n")
            txt_path = Path(tmp) / "report.txt"
            txt_path.write_bytes(b"not pdf")

            code, _, err = _run_cli(["package", "--out", str(out_dir), "--ids", "22120001_22120002", "--pdf", str(pdf_path)])
            self.assertEqual(code, 0, err)
            zip_path = out_dir / "22120001_22120002.zip"
            with zipfile.ZipFile(zip_path) as zf:
                self.assertEqual(
                    sorted(zf.namelist()),
                    [
                        "22120001_22120002/22120001_22120002.pdf",
                        "22120001_22120002/Package/dns_udp_tcp.pcapng",
                        "22120001_22120002/Package/traceroute.pcapng",
                    ],
                )

            # Non-overwriting zip
            self.assertNotEqual(
                _run_cli(["package", "--out", str(out_dir), "--ids", "22120001_22120002", "--pdf", str(pdf_path)])[0],
                0,
            )
            # Three numeric IDs allowed
            self.assertEqual(
                _run_cli(["package", "--out", str(out_dir), "--ids", "22120001_22120002_22120003", "--pdf", str(pdf_path)])[0],
                0,
            )
            # Invalid IDs and non-.pdf rejected
            for bad_id in ("22120001", "abc_123", "1_2_3_4"):
                self.assertNotEqual(
                    _run_cli(["package", "--out", str(out_dir), "--ids", bad_id, "--pdf", str(pdf_path)])[0],
                    0,
                )
            self.assertNotEqual(
                _run_cli(["package", "--out", str(out_dir), "--ids", "11_22", "--pdf", str(txt_path)])[0],
                0,
            )


if __name__ == "__main__":
    unittest.main()
