"""P2.3: L0 optional rscan probe importer."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from loop_pentest.cli import build_arg_parser, main
from loop_pentest.l0_import import load_rscan_import, load_rscan_samples


def _sample_rscan_payload() -> dict:
    return {
        "tool": "rscan",
        "version": "1.0.1",
        "findings": [
            {
                "id": "f1",
                "kind": "reflected",
                "confidence": "injectable",
                "url": "http://127.0.0.1:8765/attr?q=%22%3E%3Csvg+onload%3Dalert%28123%29%3E",
                "method": "GET",
                "param": "q",
                "location": "query",
                "context": "attr_double",
            },
            {
                "id": "f2",
                "kind": "dom",
                "confidence": "confirmed",
                "url": "http://127.0.0.1:8765/dom2#%3Csvg%20onload%3Dalert%28456%29%3E",
                "method": "GET",
                "param": "location.hash",
                "location": "fragment",
                "context": "unknown",
            },
            {
                "id": "dup",
                "kind": "reflected",
                "confidence": "probable",
                "url": "http://127.0.0.1:8765/attr?q=%22%3E%3Csvg+onload%3Dalert%28123%29%3E",
                "method": "GET",
                "param": "q",
                "location": "query",
                "context": "attr_double",
            },
            {
                "id": "out",
                "kind": "reflected",
                "confidence": "injectable",
                "url": "http://evil.example/reflect?q=%3Cscript%3Ealert(1)%3C/script%3E",
                "method": "GET",
                "param": "q",
                "location": "query",
                "context": "html_text",
            },
        ],
    }


class TestL0RscanImport(unittest.TestCase):
    def test_load_rscan_import_sanitizes_dedupes_and_filters_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "rscan.json"
            path.write_text(json.dumps(_sample_rscan_payload()), encoding="utf-8")
            result = load_rscan_import(path, allowed_hosts=("127.0.0.1",))

        self.assertEqual(len(result.samples), 2)
        self.assertEqual(result.skipped, 2)
        urls = [sample.url for sample in result.samples]
        self.assertIn("http://127.0.0.1:8765/attr?q=1", urls)
        self.assertIn("http://127.0.0.1:8765/dom2#hello", urls)
        for sample in result.samples:
            lowered = sample.url.lower()
            self.assertNotIn("alert", lowered)
            self.assertNotIn("svg", lowered)
            self.assertNotIn("evil.example", lowered)
            self.assertTrue(sample.response_snippet.startswith("rscan "))
        self.assertEqual(result.samples[0].sample_id, "rscan-001")
        self.assertEqual(result.samples[1].sample_id, "rscan-002")

    def test_load_rscan_jsonl_and_wildcard_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "rscan.jsonl"
            lines = [
                json.dumps(
                    {
                        "kind": "reflected",
                        "url": "https://app.example.com/search?q=PAYLOAD&page=2",
                        "method": "GET",
                        "param": "q",
                        "location": "query",
                        "context": "html_text",
                    }
                ),
                "not json line",
                json.dumps(
                    {
                        "url": "https://other.invalid/x?q=PAYLOAD",
                        "method": "GET",
                        "param": "q",
                        "location": "query",
                    }
                ),
            ]
            path.write_text("\n".join(lines), encoding="utf-8")
            samples = load_rscan_samples(path, allowed_hosts=("*.example.com",))

        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0].url, "https://app.example.com/search?q=1&page=2")
        self.assertEqual(samples[0].response_snippet, "rscan reflected html_text")

    def test_cli_accepts_rscan_file_and_dry_runs_without_models(self) -> None:
        parser = build_arg_parser()
        args = parser.parse_args(["--rscan-file", "x.json", "--allow-host", "127.0.0.1"])
        self.assertEqual(args.rscan_file, ["x.json"])

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "rscan.json"
            path.write_text(json.dumps(_sample_rscan_payload()), encoding="utf-8")
            out_dir = Path(tmpdir) / "out"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(
                    [
                        "--rscan-file",
                        str(path),
                        "--allow-host",
                        "127.0.0.1",
                        "--dry-run",
                        "--out-dir",
                        str(out_dir),
                    ]
                )
        self.assertEqual(rc, 0)
        rendered = buf.getvalue()
        self.assertIn("sample=rscan-001", rendered)
        self.assertIn("sample=rscan-002", rendered)
        self.assertNotIn("rscan-003", rendered)


if __name__ == "__main__":
    unittest.main()
