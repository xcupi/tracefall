import hashlib
import io
import json
import unittest

from summarize import scan_protocol


class ScanProtocolTests(unittest.TestCase):
    def rows(self, final=True, ordinal="1"):
        rows = [
            {"kind": "header", "source_sha256": "abc", "reader": "XELite/test"},
            {"kind": "event", "ordinal": ordinal, "name": "error_reported",
             "timestamp": "2026-10-21T00:00:00.0000000+00:00",
             "start_offset": "100", "end_offset": "200",
             "fields": {"error_number": {"value": 17830}, "message": {"value": "network error"}},
             "actions": {"sql_text": {"value": "select 1"}}},
        ]
        if final:
            rows.append({"kind": "final", "status": "complete", "records": 1})
        return b"".join(json.dumps(r).encode() + b"\n" for r in rows)

    def test_complete_scan_counts_and_provenance(self):
        raw = self.rows()
        result = scan_protocol(io.BytesIO(raw), "abc")
        self.assertEqual(result["events"], 1)
        self.assertEqual(result["event_types"], {"error_reported": 1})
        self.assertEqual(result["protocol_bytes"], len(raw))
        self.assertEqual(result["protocol_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["sql_text_present"], 1)
        self.assertEqual(result["representatives"]["error_reported"]["first"]["ordinal"], "1")

    def test_sql_security_terms_are_static_pivots_with_refs(self):
        raw = self.rows().replace(b"select 1", b"EXEC xp_cmdshell 'whoami'")
        result = scan_protocol(io.BytesIO(raw), "abc")
        self.assertEqual(result["sql_keyword_pivots"], {"xp_cmdshell": 1})
        self.assertEqual(result["sql_keyword_representatives"]["xp_cmdshell"]["first"]["start_offset"], "100")

    def test_partial_protocol_refused(self):
        with self.assertRaisesRegex(ValueError, "final"):
            scan_protocol(io.BytesIO(self.rows(final=False)), "abc")

    def test_wrong_source_refused(self):
        with self.assertRaisesRegex(ValueError, "source"):
            scan_protocol(io.BytesIO(self.rows()), "other")

    def test_wrong_ordinal_refused(self):
        with self.assertRaisesRegex(ValueError, "ordinal"):
            scan_protocol(io.BytesIO(self.rows(ordinal="2")), "abc")

    def test_trailing_rows_refused(self):
        with self.assertRaisesRegex(ValueError, "after final"):
            scan_protocol(io.BytesIO(self.rows() + b'{}\n'), "abc")


if __name__ == "__main__":
    unittest.main()
