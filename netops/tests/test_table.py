import json
import tempfile
import unittest
from pathlib import Path

from netops.decide import table as table_mod

FIX = Path(__file__).resolve().parent / "fixtures"


class TableTests(unittest.TestCase):
    def test_missing_table(self):
        t, err = table_mod.load_table(FIX / "no_such_table.json")
        self.assertIsNone(t)
        self.assertIn("未提供", err)

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text("{not json", encoding="utf-8")
            t, err = table_mod.load_table(p)
            self.assertIsNone(t)
            self.assertIn("格式非法", err)

    def test_missing_codes_object(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nocodes.json"
            p.write_text(json.dumps({"version": 1}), encoding="utf-8")
            t, err = table_mod.load_table(p)
            self.assertIsNone(t)
            self.assertIn("codes", err)

    def test_lookup_and_filter(self):
        t, err = table_mod.load_table(FIX / "table_map.json")
        self.assertIsNone(err)
        code, entry = table_mod.lookup(t, "DNS 解析失败")
        self.assertEqual(code, "T_DNS_FIX")
        self.assertEqual(table_mod.lookup(t, "不存在的类别"), (None, None))
        params = table_mod.filter_params(entry, {"domains": ["a.com"], "not_allowed": 1})
        self.assertEqual(params, {"mode": "test", "domains": ["a.com"]})


if __name__ == "__main__":
    unittest.main()
