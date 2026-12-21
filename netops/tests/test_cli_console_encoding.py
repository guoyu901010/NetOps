# -*- coding: utf-8 -*-
"""Legacy Windows console fallback for `_print_json` (GBK/cp936)."""
from __future__ import annotations

import io
import json
import sys
import unittest

from netops.cli import _print_json


class ConsoleEncodingTests(unittest.TestCase):
    def _render_gbk(self, obj):
        buf = io.BytesIO()
        wrapper = io.TextIOWrapper(buf, encoding="gbk", errors="strict")
        old = sys.stdout
        try:
            sys.stdout = wrapper
            _print_json(obj)
            wrapper.flush()
        finally:
            sys.stdout = old
            wrapper.detach()
        return buf.getvalue().decode("gbk")

    def test_check_glyph_degrades_to_gbk_radical_not_question_mark(self):
        out = self._render_gbk({"text": "✓ 正常", "n": 1})
        self.assertIn("√ 正常", out)
        self.assertNotIn("? 正常", out)
        # Still valid JSON for tools that parse console output.
        self.assertEqual(json.loads(out)["text"], "√ 正常")

    def test_unknown_unicode_is_replaced_not_crash(self):
        out = self._render_gbk({"text": "✓ 完成 😀", "x": "中文"})
        self.assertIn("√", out)
        self.assertIn("中文", out)
        self.assertIn("?", out)
        self.assertEqual(json.loads(out)["x"], "中文")


if __name__ == "__main__":
    unittest.main()