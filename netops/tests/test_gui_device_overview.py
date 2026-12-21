import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from netops.gui.app import App

FIX = Path(__file__).resolve().parent / "fixtures"


class GuiDeviceOverviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.root = tk.Tk()
            cls.root.withdraw()
        except tk.TclError as exc:  # pragma: no cover
            raise unittest.SkipTest(f"Tk not available: {exc}")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.app = App(cls.root)
        cls.app.silent_errors = True
        cls.app.cfg["paths"]["logs_dir"] = cls.tmp.name
        cls.root.update()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.root.destroy()
        finally:
            cls.tmp.cleanup()

    def _pump(self, timeout: float = 30.0):
        end = time.time() + timeout
        while self.app._busy and time.time() < end:
            self.root.update()
            time.sleep(0.05)
        for _ in range(5):
            self.root.update()
            time.sleep(0.02)

    def test_single_device_shows_overview_verdict_and_problems(self):
        app = self.app
        app.show_page("device")
        self.root.update()
        app.var_dev_path.set(str(FIX / "vendor_configs" / "cisco_switch.txt"))
        app.var_dev_intent.set("")
        with mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            app.run_device_check()
        self._pump()
        self.assertFalse(app._busy)

        verdict = app.dev_verdict.cget("text")
        self.assertIn("配置总结", verdict)
        self.assertIn("Trunk 配置", verdict)

        labels = [w.cget("text") for w in app.dev_overview_grid.winfo_children()]
        self.assertTrue(any("接口构成" in t for t in labels))
        self.assertTrue(any("VLAN" in t for t in labels))

        items = app.dev_problem_items
        trunk = next((it for it in items if it["item"] == "Trunk 配置"), None)
        self.assertIsNotNone(trunk)
        self.assertEqual(trunk["severity"], "错误")
        self.assertIn("GigabitEthernet1/0/3", trunk["detail"])
        cards = app.dev_problems_box.winfo_children()
        self.assertEqual(len(cards), len(items))
        # every problem card contains the FULL detail text (wrapped, not truncated)
        card_texts = []
        for card in cards:
            for w in card.winfo_children():
                card_texts.append(w.cget("text") if w.winfo_class() == "Label" else "")
                for sub in w.winfo_children():
                    card_texts.append(sub.cget("text"))
        self.assertTrue(any("GigabitEthernet1/0/3" in t and "pvid 99" in t for t in card_texts))
        self.assertIn("发现的问题", app.dev_problems_title.cget("text"))
        # scroll helpers: wheel routing checks ownership correctly
        self.assertTrue(app.dev_scroll._is_mine(app.dev_problems_box))
        self.assertFalse(app.dev_scroll._is_mine(self.root))

    def test_healthy_device_shows_no_problem_row(self):
        app = self.app
        app.show_page("device")
        self.root.update()
        app.var_dev_path.set(str(FIX / "vendor_configs" / "ruijie_switch.txt"))
        app.var_dev_intent.set("")
        with mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            app.run_device_check()
        self._pump()
        self.assertFalse(app._busy)
        items = app.dev_problem_items
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "正常")
        self.assertEqual(items[0]["tag"], "ok")
        self.assertIn("未发现配置问题", app.dev_verdict.cget("text"))


if __name__ == "__main__":
    unittest.main()
