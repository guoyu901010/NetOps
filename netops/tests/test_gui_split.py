"""Structural tests for the gui/app.py split into widgets + page mixins.

The split is deliberately mechanical: behaviour must be identical.  These tests
guard the layout invariants, the legacy import surface and the module-level
patch targets that the headless GUI tests rely on.
"""
from __future__ import annotations

import ast
import builtins
import hashlib
import importlib
import json
import subprocess
import symtable
import sys
import unittest
from pathlib import Path

import tkinter
from tkinter import filedialog, messagebox, simpledialog
from unittest import mock

from netops import config as config_mod
from netops.gui import app as app_mod
from netops.gui import presenters, widgets

GUI_DIR = Path(__file__).resolve().parents[1] / "gui"
ROOT_DIR = GUI_DIR.parents[1]
BASELINE_PATH = Path(__file__).resolve().parent / "fixtures" / "gui_split_baseline.json"

PAGE_MODULES = {
    "pages_home": "HomeMixin",
    "pages_endpoint": "EndpointMixin",
    "pages_device": "DeviceMixin",
    "pages_pcap": "PcapMixin",
    "pages_history": "HistoryMixin",
    "pages_settings": "SettingsMixin",
}
SPLIT_FILES = ["app.py", "widgets.py"] + [name + ".py" for name in PAGE_MODULES]

# The exact method ownership after the split (method names only - no line numbers).
EXPECTED_METHODS = {
    "App": [
        "__init__", "_setup_style", "_build_sidebar", "_show_tray_hint", "show_page", "_new_page",
        "_msg_info", "_msg_warn", "_msg_error", "_run_bg", "_table_path", "_logs_dir",
        "_config_path", "_write_cfg", "mark_onboarding_done", "show_onboarding",
        "maybe_show_onboarding", "_open_onboarding_from_settings", "_refresh_env_summary",
        "_on_close", "_restore_from_tray", "_restore_ui", "_exit_from_tray", "_exit_ui",
        "_poll_tray_events", "_record", "_confirm_execute",
    ],
    "HomeMixin": [
        "_build_home", "_browse_file", "_auto_minutes", "_auto_popup_on",
        "_on_auto_settings_changed", "_refresh_auto_label", "_schedule_auto_check",
        "_auto_check_tick", "_run_auto_check", "_on_auto_done", "_on_auto_error",
        "_home_options", "_start_diagnosis", "start_diagnose",
    ],
    "EndpointMixin": ["_build_endpoint", "run_endpoint_check", "_endpoint_rows"],
    "DeviceMixin": [
        "_build_device", "_browse_dev_files", "_browse_dev_intent_dir", "_selected_dev_paths",
        "_show_device_batch_mode", "_show_device_detail_mode", "_render_device_overview",
        "_render_device_problems", "_render_device_compliance", "run_device_check",
        "_run_device_single", "_run_device_batch", "_populate_device_batch", "_inventory_path",
        "_open_inventory_dialog", "_run_online_batch", "_on_dev_batch_select", "_allow_contains",
        "_online_workers_value", "_online_hard_timeout_value", "_online_device_timeout_value",
        "_set_online_controls", "_cancel_online_batch",
        "_poll_online_progress",
    ],
    "PcapMixin": [
        "_build_pcap", "_refresh_ifaces", "_show_npcap_help", "_update_npcap_help_status",
        "_refresh_npcap_help", "_download_npcap_from_help", "_close_npcap_help", "_pcap_done",
        "_render_pcap_experts", "_bind_pcap_expert_click", "_render_pcap_convs",
        "_on_pcap_expert_click", "_show_conv_detail", "run_pcap_file", "_pcap_threshold_options",
        "_finish_capture_ui",
        "stop_capture", "run_capture",
    ],
    "HistoryMixin": [
        "_build_history", "_open_logs_dir", "_history_module", "_load_hist_metas",
        "refresh_history", "_refresh_trend_label", "_selected_history", "_set_hist_status",
        "_add_hist_note", "_export_hist_report", "_retest_hist", "_rollback_hist",
        "_export_hist_bundle", "_copy_hist_summary", "_open_reports_dir",
        "_on_history_select", "_set_hist_text",
    ],
    "SettingsMixin": [
        "_build_settings", "_check_update", "_load_table_editor", "_save_action_table", "_refresh_table_status",
        "_load_probe_fields", "_save_probe_settings", "_refresh_data_safety",
        "_refresh_settings_status", "_refresh_settings", "_open_netops_dir", "_show_raw",
    ],
}

# Names that always lived in netops.gui.app and must keep importing from there.
LEGACY_NAMES = [
    "App", "main", "ScrollFrame", "DecisionCard", "_btn", "_entry", "_check", "_text_editor",
    "_enable_dpi_awareness", "_app_icon_path", "_incident_files",
    "ACCENT", "BG", "BORDER", "CARD", "FG", "FONT", "FONT_B", "FONT_H", "FONT_T",
    "FONT_MONO", "INFO", "MUTED", "PANEL", "SOFT",
]
# Additional palette/presenter names the monolith exposed before the split.
LEGACY_EXTRA_NAMES = [
    "ACCENT_HOVER", "DANGER", "WARN", "INFO_HOVER", "FONT_BIG",
    "CONF_ZH", "SEV_ZH", "_fmt_conf", "WORKSPACE", "PACKAGE_DIR", "sys",
]

# Size guards: app.py stays a thin shell, page mixins stay reviewable.
MAX_LINES = {"app.py": 1100, "widgets.py": 450}
MAX_PAGE_LINES = 700


def _top_level_classes(path: Path) -> dict[str, ast.ClassDef]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}


def _method_dumps(cls: ast.ClassDef) -> dict[str, str]:
    return {
        n.name: ast.dump(n)
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _split_class_methods() -> tuple[dict[str, ast.ClassDef], dict[str, str]]:
    classes: dict[str, ast.ClassDef] = {}
    for name in SPLIT_FILES:
        for cname, cnode in _top_level_classes(GUI_DIR / name).items():
            if cname in EXPECTED_METHODS:
                classes[cname] = cnode
    return classes, {c: m for c in classes for m in _method_dumps(classes[c])}


class GuiSplitStructureTests(unittest.TestCase):
    def test_modules_import_independently(self):
        modules = ["netops.gui.widgets"] + [f"netops.gui.{m}" for m in PAGE_MODULES]
        code = (
            "import importlib\n"
            f"mods = {modules!r}\n"
            "for m in mods:\n"
            "    importlib.import_module(m)\n"
            "import netops.gui.app\n"
            "import netops.gui.onboarding\n"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT_DIR),
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # Importing onboarding first pulls in app -> widgets -> mixins; no import cycle.
        proc2 = subprocess.run([sys.executable, "-c", "import netops.gui.onboarding; import netops.gui.smoke"],
                               cwd=str(ROOT_DIR), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        for m in modules:
            self.assertIsNotNone(importlib.import_module(m))
        for mod_name, cls_name in PAGE_MODULES.items():
            self.assertTrue(hasattr(importlib.import_module(f"netops.gui.{mod_name}"), cls_name))
        self.assertTrue(hasattr(widgets, "ScrollFrame"))
        self.assertTrue(hasattr(widgets, "DecisionCard"))
        # No module-level import of .app in widgets/pages (would create an import cycle),
        # and app.py only imports onboarding lazily inside methods.
        for fname in SPLIT_FILES:
            tree = ast.parse((GUI_DIR / fname).read_text(encoding="utf-8"))
            for node in tree.body:
                if isinstance(node, ast.ImportFrom):
                    mod = (node.module or "").split(".")[-1]
                    self.assertNotEqual(mod, "app", f"{fname} imports .app at module level")
                    self.assertNotEqual(mod, "onboarding", f"{fname} imports onboarding at module level")

    def test_app_mro_includes_all_mixins(self):
        mixins = []
        for mod_name, cls_name in PAGE_MODULES.items():
            mixin = getattr(importlib.import_module(f"netops.gui.{mod_name}"), cls_name)
            self.assertIsInstance(mixin, type)
            self.assertTrue(issubclass(app_mod.App, mixin), cls_name)
            self.assertIn(mixin, app_mod.App.__mro__)
            mixins.append(mixin)
        self.assertEqual(app_mod.App.__mro__[1:1 + len(mixins)], tuple(mixins))
        self.assertEqual(app_mod.App.__mro__[-1], object)

    def test_legacy_import_surface(self):
        for name in LEGACY_NAMES + LEGACY_EXTRA_NAMES:
            self.assertTrue(hasattr(app_mod, name), f"missing legacy name {name}")
            if hasattr(widgets, name):
                self.assertIs(getattr(app_mod, name), getattr(widgets, name), name)
        self.assertTrue(callable(app_mod.App))
        self.assertTrue(callable(app_mod.main))
        self.assertEqual(app_mod.main.__module__, "netops.gui.app")
        self.assertIs(app_mod.sys, sys)
        self.assertIs(app_mod.WORKSPACE, config_mod.WORKSPACE)
        self.assertIs(app_mod.PACKAGE_DIR, config_mod.PACKAGE_DIR)
        self.assertIs(app_mod.presenters, presenters)
        self.assertIs(app_mod.CONF_ZH, presenters.CONF_ZH)
        self.assertIs(app_mod.SEV_ZH, presenters.SEV_ZH)
        self.assertIs(app_mod._fmt_conf, presenters.fmt_conf)

    def test_patch_targets_route_to_shared_singletons(self):
        # Existing tests patch attributes on netops.gui.app.*; mixins must see the same objects.
        self.assertIs(app_mod.messagebox, tkinter.messagebox)
        self.assertIs(app_mod.filedialog, tkinter.filedialog)
        self.assertIs(app_mod.simpledialog, tkinter.simpledialog)
        self.assertIs(app_mod.load_config, config_mod.load_config)
        pages_home = importlib.import_module("netops.gui.pages_home")
        pages_device = importlib.import_module("netops.gui.pages_device")
        pages_history = importlib.import_module("netops.gui.pages_history")
        self.assertIs(pages_home.messagebox, messagebox)
        self.assertIs(pages_device.messagebox, messagebox)
        self.assertIs(pages_device.filedialog, filedialog)
        self.assertIs(pages_history.simpledialog, simpledialog)
        with mock.patch("netops.gui.app.messagebox.showinfo") as patched:
            self.assertIs(messagebox.showinfo, patched)
            self.assertIs(pages_home.messagebox.showinfo, patched)
            self.assertIs(pages_device.messagebox.showinfo, patched)
        with mock.patch("netops.gui.app.filedialog.askdirectory") as patched:
            self.assertIs(filedialog.askdirectory, patched)
            self.assertIs(pages_device.filedialog.askdirectory, patched)
        with mock.patch("netops.gui.app.simpledialog.askstring") as patched:
            self.assertIs(simpledialog.askstring, patched)
            self.assertIs(pages_history.simpledialog.askstring, patched)
        with mock.patch("netops.gui.app.load_config", return_value={"x": 1}) as patched:
            self.assertIs(app_mod.load_config, patched)
            self.assertEqual(app_mod.load_config(), {"x": 1})

    def test_method_ownership_and_no_duplicates(self):
        classes, _ = _split_class_methods()
        self.assertEqual(set(classes), set(EXPECTED_METHODS))
        owners: dict[str, str] = {}
        for cls_name, expected in EXPECTED_METHODS.items():
            names = list(_method_dumps(classes[cls_name]))
            self.assertEqual(len(names), len(set(names)), f"duplicate method in {cls_name}")
            self.assertEqual(set(names), set(expected), f"method ownership changed in {cls_name}")
            for name in names:
                self.assertNotIn(name, owners, f"{name} defined in both {owners.get(name)} and {cls_name}")
                owners[name] = cls_name
        self.assertNotIn("_build_home", owners.get("App", ""))
        for page_cls, expected in EXPECTED_METHODS.items():
            if page_cls == "App":
                continue
            for name in expected:
                self.assertNotEqual(owners.get(name), "App", f"page method {name} left in app.py")
        # Every original App method is still reachable through the public class.
        for name in owners:
            self.assertTrue(hasattr(app_mod.App, name), f"App lost method {name}")
        self.assertEqual(sum(len(v) for v in EXPECTED_METHODS.values()), 115)

    def test_method_bodies_match_frozen_baseline(self):
        """Freeze the post-split AST so later edits are deliberate.

        The one-time verbatim comparison against the pre-split app.py was done
        when the split landed; tests then ran green with it.  The cleaned-up
        workspace keeps those hashes as a permanent fixture (no skip).
        """
        self.assertTrue(BASELINE_PATH.exists(), f"missing baseline fixture: {BASELINE_PATH}")
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(baseline.get("schema"), "netops.gui-split-baseline.v1")
        classes, _ = _split_class_methods()
        for cls_name, expected in baseline["methods"].items():
            current = {
                name: hashlib.sha256(dump.encode("utf-8")).hexdigest()
                for name, dump in _method_dumps(classes[cls_name]).items()
            }
            self.assertEqual(set(current), set(expected), f"{cls_name} method set changed")
            for name, digest in expected.items():
                self.assertEqual(current[name], digest, f"{cls_name}.{name} body changed since baseline")
        widgets_tree = ast.parse((GUI_DIR / "widgets.py").read_text(encoding="utf-8"))
        widget_classes = {n.name: n for n in widgets_tree.body if isinstance(n, ast.ClassDef)}
        for name, digest in baseline["classes"].items():
            self.assertIn(name, widget_classes)
            got = hashlib.sha256(ast.dump(widget_classes[name]).encode("utf-8")).hexdigest()
            self.assertEqual(got, digest, f"{name} changed since baseline")
        fn_nodes: dict[str, ast.AST] = {}
        for fname in ("widgets.py", "app.py"):
            tree = ast.parse((GUI_DIR / fname).read_text(encoding="utf-8"))
            fn_nodes.update({
                n.name: n for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            })
        for name, digest in baseline["functions"].items():
            self.assertIn(name, fn_nodes, f"missing helper/function: {name}")
            got = hashlib.sha256(ast.dump(fn_nodes[name]).encode("utf-8")).hexdigest()
            self.assertEqual(got, digest, f"{name} changed since baseline")

    def test_sources_compile_and_reference_only_defined_globals(self):
        for fname in SPLIT_FILES:
            path = GUI_DIR / fname
            src = path.read_text(encoding="utf-8")
            compile(src, str(path), "exec")  # raises SyntaxError on failure
            table = symtable.symtable(src, str(path), "exec")
            module_names = {
                s.get_name() for s in table.get_symbols()
                if s.is_assigned() or s.is_imported() or s.is_namespace()
            }
            missing: set[str] = set()

            def walk(tbl):
                for sym in tbl.get_symbols():
                    if sym.is_global() and sym.is_referenced():
                        if sym.get_name() not in module_names and not hasattr(builtins, sym.get_name()):
                            missing.add(sym.get_name())
                for child in tbl.get_children():
                    walk(child)

            walk(table)
            self.assertEqual(missing, set(), f"{fname} references unresolved globals: {sorted(missing)}")

    def test_file_size_guards(self):
        for fname, limit in MAX_LINES.items():
            count = len((GUI_DIR / fname).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(count, limit, f"{fname} has {count} lines (> {limit})")
        for mod_name in PAGE_MODULES:
            fname = mod_name + ".py"
            count = len((GUI_DIR / fname).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(count, MAX_PAGE_LINES, f"{fname} has {count} lines (> {MAX_PAGE_LINES})")
        app_lines = len((GUI_DIR / "app.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(app_lines, sum(MAX_LINES.values()))

    def test_onboarding_and_smoke_keep_working(self):
        onboarding = importlib.import_module("netops.gui.onboarding")
        for name in ("ACCENT", "BG", "BORDER", "CARD", "FG", "FONT", "FONT_B", "FONT_H",
                     "FONT_T", "INFO", "MUTED", "PANEL", "SOFT", "ScrollFrame", "_btn"):
            self.assertTrue(hasattr(onboarding, name), name)
            self.assertIs(getattr(onboarding, name), getattr(widgets, name), name)
        smoke = importlib.import_module("netops.gui.smoke")
        self.assertIs(smoke.App, app_mod.App)


if __name__ == "__main__":
    unittest.main()
