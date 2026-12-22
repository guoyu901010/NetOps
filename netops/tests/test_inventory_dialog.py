"""Headless tests for the device inventory editor dialog.

Covers the pure JSON/validation helpers plus the Toplevel itself on a withdrawn
tk root: load, add/edit/delete/save round-trip, unknown-field preservation,
masked SNMP community, validation failures never writing the file, the
background connectivity probe (mocked ``probe_device``) and the device-page
「设备清单…」 button.
"""
from __future__ import annotations

import copy
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from netops.gui.inventory_dialog import (
    PROTOCOL_CHOICES, SNMP_ADVANCED_FIELDS, SNMP_V3_AUTH_CHOICES,
    SNMP_V3_FIELDS, SNMP_V3_PRIV_CHOICES, SNMP_VERSION_CHOICES, VENDOR_CHOICES,
    InventoryDialog,
    InventoryValidationError, load_inventory_document, normalize_device_entry,
    open_inventory_dialog,
)

ROOT = Path(__file__).resolve().parents[2]

SSH_DEVICE = {
    "name": "SW-SSH",
    "vendor": "huawei_vrp",
    "host": "192.0.2.10",
    "port": 22,
    "protocol": "ssh",
    "user": "netops-ro",
    "key": r"C:\keys\id_ed25519",
}
SNMP_DEVICE = {
    "name": "SW-SNMP",
    "vendor": "h3c_comware",
    "host": "192.0.2.20",
    "protocol": "snmp",
    "snmp_community": "ro-comm",
    "snmp_port": 1161,
}
SNMP_V2C_ADV_DEVICE = {
    "name": "SW-V2C",
    "vendor": "huawei_vrp",
    "host": "192.0.2.30",
    "protocol": "snmp",
    "snmp_community": "ro-comm",
    "snmp_port": 161,
    "snmp_version": "2c",
    "snmp_timeout": 3.5,
    "snmp_retries": 2,
    "snmp_bulk_size": 8,
    "site": "HQ",
}
SNMP_V3_CLI_DEVICE = {
    "name": "SW-V3",
    "vendor": "huawei_vrp",
    "host": "192.0.2.40",
    "protocol": "snmp",
    "snmp_version": "3",
    "snmp_v3_user": "alice",
    "snmp_v3_auth_protocol": "sha256",
    "snmp_v3_auth_password": "authpass-123",
    "snmp_v3_priv_protocol": "aes128",
    "snmp_v3_priv_password": "privpass-456",
    "snmp_v3_context": "ctx-a",
    "snmp_timeout": 3.5,
    "snmp_retries": 2,
    "snmp_bulk_size": 8,
    "site": "DC2",
    "custom": {"x": 1},
}


class InventoryHelperTests(unittest.TestCase):
    """Pure helpers: document loading and validation/normalisation."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

    def _write(self, name, text):
        path = self.tmpdir / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_load_inventory_document_shapes_preserve_unknown_fields(self):
        path = self._write("inv.json", json.dumps({
            "_comment": "keep me", "meta": {"owner": "netops"},
            "devices": [{"name": "A", "site": "HQ"}, {"name": "B"}],
        }, ensure_ascii=False))
        top, devices = load_inventory_document(path)
        self.assertEqual(top, {"_comment": "keep me", "meta": {"owner": "netops"}})
        self.assertEqual(devices, [{"name": "A", "site": "HQ"}, {"name": "B"}])
        devices[0]["site"] = "changed"
        fresh_top, fresh_devices = load_inventory_document(path)
        self.assertEqual(fresh_devices[0]["site"], "HQ", "loader must return copies")
        self.assertEqual(fresh_top["meta"], {"owner": "netops"})
        # top-level array shape
        arr = self._write("arr.json", json.dumps([{"name": "X"}]))
        self.assertEqual(load_inventory_document(arr), ({}, [{"name": "X"}]))
        # single device object shape
        single = self._write("single.json", json.dumps({"name": "S", "site": "DC2"}))
        self.assertEqual(load_inventory_document(single), ({}, [{"name": "S", "site": "DC2"}]))
        # comment-only dict is empty but keeps its metadata
        empty = self._write("empty.json", json.dumps({"_comment": "nothing yet"}))
        self.assertEqual(load_inventory_document(empty), ({"_comment": "nothing yet"}, []))
        # missing file -> empty inventory (the dialog creates it on save)
        self.assertEqual(load_inventory_document(self.tmpdir / "missing.json"), ({}, []))

    def test_load_inventory_document_rejects_malformed_content(self):
        cases = {
            "bad.json": "{not json",
            "empty.json": "   ",
            "devices_dict.json": json.dumps({"devices": {"a": 1}}),
            "entry_scalar.json": json.dumps({"devices": [{"name": "ok"}, "oops"]}),
            "top_scalar.json": json.dumps(42),
        }
        for name, text in cases.items():
            path = self._write(name, text)
            with self.subTest(name=name):
                with self.assertRaises(InventoryValidationError):
                    load_inventory_document(path)

    def test_normalize_device_entry_coerces_ports_and_preserves_unknown(self):
        raw = {"name": "  SW-1  ", "vendor": "huawei_vrp", "host": " 192.0.2.10 ",
               "port": "2200", "protocol": "SSH", "user": " ro ", "key": " C:\\k\\id " ,
               "snmp_community": " comm ", "snmp_port": "1161", "site": "HQ",
               "extra": {"rack": 3}}
        snapshot = copy.deepcopy(raw)
        out = normalize_device_entry(raw, 0)
        self.assertEqual(raw, snapshot, "normalize must not mutate its input")
        self.assertEqual(out["name"], "SW-1")
        self.assertEqual(out["host"], "192.0.2.10")
        self.assertEqual(out["protocol"], "ssh")
        self.assertEqual(out["port"], 2200)
        self.assertIsInstance(out["port"], int)
        self.assertEqual(out["snmp_port"], 1161)
        self.assertEqual(out["user"], "ro")
        self.assertEqual(out["key"], "C:\\k\\id")
        self.assertEqual(out["snmp_community"], "comm")
        self.assertEqual(out["site"], "HQ")
        self.assertEqual(out["extra"], {"rack": 3})

    def test_normalize_device_entry_defaults_and_legacy_collector(self):
        ssh = normalize_device_entry({"host": "h1", "vendor": "generic", "protocol": "ssh"})
        self.assertEqual(ssh["port"], 22)
        self.assertNotIn("snmp_port", ssh)
        self.assertNotIn("name", ssh)
        snmp = normalize_device_entry({"host": "h2", "vendor": "generic",
                                       "protocol": "snmp"})
        self.assertEqual(snmp["snmp_port"], 161)
        self.assertNotIn("port", snmp)
        legacy = normalize_device_entry({"host": "h3", "vendor": "generic",
                                         "collector": "snmp", "snmp_community": "ro"})
        self.assertEqual(legacy["protocol"], "snmp")
        self.assertEqual(legacy["collector"], "snmp")
        self.assertEqual(legacy["snmp_port"], 161)
        # inferred protocol from the online-batch rules when the field is absent
        inferred_snmp = normalize_device_entry({"host": "h4", "vendor": "generic",
                                                "snmp_community": "ro"})
        self.assertEqual(inferred_snmp["protocol"], "snmp")
        inferred_ssh = normalize_device_entry({"host": "h5", "vendor": "generic",
                                               "user": "ro"})
        self.assertEqual(inferred_ssh["protocol"], "ssh")
        self.assertEqual(inferred_ssh["port"], 22)
        # legacy protocol spellings accepted by online_batch are canonicalised
        alias = normalize_device_entry({"host": "h6", "vendor": "generic",
                                        "protocol": "snmpv2c", "snmp_community": "ro"})
        self.assertEqual(alias["protocol"], "snmp")
        self.assertEqual(alias["snmp_port"], 161)

    def test_normalize_device_entry_validation_errors(self):
        good = {"host": "192.0.2.10", "vendor": "huawei_vrp", "protocol": "ssh"}
        cases = [
            ({"host": "   ", "vendor": "huawei_vrp", "protocol": "ssh"}, "host 不能为空"),
            ({**good, "vendor": "bogus"}, "vendor 不是合法值"),
            ({**good, "vendor": ""}, "vendor 不是合法值"),
            ({**good, "protocol": "telnet"}, "protocol 必须是 ssh 或 snmp"),
            ({**good, "port": "abc"}, "port 必须是 1-65535 的整数"),
            ({**good, "port": "22.5"}, "port 必须是 1-65535 的整数"),
            ({**good, "port": 0}, "port 超出范围"),
            ({**good, "port": "70000"}, "port 超出范围"),
            ({**good, "port": True}, "port 必须是 1-65535 的整数"),
            ({**good, "snmp_port": "x"}, "snmp_port 必须是 1-65535 的整数"),
            ({**good, "protocol": "snmp", "snmp_port": 0}, "snmp_port 超出范围"),
        ]
        for dev, needle in cases:
            with self.subTest(dev=dev):
                with self.assertRaises(InventoryValidationError) as ctx:
                    normalize_device_entry(dev, 0)
                self.assertIn(needle, str(ctx.exception))
                self.assertIn("设备 1", str(ctx.exception))


    def test_normalize_device_entry_snmp_advanced_fields(self):
        raw = {
            "name": "SW-V3", "vendor": "huawei_vrp", "host": "192.0.2.30",
            "protocol": "snmp", "snmp_version": "3", "snmp_timeout": "1.5",
            "snmp_retries": "2", "snmp_bulk_size": "8",
            "snmp_v3_user": " alice ", "snmp_v3_auth_protocol": "sha256",
            "snmp_v3_auth_password": " auth pass ", "snmp_v3_priv_protocol": "aes128",
            "snmp_v3_priv_password": "privpass", "snmp_v3_context": " ctx ",
            "site": "HQ",
        }
        snapshot = copy.deepcopy(raw)
        out = normalize_device_entry(raw, 0)
        self.assertEqual(raw, snapshot, "normalize must not mutate its input")
        self.assertEqual(out["snmp_version"], "3")
        self.assertEqual(out["snmp_timeout"], 1.5)
        self.assertIsInstance(out["snmp_timeout"], float)
        self.assertEqual(out["snmp_retries"], 2)
        self.assertIsInstance(out["snmp_retries"], int)
        self.assertEqual(out["snmp_bulk_size"], 8)
        self.assertIsInstance(out["snmp_bulk_size"], int)
        self.assertEqual(out["snmp_v3_user"], "alice")
        self.assertEqual(out["snmp_v3_auth_protocol"], "sha256")
        self.assertEqual(out["snmp_v3_auth_password"], " auth pass ",
                         "passwords are kept verbatim (no strip)")
        self.assertEqual(out["snmp_v3_priv_protocol"], "aes128")
        self.assertEqual(out["snmp_v3_priv_password"], "privpass")
        self.assertEqual(out["snmp_v3_context"], "ctx")
        self.assertNotIn("snmp_community", out, "v3 does not need a community")
        self.assertEqual(out["site"], "HQ")

    def test_normalize_device_entry_snmp_advanced_defaults_not_written(self):
        base = {"host": "192.0.2.10", "vendor": "generic", "protocol": "snmp"}
        out = normalize_device_entry(dict(base), 0)
        self.assertEqual(out["snmp_port"], 161)
        for field in SNMP_ADVANCED_FIELDS:
            self.assertNotIn(field, out, "unset advanced fields must not be written")
        # blank strings / None / whitespace mean "unset" too
        blanks = {f: "" for f in SNMP_ADVANCED_FIELDS}
        blanks.update({"snmp_v3_user": "   ", "snmp_v3_context": " "})
        out2 = normalize_device_entry({**base, **blanks}, 0)
        for field in SNMP_ADVANCED_FIELDS:
            self.assertNotIn(field, out2)
        # explicit values are coerced to JSON numbers
        out3 = normalize_device_entry({**base, "snmp_timeout": 3, "snmp_retries": "0",
                                       "snmp_bulk_size": 0}, 0)
        self.assertEqual(out3["snmp_timeout"], 3.0)
        self.assertIsInstance(out3["snmp_timeout"], float)
        self.assertEqual(out3["snmp_retries"], 0)
        self.assertEqual(out3["snmp_bulk_size"], 0)
        self.assertNotIn("snmp_version", out3)

    def test_normalize_device_entry_snmp_version_aliases_and_v3_gating(self):
        base = {"host": "192.0.2.10", "vendor": "generic", "protocol": "snmp"}
        self.assertEqual(normalize_device_entry({**base, "snmp_version": "v3"}, 0)["snmp_version"], "3")
        self.assertEqual(normalize_device_entry({**base, "snmp_version": 3}, 0)["snmp_version"], "3")
        self.assertEqual(normalize_device_entry({**base, "snmp_version": "v2c"}, 0)["snmp_version"], "2c")
        self.assertEqual(normalize_device_entry({**base, "snmp_version": "v1"}, 0)["snmp_version"], "1")
        self.assertEqual(normalize_device_entry({**base, "snmp_version": 2}, 0)["snmp_version"], "2c")
        self.assertNotIn("snmp_version", normalize_device_entry(dict(base), 0))
        # legacy protocol/collector spelling "snmpv3" implies version 3
        legacy = normalize_device_entry({"host": "192.0.2.10", "vendor": "generic",
                                         "protocol": "snmpv3", "snmp_v3_user": "alice"}, 0)
        self.assertEqual(legacy["protocol"], "snmp")
        self.assertEqual(legacy["snmp_version"], "3")
        self.assertEqual(legacy["snmp_v3_user"], "alice")
        legacy_collector = normalize_device_entry({"host": "192.0.2.10", "vendor": "generic",
                                                   "collector": "snmp_v3"}, 0)
        self.assertEqual(legacy_collector["protocol"], "snmp")
        self.assertEqual(legacy_collector["snmp_version"], "3")
        # v3 fields are dropped for non-v3 SNMP entries (unset/2c/1)
        v3_fields = {
            "snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
            "snmp_v3_auth_password": "pw", "snmp_v3_priv_protocol": "aes128",
            "snmp_v3_priv_password": "pw2", "snmp_v3_context": "ctx",
        }
        for version in (None, "2c", "1"):
            extra = {**base, **v3_fields}
            if version is not None:
                extra["snmp_version"] = version
            out = normalize_device_entry(extra, 0)
            for field in SNMP_V3_FIELDS:
                self.assertNotIn(field, out, (version, field))
        # ...but switching to protocol=ssh hides SNMP fields without clearing them
        ssh = normalize_device_entry({
            "host": "192.0.2.10", "vendor": "generic", "protocol": "ssh",
            "snmp_version": "2c", "snmp_timeout": "1.5", **v3_fields,
        }, 0)
        self.assertEqual(ssh["protocol"], "ssh")
        self.assertEqual(ssh["snmp_version"], "2c")
        self.assertEqual(ssh["snmp_timeout"], 1.5)
        for field, value in v3_fields.items():
            self.assertEqual(ssh[field], value, field)

    def test_normalize_device_entry_v3_protocol_aliases(self):
        base = {"host": "192.0.2.10", "vendor": "generic", "protocol": "snmp",
                "snmp_version": "3"}

        def priv(value):
            return normalize_device_entry({**base, "snmp_v3_priv_protocol": value}, 0)[
                "snmp_v3_priv_protocol"]

        def auth(value):
            return normalize_device_entry({**base, "snmp_v3_auth_protocol": value}, 0)[
                "snmp_v3_auth_protocol"]

        self.assertEqual(priv("aes"), "aes")  # documented choice preserved verbatim
        self.assertEqual(priv("AES-256"), "aes256")
        self.assertEqual(priv("des"), "des")
        self.assertEqual(priv("des-cbc"), "des")
        self.assertEqual(priv("none"), "none")
        self.assertEqual(auth("sha"), "sha")
        self.assertEqual(auth("HMAC-SHA-256"), "sha256")
        self.assertEqual(auth("none"), "none")
        out = normalize_device_entry(dict(base), 0)
        self.assertNotIn("snmp_v3_auth_protocol", out)
        self.assertNotIn("snmp_v3_priv_protocol", out)

    def test_normalize_device_entry_snmp_advanced_validation_errors(self):
        good = {"host": "192.0.2.10", "vendor": "huawei_vrp", "protocol": "snmp",
                "snmp_version": "3", "snmp_v3_user": "alice"}
        cases = [
            ({**good, "snmp_version": "5"}, "snmp_version 必须是 2c / 1 / 3"),
            ({**good, "snmp_timeout": "abc"}, "snmp_timeout 必须是大于 0 的有限数字"),
            ({**good, "snmp_timeout": "0"}, "snmp_timeout 必须是大于 0 的有限数字"),
            ({**good, "snmp_timeout": "-1.5"}, "snmp_timeout 必须是大于 0 的有限数字"),
            ({**good, "snmp_timeout": "nan"}, "snmp_timeout 必须是大于 0 的有限数字"),
            ({**good, "snmp_timeout": "inf"}, "snmp_timeout 必须是大于 0 的有限数字"),
            ({**good, "snmp_retries": "-1"}, "snmp_retries 不能为负数"),
            ({**good, "snmp_retries": "abc"}, "snmp_retries 必须是非负整数"),
            ({**good, "snmp_retries": "1.5"}, "snmp_retries 必须是非负整数"),
            ({**good, "snmp_bulk_size": "-2"}, "snmp_bulk_size 不能为负数"),
            ({**good, "snmp_bulk_size": "xyz"}, "snmp_bulk_size 必须是非负整数"),
            ({**good, "snmp_v3_auth_protocol": "bogus"}, "snmp_v3_auth_protocol"),
            ({**good, "snmp_v3_priv_protocol": "bogus"}, "snmp_v3_priv_protocol"),
            ({**good, "snmp_v3_priv_protocol": "3des"}, "snmp_v3_priv_protocol"),
        ]
        for dev, needle in cases:
            with self.subTest(dev=dev):
                with self.assertRaises(InventoryValidationError) as ctx:
                    normalize_device_entry(dev, 0)
                self.assertIn(needle, str(ctx.exception))
                self.assertIn("设备 1", str(ctx.exception))

class InventoryDialogGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import tkinter as tk
            root = tk.Tk()
            root.withdraw()
        except Exception as exc:  # noqa: BLE001
            raise unittest.SkipTest(f"Tk 不可用：{exc}")
        from netops.gui.app import App
        cls.root = root
        cls.app = App(root)
        cls.app.silent_errors = True
        cls._base_cfg = copy.deepcopy(cls.app.cfg)
        cls.root.update()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.app._auto_ready = False
            cls.app._schedule_auto_check()
            cls.root.destroy()
        except Exception:
            pass

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)
        app = self.app = type(self).app
        app._auto_ready = False
        app._schedule_auto_check()
        app.cfg = copy.deepcopy(self._base_cfg)
        app.cfg["paths"]["inventory"] = str(self.tmpdir / "inventory.json")
        app.cfg["paths"]["logs_dir"] = str(self.tmpdir / "logs")
        app.silent_errors = True
        app._inventory_dialog = None
        self._dialogs: list[InventoryDialog] = []
        self.root.update()

    def tearDown(self):
        for dlg in list(self._dialogs):
            try:
                if dlg.winfo_exists():
                    dlg.destroy()
            except Exception:
                pass
        try:
            for w in list(self.root.winfo_children()):
                if w.winfo_class() == "Toplevel":
                    try:
                        w.destroy()
                    except Exception:
                        pass
        except Exception:
            pass
        self.app._inventory_dialog = None
        try:
            self.root.update()
        except Exception:
            pass
        self._tmp.cleanup()

    # ---------------- helpers ----------------
    def _inv_path(self) -> Path:
        return Path(self.app._inventory_path())

    def _write_inventory(self, devices=None, *, top=None, path=None) -> Path:
        path = Path(path) if path is not None else self._inv_path()
        doc = dict(top or {})
        doc["devices"] = list(devices or [])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def _open_dialog(self) -> InventoryDialog:
        dlg = InventoryDialog(self.app)
        self._dialogs.append(dlg)
        self.root.update()
        return dlg

    def _pump(self, until=None, timeout=5.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self.root.update()
            except Exception:
                break
            if until is not None and until():
                break
            time.sleep(0.02)
        for _ in range(6):
            try:
                self.root.update()
            except Exception:
                break
            time.sleep(0.01)
        return True if until is None else bool(until())

    def _find_buttons(self, widget, text):
        out = []
        for child in widget.winfo_children():
            try:
                if child.winfo_class() == "Button" and str(child.cget("text")) == text:
                    out.append(child)
            except Exception:
                pass
            out.extend(self._find_buttons(child, text))
        return out

    def _all_label_texts(self, widget):
        texts = []
        for child in widget.winfo_children():
            try:
                if child.winfo_class() == "Label":
                    texts.append(str(child.cget("text")))
            except Exception:
                pass
            texts.extend(self._all_label_texts(child))
        return texts

    # ---------------- loading / selection / masking ----------------
    def test_dialog_loads_existing_inventory_and_masks_community(self):
        inv = self._write_inventory([
            {**SSH_DEVICE, "snmp_community": "should-not-leak", "site": "HQ",
             "tags": ["core", "edge"]},
            SNMP_DEVICE,
        ], top={"_comment": "keep me"})
        dlg = self._open_dialog()
        self.assertEqual(len(dlg.devices), 2)
        self.assertEqual(dlg.listbox.size(), 2)
        labels = [dlg.listbox.get(i) for i in range(dlg.listbox.size())]
        self.assertIn("SW-SSH", labels[0])
        self.assertIn("SW-SNMP", labels[1])
        self.assertIn("[snmp]", labels[1])
        self.assertIn(str(inv), str(dlg.path_label.cget("text")))
        self.assertEqual(dlg.lbl_count.cget("text"), "设备（2）")
        # first device loaded into the form
        self.assertEqual(dlg.var_name.get(), "SW-SSH")
        self.assertEqual(dlg.var_vendor.get(), "huawei_vrp")
        self.assertEqual(dlg.var_host.get(), "192.0.2.10")
        self.assertEqual(dlg.var_port.get(), "22")
        self.assertEqual(dlg.var_protocol.get(), "ssh")
        self.assertEqual(dlg.var_user.get(), "netops-ro")
        self.assertEqual(dlg.var_key.get(), r"C:\keys\id_ed25519")
        self.assertEqual(dlg.var_snmp_community.get(), "should-not-leak")
        # dropdowns expose exactly the documented choices
        self.assertEqual(tuple(dlg.cmb_vendor.cget("values")), VENDOR_CHOICES)
        self.assertEqual(tuple(dlg.cmb_protocol.cget("values")), PROTOCOL_CHOICES)
        self.assertEqual(str(dlg.cmb_vendor.cget("state")), "readonly")
        self.assertEqual(str(dlg.cmb_protocol.cget("state")), "readonly")
        self.assertEqual(VENDOR_CHOICES, (
            "huawei_vrp", "h3c_comware", "cisco_ios", "ruijie_rgos",
            "zte_zxros", "juniper_junos", "generic"))
        # SNMP community entry is masked and its value is not rendered in a label
        self.assertEqual(str(dlg.entry_snmp_community.cget("show")), "*")
        self.assertNotIn("should-not-leak", "\n".join(self._all_label_texts(dlg)))
        self.assertNotIn("ro-comm", "\n".join(self._all_label_texts(dlg)))
        # switching via the listbox virtual event loads the SNMP device
        dlg.listbox.selection_clear(0, "end")
        dlg.listbox.selection_set(1)
        self.assertTrue(dlg.listbox.bind("<<ListboxSelect>>"))
        dlg._on_list_select()  # what the <<ListboxSelect>> binding invokes
        self.root.update()
        self.assertEqual(dlg._current_index, 1)
        self.assertEqual(dlg.var_name.get(), "SW-SNMP")
        self.assertEqual(dlg.var_vendor.get(), "h3c_comware")
        self.assertEqual(dlg.var_host.get(), "192.0.2.20")
        self.assertEqual(dlg.var_protocol.get(), "snmp")
        self.assertEqual(dlg.var_snmp_community.get(), "ro-comm")
        self.assertEqual(dlg.var_snmp_port.get(), "1161")
        self.assertEqual(dlg.var_user.get(), "")
        # unknown device fields survived loading untouched
        self.assertEqual(dlg.devices[0]["site"], "HQ")
        self.assertEqual(dlg.devices[0]["tags"], ["core", "edge"])
        self.assertEqual(dlg.devices[0]["snmp_community"], "should-not-leak")

    def test_open_inventory_dialog_reuses_existing_window(self):
        self._write_inventory([SSH_DEVICE])
        dlg = open_inventory_dialog(self.app)
        self._dialogs.append(dlg)
        self.root.update()
        self.assertIsInstance(dlg, InventoryDialog)
        self.assertIs(self.app._inventory_dialog, dlg)
        self.assertTrue(dlg.winfo_exists())
        self.assertIs(open_inventory_dialog(self.app), dlg)
        self.assertIs(self.app._open_inventory_dialog(), dlg)
        toplevels = [w for w in self.root.winfo_children() if w.winfo_class() == "Toplevel"]
        self.assertEqual(len(toplevels), 1)

    # ---------------- add / edit / delete / save round-trip ----------------
    def test_add_edit_delete_save_round_trip_preserves_unknown_fields(self):
        inv = self._write_inventory(
            [{"name": "SW-OLD", "vendor": "huawei_vrp", "host": "192.0.2.10",
              "port": 22, "protocol": "ssh", "user": "ro", "key": "C:\\keys\\old",
              "site": "HQ", "extra": {"rack": 3}, "_note": "keep"}],
            top={"_comment": "keep me", "meta": {"version": 1}, "custom": ["a"]})
        dlg = self._open_dialog()
        # edit the existing SSH device
        dlg.var_name.set("SW-NEW")
        dlg.var_host.set("192.0.2.11")
        dlg.var_port.set("2222")
        dlg.var_user.set("netops")
        # add a new SNMP device (add_device commits the edited SSH device first)
        new_idx = dlg.add_device()
        self.assertEqual(new_idx, 1)
        self.assertEqual(dlg._current_index, 1)
        self.assertEqual(dlg.var_port.get(), "22")
        self.assertEqual(dlg.var_protocol.get(), "ssh")
        self.assertEqual(dlg.var_vendor.get(), "generic")
        dlg.var_name.set("SNMP-NEW")
        dlg.var_vendor.set("h3c_comware")
        dlg.var_host.set("192.0.2.20")
        dlg.var_protocol.set("snmp")
        dlg.var_snmp_community.set("ro-comm")
        dlg.var_snmp_port.set("1161")
        # add a third device, then delete it again (it must not be written)
        third = dlg.add_device()
        self.assertEqual(third, 2)
        dlg.var_name.set("TO-DELETE")
        dlg.var_host.set("192.0.2.99")
        self.assertEqual(dlg.delete_selected(), 2)
        self.assertEqual(len(dlg.devices), 2)
        self.assertEqual(dlg._current_index, 1)
        self.assertEqual(dlg.var_name.get(), "SNMP-NEW")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        raw_text = inv.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        self.assertEqual(data["_comment"], "keep me")
        self.assertEqual(data["meta"], {"version": 1})
        self.assertEqual(data["custom"], ["a"])
        devs = data["devices"]
        self.assertEqual([d["name"] for d in devs], ["SW-NEW", "SNMP-NEW"])
        d0 = devs[0]
        self.assertEqual(d0["host"], "192.0.2.11")
        self.assertEqual(d0["port"], 2222)
        self.assertIsInstance(d0["port"], int)
        self.assertEqual(d0["user"], "netops")
        self.assertEqual(d0["protocol"], "ssh")
        self.assertEqual(d0["key"], "C:\\keys\\old")
        self.assertEqual(d0["site"], "HQ")
        self.assertEqual(d0["extra"], {"rack": 3})
        self.assertEqual(d0["_note"], "keep")
        d1 = devs[1]
        self.assertEqual(d1["vendor"], "h3c_comware")
        self.assertEqual(d1["host"], "192.0.2.20")
        self.assertEqual(d1["protocol"], "snmp")
        self.assertEqual(d1["snmp_community"], "ro-comm")
        self.assertEqual(d1["snmp_port"], 1161)
        self.assertIsInstance(d1["snmp_port"], int)
        self.assertNotIn("user", d1)
        self.assertNotIn("key", d1)
        self.assertEqual(d1["port"], 22)
        self.assertNotIn("site", d1)
        # written with ensure_ascii=False, indent=2
        self.assertIn('"SW-NEW"', raw_text)
        self.assertIn('\n  "devices": [', raw_text)
        self.assertIn('\n    {\n      "name": "SW-NEW",', raw_text)
        # reload with a fresh dialog: values and unknown fields round-trip
        dlg2 = self._open_dialog()
        self.assertEqual([d["name"] for d in dlg2.devices], ["SW-NEW", "SNMP-NEW"])
        self.assertEqual(dlg2.var_name.get(), "SW-NEW")
        self.assertEqual(dlg2.var_host.get(), "192.0.2.11")
        self.assertEqual(dlg2.var_port.get(), "2222")
        dlg2.select_device(1)
        self.assertEqual(dlg2.var_protocol.get(), "snmp")
        self.assertEqual(dlg2.var_snmp_community.get(), "ro-comm")
        self.assertEqual(dlg2.var_snmp_port.get(), "1161")
        self.assertEqual(dlg2.devices[0]["site"], "HQ")
        self.assertEqual(dlg2.devices[0]["extra"], {"rack": 3})
        # saving updated the app status bar (the optional app-side feedback)
        self.assertIn("设备清单已保存", str(self.app.status_lbl.cget("text")))
        self.assertIn("已保存 2 台设备", str(dlg.lbl_status.cget("text")))

    def test_missing_inventory_file_is_created_on_save(self):
        inv = self._inv_path()
        self.assertFalse(inv.exists())
        dlg = self._open_dialog()
        self.assertEqual(dlg.devices, [])
        self.assertEqual(dlg.listbox.size(), 0)
        self.assertIn("未找到设备清单", str(dlg.lbl_status.cget("text")))
        # probing with no device selected only informs, never starts a thread
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo, \
                mock.patch("netops.gui.inventory_dialog.probe_device") as probe_mock:
            self.assertFalse(dlg.test_connectivity())
            probe_mock.assert_not_called()
            showinfo.assert_called_once()
        idx = dlg.add_device()
        self.assertEqual(idx, 0)
        self.assertEqual(dlg.var_port.get(), "22")
        self.assertEqual(dlg.var_protocol.get(), "ssh")
        self.assertEqual(dlg.var_vendor.get(), "generic")
        dlg.var_name.set("NEW-SW")
        dlg.var_host.set("192.0.2.50")
        dlg.var_user.set("ro")
        dlg.var_port.set("2200")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        self.assertTrue(inv.exists())
        data = json.loads(inv.read_text(encoding="utf-8"))
        self.assertEqual(len(data["devices"]), 1)
        dev = data["devices"][0]
        self.assertEqual(dev["name"], "NEW-SW")
        self.assertEqual(dev["host"], "192.0.2.50")
        self.assertEqual(dev["port"], 2200)
        self.assertEqual(dev["user"], "ro")
        self.assertEqual(dev["protocol"], "ssh")
        self.assertEqual(dev["vendor"], "generic")
        self.assertNotIn("key", dev)
        self.assertNotIn("snmp_community", dev)

    def test_delete_without_selection_informs_and_does_not_change_list(self):
        self._write_inventory([SSH_DEVICE])
        dlg = self._open_dialog()
        dlg._current_index = None
        dlg.listbox.selection_clear(0, "end")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertIsNone(dlg.delete_selected())
            showinfo.assert_called_once()
        self.assertEqual(len(dlg.devices), 1)
        self.assertFalse(self._inv_path().read_text(encoding="utf-8").count("SW-SSH") == 0)

    # ---------------- validation ----------------
    def test_validation_failures_show_info_and_never_write_the_file(self):
        inv = self._write_inventory([SSH_DEVICE])
        original = inv.read_bytes()
        dlg = self._open_dialog()

        def expect_failure(fragment):
            with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
                self.assertFalse(dlg.save())
                showinfo.assert_called_once()
                title, msg = showinfo.call_args.args[:2]
                self.assertIn("校验", title)
                self.assertIn(fragment, msg)
                self.assertIn(fragment, str(dlg.last_error))
            self.assertEqual(inv.read_bytes(), original, "invalid form must not write")

        dlg.var_host.set("   ")
        expect_failure("host 不能为空")
        dlg.var_host.set("192.0.2.10")
        dlg.var_vendor.set("bogus_vendor")
        expect_failure("vendor 不是合法值")
        dlg.var_vendor.set("huawei_vrp")
        dlg.var_protocol.set("telnet")
        expect_failure("protocol 必须是 ssh 或 snmp")
        dlg.var_protocol.set("ssh")
        for bad, fragment in (("abc", "port 必须是 1-65535 的整数"),
                              ("22.5", "port 必须是 1-65535 的整数"),
                              ("70000", "port 超出范围"),
                              ("0", "port 超出范围")):
            dlg.var_port.set(bad)
            expect_failure(fragment)
        dlg.var_port.set("22")
        dlg.var_snmp_port.set("not-a-number")
        expect_failure("snmp_port 必须是 1-65535 的整数")
        dlg.var_snmp_port.set("")
        # the form was never committed by failed saves: the stored entry is intact
        self.assertEqual(dlg.devices[0]["host"], "192.0.2.10")
        self.assertEqual(dlg.devices[0]["vendor"], "huawei_vrp")
        # fixing the fields lets save succeed and write
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        self.assertNotEqual(inv.read_bytes(), original)
        data = json.loads(inv.read_text(encoding="utf-8"))
        self.assertEqual(data["devices"][0]["port"], 22)

    def test_save_validates_non_selected_device_and_focuses_it(self):
        inv = self._write_inventory([
            SSH_DEVICE,
            {"name": "BAD", "vendor": "not_a_vendor", "host": "192.0.2.99",
             "protocol": "ssh"},
        ])
        original = inv.read_bytes()
        dlg = self._open_dialog()
        self.assertEqual(dlg._current_index, 0)
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertFalse(dlg.save())
            showinfo.assert_called_once()
            msg = showinfo.call_args.args[1]
            self.assertIn("vendor", msg)
            self.assertIn("BAD", msg)
        self.assertEqual(inv.read_bytes(), original)
        self.assertEqual(dlg._current_index, 1, "save should select the offending device")
        self.assertEqual(dlg.var_name.get(), "BAD")
        dlg.var_vendor.set("generic")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        data = json.loads(inv.read_text(encoding="utf-8"))
        self.assertEqual(data["devices"][1]["vendor"], "generic")
        self.assertEqual(data["devices"][0]["host"], "192.0.2.10")

    def test_corrupt_inventory_is_never_overwritten(self):
        inv = self._inv_path()
        inv.write_text("{not valid json", encoding="utf-8")
        original = inv.read_bytes()
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            dlg = self._open_dialog()
        showinfo.assert_called_once()
        self.assertIn("JSON", showinfo.call_args.args[1])
        self.assertEqual(dlg.devices, [])
        self.assertIn("读取失败", str(dlg.lbl_status.cget("text")))
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo2:
            self.assertIsNone(dlg.add_device())
            self.assertFalse(dlg.save())
        self.assertGreaterEqual(showinfo2.call_count, 1)
        self.assertEqual(inv.read_bytes(), original)

    def test_selecting_another_device_validates_and_reverts_on_invalid_form(self):
        self._write_inventory([SSH_DEVICE, SNMP_DEVICE])
        dlg = self._open_dialog()
        dlg.var_host.set("")  # invalid in-memory edit of device 0
        dlg.listbox.selection_clear(0, "end")
        dlg.listbox.selection_set(1)
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            dlg._on_list_select()
            self.root.update()
            showinfo.assert_called_once()
            self.assertIn("host 不能为空", showinfo.call_args.args[1])
        # selection and form stay on the first device until the error is fixed
        self.assertEqual(dlg._current_index, 0)
        self.assertEqual(dlg.var_name.get(), "SW-SSH")
        self.assertEqual(dlg.listbox.curselection(), (0,))
        self.assertEqual(dlg.devices[0]["host"], "192.0.2.10")
        # fixing the host allows switching (and commits the edit)
        dlg.var_host.set("192.0.2.12")
        dlg.listbox.selection_clear(0, "end")
        dlg.listbox.selection_set(1)
        dlg._on_list_select()
        self.root.update()
        self.assertEqual(dlg._current_index, 1)
        self.assertEqual(dlg.var_name.get(), "SW-SNMP")
        self.assertEqual(dlg.devices[0]["host"], "192.0.2.12")

    # ---------------- browse key ----------------
    def test_browse_key_sets_the_key_field(self):
        self._write_inventory([SSH_DEVICE])
        dlg = self._open_dialog()
        with mock.patch("netops.gui.inventory_dialog.filedialog.askopenfilename",
                        return_value=r"C:\keys\new_key") as ask:
            got = dlg.browse_key()
        self.assertEqual(got, r"C:\keys\new_key")
        self.assertEqual(dlg.var_key.get(), r"C:\keys\new_key")
        ask.assert_called_once()
        self.assertIs(ask.call_args.kwargs.get("parent"), dlg)

    # ---------------- connectivity probe ----------------
    def test_probe_runs_in_background_and_updates_result_label(self):
        self._write_inventory([SSH_DEVICE])
        dlg = self._open_dialog()
        started = threading.Event()
        release = threading.Event()
        seen: dict = {}

        def fake_probe(device, cfg):
            seen["device"] = device
            seen["cfg"] = cfg
            seen["thread"] = threading.current_thread().name
            started.set()
            release.wait(10)
            return {"ok": True, "kind": "ssh",
                    "detail": "SSH 连接/认证成功：netops-ro@192.0.2.10:22",
                    "elapsed_ms": 12}

        try:
            with mock.patch("netops.collect.probe.probe_device",
                            side_effect=fake_probe) as probe_mock:
                t0 = time.monotonic()
                self.assertTrue(dlg.test_connectivity())
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 0.5, "test_connectivity must not block the Tk thread")
                self.assertTrue(started.wait(3.0), "probe_device was not called in the background")
                self.assertIn("正在测试", str(dlg.lbl_result.cget("text")))
                self.assertEqual(str(dlg.btn_test.cget("state")), "disabled")
                self.assertIsNone(dlg.last_probe_result)
                # the Tk main loop is still responsive while the probe is blocked
                self.root.update()
                self.assertIn("正在测试", str(dlg.lbl_result.cget("text")))
                release.set()
                self.assertTrue(self._pump(lambda: dlg.last_probe_result is not None))
                text = str(dlg.lbl_result.cget("text"))
                self.assertIn("成功", text)
                self.assertIn("SSH", text)
                self.assertIn("12 ms", text)
                self.assertIn("SSH 连接/认证成功：netops-ro@192.0.2.10:22", text)
                self.assertEqual(dlg.last_probe_result["ok"], True)
                self.assertEqual(str(dlg.btn_test.cget("state")), "normal")
                probe_mock.assert_called_once()
                self.assertEqual(seen["device"]["host"], "192.0.2.10")
                self.assertEqual(seen["device"]["port"], 22)
                self.assertEqual(seen["device"]["protocol"], "ssh")
                self.assertIs(seen["cfg"], self.app.cfg)
                self.assertNotEqual(seen["thread"], threading.current_thread().name)
        finally:
            release.set()
            self._pump(lambda: dlg.last_probe_result is not None)
        # a failing probe shows 失败 + detail on the same label
        def fake_fail(device, cfg):
            return {"ok": False, "kind": "ssh",
                    "detail": "SSH 连接/认证失败：Permission denied (publickey)",
                    "elapsed_ms": 5}

        with mock.patch("netops.gui.inventory_dialog.probe_device", side_effect=fake_fail):
            self.assertTrue(dlg.test_connectivity())
            self.assertTrue(self._pump(
                lambda: dlg.last_probe_result is not None
                and dlg.last_probe_result.get("ok") is False))
        text = str(dlg.lbl_result.cget("text"))
        self.assertIn("失败", text)
        self.assertIn("Permission denied", text)
        self.assertIn("5 ms", text)
        self.assertEqual(str(dlg.btn_test.cget("state")), "normal")

    def test_probe_uses_current_form_values_and_snmp_fields(self):
        self._write_inventory([SNMP_DEVICE])
        dlg = self._open_dialog()
        dlg.var_host.set("192.0.2.21")
        dlg.var_snmp_community.set("new-ro")
        dlg.var_snmp_port.set("1162")

        def fake_probe(device, cfg):
            return {"ok": True, "kind": "snmp",
                    "detail": "SNMP 响应正常（192.0.2.21:1162）：synthetic sysDescr",
                    "elapsed_ms": 3}

        with mock.patch("netops.gui.inventory_dialog.probe_device",
                        side_effect=fake_probe) as probe_mock:
            self.assertTrue(dlg.test_connectivity())
            self.assertTrue(self._pump(lambda: dlg.last_probe_result is not None))
        args, kwargs = probe_mock.call_args
        device = args[0]
        self.assertEqual(device["host"], "192.0.2.21")
        self.assertEqual(device["snmp_community"], "new-ro")
        self.assertEqual(device["snmp_port"], 1162)
        self.assertIsInstance(device["snmp_port"], int)
        self.assertEqual(device["protocol"], "snmp")
        self.assertEqual(dlg.devices[0]["host"], "192.0.2.21", "form committed before probe")
        self.assertEqual(dlg.devices[0]["snmp_community"], "new-ro")
        text = str(dlg.lbl_result.cget("text"))
        self.assertIn("成功", text)
        self.assertIn("SNMP", text)
        self.assertIn("synthetic sysDescr", text)

    def test_probe_is_not_started_when_the_form_is_invalid(self):
        self._write_inventory([SSH_DEVICE])
        dlg = self._open_dialog()
        dlg.var_host.set("")
        with mock.patch("netops.gui.inventory_dialog.probe_device") as probe_mock, \
                mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertFalse(dlg.test_connectivity())
            self.root.update()
            time.sleep(0.05)
            self.root.update()
            showinfo.assert_called_once()
            self.assertIn("host 不能为空", showinfo.call_args.args[1])
            probe_mock.assert_not_called()
        self.assertIn("尚未测试", str(dlg.lbl_result.cget("text")))
        self.assertEqual(str(dlg.btn_test.cget("state")), "normal")
        self.assertEqual(dlg.devices[0]["host"], "192.0.2.10")

    def test_destroy_while_probe_pending_is_safe(self):
        self._write_inventory([SSH_DEVICE])
        dlg = self._open_dialog()
        release = threading.Event()
        started = threading.Event()

        def fake_probe(device, cfg):
            started.set()
            release.wait(10)
            return {"ok": True, "kind": "ssh", "detail": "late result", "elapsed_ms": 1}

        try:
            with mock.patch("netops.gui.inventory_dialog.probe_device", side_effect=fake_probe):
                self.assertTrue(dlg.test_connectivity())
                self.assertTrue(started.wait(3.0))
                dlg.close()
                self.root.update()
                self.assertFalse(dlg.winfo_exists())
                release.set()
                self._pump(lambda: False, timeout=0.3)
                self.assertIsNone(getattr(self.app, "_inventory_dialog", None))
                # a new dialog can be opened after the old one was closed mid-probe
                dlg2 = self._open_dialog()
                self.assertTrue(dlg2.winfo_exists())
        finally:
            release.set()

    # ---------------- SNMP advanced fields (snmp_version/timeout/retries/bulk/v3) ----------------
    def test_snmp_advanced_fields_load_and_ui_states(self):
        self._write_inventory([SSH_DEVICE, SNMP_V2C_ADV_DEVICE, SNMP_V3_CLI_DEVICE])
        dlg = self._open_dialog()
        # choices exposed by the comboboxes
        self.assertEqual(tuple(dlg.cmb_snmp_version.cget("values")),
                         ("",) + SNMP_VERSION_CHOICES)
        self.assertEqual(tuple(dlg.cmb_snmp_v3_auth_protocol.cget("values")),
                         ("",) + SNMP_V3_AUTH_CHOICES)
        self.assertEqual(tuple(dlg.cmb_snmp_v3_priv_protocol.cget("values")),
                         ("",) + SNMP_V3_PRIV_CHOICES)
        self.assertEqual(SNMP_VERSION_CHOICES, ("2c", "1", "3"))
        self.assertEqual(SNMP_V3_AUTH_CHOICES,
                         ("none", "md5", "sha", "sha1", "sha224", "sha256",
                          "sha384", "sha512"))
        self.assertEqual(SNMP_V3_PRIV_CHOICES,
                         ("none", "aes", "aes128", "aes192", "aes256", "des"))
        # SSH device: SNMP section hidden, v3 widgets disabled, advanced vars blank
        self.assertEqual(dlg.snmp_section.winfo_manager(), "")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "disabled")
        self.assertEqual(str(dlg.cmb_snmp_v3_auth_protocol.cget("state")), "disabled")
        self.assertEqual(dlg.var_snmp_version.get(), "")
        self.assertEqual(dlg.var_snmp_timeout.get(), "")
        self.assertEqual(dlg.var_snmp_retries.get(), "")
        self.assertEqual(dlg.var_snmp_bulk_size.get(), "")
        # v2c device: SNMP section shown, advanced values backfilled, v3 disabled
        dlg.select_device(1)
        self.assertEqual(dlg.snmp_section.winfo_manager(), "grid")
        self.assertEqual(dlg.var_snmp_version.get(), "2c")
        self.assertEqual(dlg.var_snmp_timeout.get(), "3.5")
        self.assertEqual(dlg.var_snmp_retries.get(), "2")
        self.assertEqual(dlg.var_snmp_bulk_size.get(), "8")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "disabled")
        self.assertEqual(str(dlg.cmb_snmp_v3_priv_protocol.cget("state")), "disabled")
        # CLI-style v3 device: every v3 field backfilled and enabled
        dlg.select_device(2)
        self.assertEqual(dlg.var_protocol.get(), "snmp")
        self.assertEqual(dlg.var_snmp_version.get(), "3")
        self.assertEqual(dlg.var_snmp_timeout.get(), "3.5")
        self.assertEqual(dlg.var_snmp_retries.get(), "2")
        self.assertEqual(dlg.var_snmp_bulk_size.get(), "8")
        self.assertEqual(dlg.var_snmp_v3_user.get(), "alice")
        self.assertEqual(dlg.var_snmp_v3_auth_protocol.get(), "sha256")
        self.assertEqual(dlg.var_snmp_v3_auth_password.get(), "authpass-123")
        self.assertEqual(dlg.var_snmp_v3_priv_protocol.get(), "aes128")
        self.assertEqual(dlg.var_snmp_v3_priv_password.get(), "privpass-456")
        self.assertEqual(dlg.var_snmp_v3_context.get(), "ctx-a")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "normal")
        self.assertEqual(str(dlg.entry_snmp_v3_context.cget("state")), "normal")
        self.assertEqual(str(dlg.cmb_snmp_v3_auth_protocol.cget("state")), "readonly")
        self.assertEqual(str(dlg.cmb_snmp_v3_priv_protocol.cget("state")), "readonly")
        # secrets are masked and never rendered in a label
        self.assertEqual(str(dlg.entry_snmp_community.cget("show")), "*")
        self.assertEqual(str(dlg.entry_snmp_v3_auth_password.cget("show")), "*")
        self.assertEqual(str(dlg.entry_snmp_v3_priv_password.cget("show")), "*")
        labels = "\n".join(self._all_label_texts(dlg))
        for secret in ("ro-comm", "authpass-123", "privpass-456", "ctx-a"):
            self.assertNotIn(secret, labels)
        # version 3 -> 2c disables (does not clear) the v3 fields; 3 re-enables them
        dlg.var_snmp_version.set("2c")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "disabled")
        self.assertEqual(str(dlg.cmb_snmp_v3_auth_protocol.cget("state")), "disabled")
        self.assertEqual(dlg.var_snmp_v3_user.get(), "alice")
        self.assertEqual(dlg.var_snmp_v3_auth_password.get(), "authpass-123")
        dlg.var_snmp_version.set("3")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "normal")
        # protocol=ssh hides/disables the SNMP section without clearing its values
        dlg.var_protocol.set("ssh")
        self.assertEqual(dlg.snmp_section.winfo_manager(), "")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "disabled")
        self.assertEqual(dlg.var_snmp_version.get(), "3")
        self.assertEqual(dlg.var_snmp_community.get(), "")
        self.assertEqual(dlg.var_snmp_v3_user.get(), "alice")
        dlg.var_protocol.set("snmp")
        self.assertEqual(dlg.snmp_section.winfo_manager(), "grid")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "normal")

    def test_snmp_advanced_save_round_trip_cli_v3_entry(self):
        inv = self._write_inventory(
            [SNMP_V3_CLI_DEVICE], top={"_comment": "v3 comment", "meta": {"owner": "netops"}})
        dlg = self._open_dialog()
        dlg.var_snmp_timeout.set("4.5")
        dlg.var_snmp_retries.set("0")
        dlg.var_snmp_bulk_size.set("0")
        dlg.var_snmp_v3_context.set("ctx-b")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        data = json.loads(inv.read_text(encoding="utf-8"))
        self.assertEqual(data["_comment"], "v3 comment")
        self.assertEqual(data["meta"], {"owner": "netops"})
        dev = data["devices"][0]
        self.assertEqual(dev["snmp_version"], "3")
        self.assertEqual(dev["snmp_timeout"], 4.5)
        self.assertIsInstance(dev["snmp_timeout"], float)
        self.assertEqual(dev["snmp_retries"], 0)
        self.assertIsInstance(dev["snmp_retries"], int)
        self.assertEqual(dev["snmp_bulk_size"], 0)
        self.assertIsInstance(dev["snmp_bulk_size"], int)
        self.assertEqual(dev["snmp_v3_user"], "alice")
        self.assertEqual(dev["snmp_v3_auth_protocol"], "sha256")
        self.assertEqual(dev["snmp_v3_auth_password"], "authpass-123")
        self.assertEqual(dev["snmp_v3_priv_protocol"], "aes128")
        self.assertEqual(dev["snmp_v3_priv_password"], "privpass-456")
        self.assertEqual(dev["snmp_v3_context"], "ctx-b")
        self.assertEqual(dev["site"], "DC2")
        self.assertEqual(dev["custom"], {"x": 1})
        self.assertNotIn("snmp_community", dev)
        # the dialog reloads the normalised entry after save
        self.assertEqual(dlg.var_snmp_timeout.get(), "4.5")
        self.assertEqual(dlg.var_snmp_retries.get(), "0")
        self.assertEqual(dlg.var_snmp_bulk_size.get(), "0")
        self.assertEqual(dlg.var_snmp_v3_context.get(), "ctx-b")
        # a fresh dialog round-trips every field
        dlg2 = self._open_dialog()
        self.assertEqual(dlg2.var_snmp_version.get(), "3")
        self.assertEqual(dlg2.var_snmp_timeout.get(), "4.5")
        self.assertEqual(dlg2.var_snmp_retries.get(), "0")
        self.assertEqual(dlg2.var_snmp_bulk_size.get(), "0")
        self.assertEqual(dlg2.var_snmp_v3_user.get(), "alice")
        self.assertEqual(dlg2.var_snmp_v3_auth_protocol.get(), "sha256")
        self.assertEqual(dlg2.var_snmp_v3_auth_password.get(), "authpass-123")
        self.assertEqual(dlg2.var_snmp_v3_priv_protocol.get(), "aes128")
        self.assertEqual(dlg2.var_snmp_v3_priv_password.get(), "privpass-456")
        self.assertEqual(dlg2.var_snmp_v3_context.get(), "ctx-b")
        self.assertEqual(str(dlg2.entry_snmp_v3_user.cget("state")), "normal")

    def test_snmp_advanced_defaults_are_not_written_for_plain_entries(self):
        plain_v2c = {"name": "PLAIN", "vendor": "generic", "host": "192.0.2.60",
                     "protocol": "snmp", "snmp_community": "ro"}
        inv = self._write_inventory([plain_v2c, SSH_DEVICE])
        dlg = self._open_dialog()
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        data = json.loads(inv.read_text(encoding="utf-8"))
        dev0 = data["devices"][0]
        self.assertEqual(dev0["protocol"], "snmp")
        self.assertEqual(dev0["snmp_community"], "ro")
        self.assertEqual(dev0["snmp_port"], 161)  # unchanged snmp_port default behaviour
        for field in SNMP_ADVANCED_FIELDS:
            self.assertNotIn(field, dev0, "unset advanced field polluted inventory: " + field)
        dev1 = data["devices"][1]
        self.assertEqual(dev1["protocol"], "ssh")
        for field in ("snmp_version", "snmp_timeout", "snmp_retries", "snmp_bulk_size",
                      "snmp_community", "snmp_port", *SNMP_V3_FIELDS):
            self.assertNotIn(field, dev1)
        # a new SNMP device with blank advanced fields writes none of them
        idx = dlg.add_device()
        self.assertEqual(idx, 2)
        dlg.var_name.set("NEW-SNMP")
        dlg.var_host.set("192.0.2.61")
        dlg.var_vendor.set("huawei_vrp")
        dlg.var_protocol.set("snmp")
        dlg.var_snmp_community.set("ro-new")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        new_dev = json.loads(inv.read_text(encoding="utf-8"))["devices"][2]
        self.assertEqual(new_dev["name"], "NEW-SNMP")
        self.assertEqual(new_dev["protocol"], "snmp")
        self.assertEqual(new_dev["snmp_community"], "ro-new")
        self.assertEqual(new_dev["snmp_port"], 161)
        for field in SNMP_ADVANCED_FIELDS:
            self.assertNotIn(field, new_dev)
        # explicitly chosen values (including 0 and 2c) ARE written
        dlg.var_snmp_version.set("2c")
        dlg.var_snmp_timeout.set("1.5")
        dlg.var_snmp_retries.set("0")
        dlg.var_snmp_bulk_size.set("0")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        explicit = json.loads(inv.read_text(encoding="utf-8"))["devices"][2]
        self.assertEqual(explicit["snmp_version"], "2c")
        self.assertEqual(explicit["snmp_timeout"], 1.5)
        self.assertIsInstance(explicit["snmp_timeout"], float)
        self.assertEqual(explicit["snmp_retries"], 0)
        self.assertEqual(explicit["snmp_bulk_size"], 0)
        for field in SNMP_V3_FIELDS:
            self.assertNotIn(field, explicit)

    def test_snmp_v3_missing_credentials_save_lenient_but_probe_reports_error(self):
        from netops.collect.probe import probe_device

        inv = self._write_inventory([])
        dlg = self._open_dialog()
        self.assertEqual(dlg.add_device(), 0)
        dlg.var_name.set("V3-DRAFT")
        dlg.var_vendor.set("huawei_vrp")
        dlg.var_host.set("192.0.2.70")
        dlg.var_protocol.set("snmp")
        dlg.var_snmp_version.set("3")
        # missing v3 user/passwords and no community: saving is allowed (lenient)
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertEqual(dev["snmp_version"], "3")
        self.assertNotIn("snmp_community", dev)
        self.assertNotIn("snmp_v3_user", dev)
        self.assertNotIn("snmp_v3_auth_protocol", dev)
        self.assertNotIn("snmp_v3_auth_password", dev)
        # the draft is valid JSON, but the real probe reports the missing USM user
        res = probe_device(dev)
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "snmp")
        self.assertIn("SNMPv3", res["detail"])
        self.assertIn("用户名", res["detail"])
        # adding user + auth protocol without a password still saves...
        dlg.var_snmp_v3_user.set("alice")
        dlg.var_snmp_v3_auth_protocol.set("sha256")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev2 = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertEqual(dev2["snmp_v3_user"], "alice")
        self.assertEqual(dev2["snmp_v3_auth_protocol"], "sha256")
        self.assertNotIn("snmp_v3_auth_password", dev2)
        # ...and the probe reports the missing password (SnmpV3Config rule)
        res2 = probe_device(dev2)
        self.assertFalse(res2["ok"])
        self.assertIn("snmp_v3_auth_password", res2["detail"])

    def test_v1_v2c_missing_community_save_lenient_probe_reports_error(self):
        from netops.collect.probe import probe_device

        self._write_inventory([])
        dlg = self._open_dialog()
        dlg.add_device()
        dlg.var_name.set("V2C-DRAFT")
        dlg.var_vendor.set("generic")
        dlg.var_host.set("192.0.2.71")
        dlg.var_protocol.set("snmp")
        for version in ("1", "2c"):
            dlg.var_snmp_version.set(version)
            with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
                self.assertTrue(dlg.save(), version)
                showinfo.assert_not_called()
            dev = json.loads(self._inv_path().read_text(encoding="utf-8"))["devices"][0]
            self.assertEqual(dev["snmp_version"], version)
            self.assertNotIn("snmp_community", dev)
            res = probe_device(dev)
            self.assertFalse(res["ok"], version)
            self.assertEqual(res["kind"], "snmp")
            self.assertIn("缺少 SNMP community", res["detail"])

    def test_snmp_advanced_validation_errors_show_info_and_do_not_write(self):
        inv = self._write_inventory([SNMP_V2C_ADV_DEVICE])
        original = inv.read_bytes()
        dlg = self._open_dialog()

        def expect_failure(fragment):
            with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
                self.assertFalse(dlg.save())
                showinfo.assert_called_once()
                msg = showinfo.call_args.args[1]
                self.assertIn(fragment, msg)
                self.assertIn(fragment, str(dlg.last_error))
            self.assertEqual(inv.read_bytes(), original, "invalid value must not write")

        dlg.var_snmp_version.set("5")
        expect_failure("snmp_version 必须是 2c / 1 / 3")
        dlg.var_snmp_version.set("2c")
        for bad in ("abc", "0", "-1", "nan", "inf"):
            dlg.var_snmp_timeout.set(bad)
            expect_failure("snmp_timeout 必须是大于 0 的有限数字")
        dlg.var_snmp_timeout.set("3.5")
        for bad in ("abc", "-1", "1.5"):
            dlg.var_snmp_retries.set(bad)
            expect_failure("snmp_retries")
        dlg.var_snmp_retries.set("2")
        for bad in ("xyz", "-2"):
            dlg.var_snmp_bulk_size.set(bad)
            expect_failure("snmp_bulk_size")
        dlg.var_snmp_bulk_size.set("8")
        # v3-only values are validated when version=3 is selected
        dlg.var_snmp_version.set("3")
        dlg.var_snmp_v3_auth_protocol.set("bogus")
        expect_failure("snmp_v3_auth_protocol")
        dlg.var_snmp_v3_auth_protocol.set("sha256")
        dlg.var_snmp_v3_priv_protocol.set("bogus")
        expect_failure("snmp_v3_priv_protocol")
        dlg.var_snmp_v3_priv_protocol.set("3des")  # not a USM privacy protocol
        expect_failure("snmp_v3_priv_protocol")
        dlg.var_snmp_v3_priv_protocol.set("aes128")
        self.assertEqual(dlg.devices[0]["snmp_timeout"], 3.5)
        self.assertEqual(dlg.devices[0]["snmp_retries"], 2)
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertEqual(dev["snmp_version"], "3")
        self.assertEqual(dev["snmp_v3_auth_protocol"], "sha256")
        self.assertEqual(dev["snmp_v3_priv_protocol"], "aes128")
        self.assertEqual(dev["snmp_timeout"], 3.5)

    def test_save_validates_non_selected_device_snmp_advanced_fields(self):
        inv = self._write_inventory([SSH_DEVICE, {**SNMP_V2C_ADV_DEVICE, "snmp_timeout": "bad"}])
        original = inv.read_bytes()
        dlg = self._open_dialog()
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertFalse(dlg.save())
            showinfo.assert_called_once()
            msg = showinfo.call_args.args[1]
            self.assertIn("snmp_timeout", msg)
            self.assertIn("SW-V2C", msg)
        self.assertEqual(inv.read_bytes(), original)
        self.assertEqual(dlg._current_index, 1, "save should select the offending device")
        self.assertEqual(dlg.var_snmp_timeout.get(), "bad")
        dlg.var_snmp_timeout.set("3.5")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev = json.loads(inv.read_text(encoding="utf-8"))["devices"][1]
        self.assertEqual(dev["snmp_timeout"], 3.5)

    def test_snmp_v3_fields_are_dropped_when_version_downgraded(self):
        inv = self._write_inventory([SNMP_V3_CLI_DEVICE])
        dlg = self._open_dialog()
        dlg.var_snmp_version.set("2c")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "disabled")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertEqual(dev["snmp_version"], "2c")
        for field in SNMP_V3_FIELDS:
            self.assertNotIn(field, dev, "v3 field must not be saved for 2c: " + field)
        self.assertEqual(dev["snmp_timeout"], 3.5)
        self.assertEqual(dev["snmp_retries"], 2)
        self.assertEqual(dev["snmp_bulk_size"], 8)
        self.assertEqual(dev["site"], "DC2")
        self.assertEqual(dev["custom"], {"x": 1})
        # after save the form reloads the normalised entry: v3 fields are cleared/disabled
        self.assertEqual(dlg.var_snmp_v3_user.get(), "")
        self.assertEqual(dlg.var_snmp_v3_auth_password.get(), "")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "disabled")
        # leaving the version blank (unset = default 2c) removes snmp_version too
        dlg.var_snmp_version.set("")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev2 = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertNotIn("snmp_version", dev2)
        for field in SNMP_V3_FIELDS:
            self.assertNotIn(field, dev2)

    def test_protocol_switch_to_ssh_keeps_existing_snmp_fields(self):
        inv = self._write_inventory([SNMP_V3_CLI_DEVICE, SNMP_V2C_ADV_DEVICE])
        dlg = self._open_dialog()
        # switch the v3 device to SSH: section hidden, SNMP values untouched in the form
        dlg.var_protocol.set("ssh")
        self.assertEqual(dlg.snmp_section.winfo_manager(), "")
        self.assertEqual(dlg.var_snmp_version.get(), "3")
        self.assertEqual(dlg.var_snmp_v3_user.get(), "alice")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        d0 = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertEqual(d0["protocol"], "ssh")
        self.assertEqual(d0["port"], 22)
        self.assertEqual(d0["snmp_version"], "3")
        self.assertEqual(d0["snmp_v3_user"], "alice")
        self.assertEqual(d0["snmp_v3_auth_protocol"], "sha256")
        self.assertEqual(d0["snmp_v3_auth_password"], "authpass-123")
        self.assertEqual(d0["snmp_v3_priv_protocol"], "aes128")
        self.assertEqual(d0["snmp_v3_priv_password"], "privpass-456")
        self.assertEqual(d0["snmp_v3_context"], "ctx-a")
        self.assertEqual(d0["snmp_timeout"], 3.5)
        self.assertEqual(d0["snmp_retries"], 2)
        self.assertEqual(d0["snmp_bulk_size"], 8)
        self.assertEqual(d0["site"], "DC2")
        # after reload it is still an SSH entry; switching back to snmp restores the v3 UI
        self.assertEqual(dlg.var_protocol.get(), "ssh")
        self.assertEqual(dlg.snmp_section.winfo_manager(), "")
        dlg.var_protocol.set("snmp")
        self.assertEqual(dlg.snmp_section.winfo_manager(), "grid")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "normal")
        self.assertEqual(dlg.var_snmp_v3_user.get(), "alice")
        self.assertEqual(dlg.var_snmp_v3_auth_password.get(), "authpass-123")
        # v2c device switched to SSH keeps its SNMP fields as well
        dlg.select_device(1)
        dlg.var_protocol.set("ssh")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        d1 = json.loads(inv.read_text(encoding="utf-8"))["devices"][1]
        self.assertEqual(d1["protocol"], "ssh")
        self.assertEqual(d1["snmp_version"], "2c")
        self.assertEqual(d1["snmp_community"], "ro-comm")
        self.assertEqual(d1["snmp_port"], 161)
        self.assertEqual(d1["snmp_timeout"], 3.5)
        self.assertEqual(d1["snmp_retries"], 2)
        self.assertEqual(d1["snmp_bulk_size"], 8)
        self.assertEqual(d1["site"], "HQ")

    def test_probe_passes_snmp_advanced_and_v3_fields(self):
        self._write_inventory([SNMP_V3_CLI_DEVICE])
        dlg = self._open_dialog()
        dlg.var_snmp_timeout.set("5.5")
        dlg.var_snmp_retries.set("3")
        dlg.var_snmp_bulk_size.set("4")
        dlg.var_snmp_v3_context.set("ctx-new")
        seen = {}

        def fake_probe(device, cfg):
            seen["device"] = device
            seen["cfg"] = cfg
            return {"ok": True, "kind": "snmp",
                    "detail": "SNMP 响应正常（192.0.2.40:161）：v3 synthetic",
                    "elapsed_ms": 7}

        with mock.patch("netops.gui.inventory_dialog.probe_device",
                        side_effect=fake_probe) as probe_mock:
            self.assertTrue(dlg.test_connectivity())
            self.assertTrue(self._pump(lambda: dlg.last_probe_result is not None))
        probe_mock.assert_called_once()
        device = seen["device"]
        expected = {
            "protocol": "snmp", "snmp_version": "3", "snmp_timeout": 5.5,
            "snmp_retries": 3, "snmp_bulk_size": 4, "snmp_v3_user": "alice",
            "snmp_v3_auth_protocol": "sha256", "snmp_v3_auth_password": "authpass-123",
            "snmp_v3_priv_protocol": "aes128", "snmp_v3_priv_password": "privpass-456",
            "snmp_v3_context": "ctx-new",
        }
        for key, value in expected.items():
            self.assertEqual(device.get(key), value, key)
        self.assertIsInstance(device["snmp_timeout"], float)
        self.assertIsInstance(device["snmp_retries"], int)
        self.assertIsInstance(device["snmp_bulk_size"], int)
        self.assertNotIn("snmp_community", device)
        self.assertIs(seen["cfg"], self.app.cfg)
        text = str(dlg.lbl_result.cget("text"))
        self.assertIn("成功", text)
        self.assertIn("SNMP", text)
        self.assertIn("v3 synthetic", text)
        self.assertEqual(dlg.devices[0]["snmp_timeout"], 5.5)
        self.assertEqual(dlg.devices[0]["snmp_v3_context"], "ctx-new")

    def test_legacy_snmpv3_protocol_and_v3_aliases_are_backfilled(self):
        legacy = {
            "name": "LEGACY", "vendor": "generic", "host": "192.0.2.80",
            "protocol": "snmpv3", "user": "bob",
            "snmp_v3_user": "bob", "snmp_v3_auth_protocol": "hmac-sha256",
            "snmp_v3_auth_password": "pw", "snmp_v3_priv_protocol": "aes",
            "snmp_v3_priv_password": "pw2", "snmp_timeout": 2,
            "snmp_retries": "1", "snmp_bulk_size": 16,
        }
        inv = self._write_inventory([legacy])
        dlg = self._open_dialog()
        self.assertEqual(dlg.var_protocol.get(), "snmp")
        self.assertEqual(dlg.var_snmp_version.get(), "3")
        self.assertEqual(dlg.snmp_section.winfo_manager(), "grid")
        self.assertEqual(str(dlg.entry_snmp_v3_user.cget("state")), "normal")
        self.assertEqual(dlg.var_snmp_v3_user.get(), "bob")
        self.assertEqual(dlg.var_snmp_v3_auth_protocol.get(), "sha256")
        self.assertEqual(dlg.var_snmp_v3_priv_protocol.get(), "aes")
        self.assertEqual(dlg.var_snmp_timeout.get(), "2")
        self.assertEqual(dlg.var_snmp_retries.get(), "1")
        self.assertEqual(dlg.var_snmp_bulk_size.get(), "16")
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo") as showinfo:
            self.assertTrue(dlg.save())
            showinfo.assert_not_called()
        dev = json.loads(inv.read_text(encoding="utf-8"))["devices"][0]
        self.assertEqual(dev["protocol"], "snmp")
        self.assertEqual(dev["snmp_version"], "3")
        self.assertEqual(dev["user"], "bob")
        self.assertEqual(dev["snmp_v3_user"], "bob")
        self.assertEqual(dev["snmp_v3_auth_protocol"], "sha256")
        self.assertEqual(dev["snmp_v3_priv_protocol"], "aes")
        self.assertEqual(dev["snmp_timeout"], 2.0)
        self.assertEqual(dev["snmp_retries"], 1)
        self.assertEqual(dev["snmp_bulk_size"], 16)

    # ---------------- page integration ----------------
    def test_device_page_button_opens_dialog_and_close_reopens(self):
        self._write_inventory([SSH_DEVICE])
        self.app.show_page("device")
        self.root.update()
        buttons = self._find_buttons(self.app._pages["device"], "设备清单…")
        self.assertEqual(len(buttons), 1, "device page should expose the 设备清单… button")
        # the existing online-collection controls remain present
        self.assertTrue(self._find_buttons(self.app._pages["device"], "在线采集全部设备"))
        with mock.patch("netops.gui.inventory_dialog.messagebox.showinfo"):
            buttons[0].invoke()
            self.root.update()
            dlg = getattr(self.app, "_inventory_dialog", None)
            self.assertIsInstance(dlg, InventoryDialog)
            self._dialogs.append(dlg)
            self.assertTrue(dlg.winfo_exists())
            self.assertEqual(len(dlg.devices), 1)
            self.assertIs(self.app._open_inventory_dialog(), dlg)
            self.assertEqual(
                len([w for w in self.root.winfo_children() if w.winfo_class() == "Toplevel"]), 1)
            dlg.close()
            self.root.update()
            self.assertIsNone(getattr(self.app, "_inventory_dialog", None))
            dlg2 = self.app._open_inventory_dialog()
            self._dialogs.append(dlg2)
            self.assertIsInstance(dlg2, InventoryDialog)
            self.assertIsNot(dlg2, dlg)
            self.assertTrue(dlg2.winfo_exists())


if __name__ == "__main__":
    unittest.main()
