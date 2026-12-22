"""SETTINGS page mixin for the NetOps tkinter app (action table, probes, safety)."""
from __future__ import annotations

import json
import os
import shutil
import webbrowser

import tkinter as tk
from tkinter import messagebox

from .. import __version__
from ..config import PACKAGE_DIR, WORKSPACE, load_config
from . import presenters
from .widgets import (
    BG, BORDER, CARD, FG, FONT, FONT_H, FONT_MONO, MUTED,
    ScrollFrame, _btn, _incident_files, _text_editor,
)


class SettingsMixin:
    """Settings: onboarding entry, action-code table editor, probe targets, raw JSON."""

    # ============================================================
    # SETTINGS
    # ============================================================
    def _build_settings(self):
        page = self._new_page("settings", "设置", "配置动作码表、探测目标和定时体检。所有配置只保存在本机 netops 目录。")
        scroll = ScrollFrame(page)
        scroll.pack(fill="both", expand=True, padx=26, pady=(4, 16))
        self.settings_inner = scroll.inner
        self.settings_labels: list[tk.Label] = []

        # ---- first-run wizard / environment checks ----
        box0 = tk.Frame(self.settings_inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box0.pack(fill="x", pady=(0, 12))
        tk.Label(box0, text="首次使用向导 / 环境检查", font=FONT_H, bg=CARD, fg=FG, anchor="w",
                 padx=16, pady=10).pack(fill="x")
        self.lbl_env_summary = tk.Label(box0, text="环境检查中…", font=FONT, bg=CARD, fg=MUTED, anchor="w",
                                        justify="left", wraplength=900, padx=16, pady=4)
        self.lbl_env_summary.pack(fill="x")
        row0 = tk.Frame(box0, bg=CARD)
        row0.pack(fill="x", padx=16, pady=(4, 12))
        self.btn_settings_onboarding = _btn(row0, "重新打开首次使用向导", self._open_onboarding_from_settings, kind="info")
        self.btn_settings_onboarding.pack(side="left")
        self.btn_settings_exit = _btn(row0, "退出程序", self._exit_from_tray, kind="danger")
        self.btn_settings_exit.pack(side="left", padx=(8, 0))
        tk.Label(row0, text="首次启动会自动弹出向导；这里可随时重看功能说明、环境检查与 Npcap 安装指引。",
                 font=FONT, bg=CARD, fg=MUTED).pack(side="left", padx=(12, 0))

        # ---- software update (check + open release page only; never installs) ----
        box_up = tk.Frame(self.settings_inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box_up.pack(fill="x", pady=(0, 12))
        tk.Label(box_up, text="软件更新", font=FONT_H, bg=CARD, fg=FG, anchor="w", padx=16, pady=10).pack(fill="x")
        upd_row = tk.Frame(box_up, bg=CARD)
        upd_row.pack(fill="x", padx=16, pady=(0, 12))
        self.btn_check_update = _btn(upd_row, "检查更新…", self._check_update, kind="info")
        self.btn_check_update.pack(side="left")
        tk.Label(upd_row, text=(f"当前版本 {__version__}。检查 GitHub Releases 是否有新版本；"
                                 "可选择下载并运行安装程序（先 SHA-256 校验），不会静默自动更新。"),
                 font=FONT, bg=CARD, fg=MUTED).pack(side="left", padx=(12, 0))

        # ---- action code table (editable) ----
        box = tk.Frame(self.settings_inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", pady=(0, 12))
        head = tk.Frame(box, bg=CARD)
        head.pack(fill="x", padx=16, pady=(10, 0))
        tk.Label(head, text="动作码表", font=FONT_H, bg=CARD, fg=FG, anchor="w").pack(side="left")
        self.lbl_table_status = tk.Label(head, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w")
        self.lbl_table_status.pack(side="left", padx=14)
        tk.Label(box, text=f"路径：{self._table_path()}", font=FONT, bg=CARD, fg=MUTED, anchor="w",
                 padx=16, pady=2).pack(fill="x")
        tk.Label(box, text="诊断出故障时，程序会按“诊断类别”查表给出对应的动作码与回滚方式；未提供或格式非法时发现故障只会提示 ESCALATE（需要补充信息）。保存前会先校验 JSON 与结构，校验失败不会覆盖原文件；保存成功会把旧文件备份为 .bak。",
                 font=FONT, bg=CARD, fg=MUTED, anchor="w", justify="left", wraplength=900,
                 padx=16, pady=4).pack(fill="x")
        self.txt_table = _text_editor(box, height=16, font=FONT_MONO, wrap="none")
        btns = tk.Frame(box, bg=CARD)
        btns.pack(fill="x", padx=16, pady=10)
        _btn(btns, "保存并校验", self._save_action_table).pack(side="left")
        _btn(btns, "重新载入", self._load_table_editor, kind="ghost").pack(side="left", padx=8)
        _btn(btns, "刷新状态", self._refresh_settings_status, kind="ghost").pack(side="left")
        _btn(btns, "打开 netops 文件夹", self._open_netops_dir, kind="ghost").pack(side="left", padx=8)

        # ---- probe targets (editable) ----
        box2 = tk.Frame(self.settings_inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box2.pack(fill="x", pady=(0, 12))
        tk.Label(box2, text="探测目标", font=FONT_H, bg=CARD, fg=FG, anchor="w", padx=16, pady=10).pack(fill="x")
        tk.Label(box2, text="本机网络检查使用的 DNS 域名（每行一个，或用逗号分隔）：", font=FONT, bg=CARD, fg=FG,
                 anchor="w", padx=16).pack(fill="x")
        self.txt_probe_dns = _text_editor(box2, height=3, font=FONT_MONO, wrap="none")
        tk.Label(box2, text="TCP 探测目标（每行一个 host:port）：", font=FONT, bg=CARD, fg=FG,
                 anchor="w", padx=16).pack(fill="x")
        self.txt_probe_tcp = _text_editor(box2, height=3, font=FONT_MONO, wrap="none")
        tk.Label(box2, text="HTTPS 探测地址（每行一个完整 URL，如 https://www.baidu.com）：", font=FONT, bg=CARD,
                 fg=FG, anchor="w", padx=16).pack(fill="x")
        self.txt_probe_https = _text_editor(box2, height=3, font=FONT_MONO, wrap="none")
        btns2 = tk.Frame(box2, bg=CARD)
        btns2.pack(fill="x", padx=16, pady=10)
        _btn(btns2, "保存探测目标", self._save_probe_settings).pack(side="left")
        tk.Label(btns2, text=f"保存到：{self._config_path()}", font=FONT, bg=CARD, fg=MUTED).pack(side="left", padx=12)

        # ---- data & safety ----
        box3 = tk.Frame(self.settings_inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box3.pack(fill="x", pady=(0, 12))
        tk.Label(box3, text="数据与安全", font=FONT_H, bg=CARD, fg=FG, anchor="w", padx=16, pady=10).pack(fill="x")
        self.lbl_data_safety = tk.Label(box3, text="", font=FONT, bg=CARD, fg=FG, anchor="w",
                                        justify="left", wraplength=900, padx=16, pady=6)
        self.lbl_data_safety.pack(fill="x")
        tk.Label(box3, text="", bg=CARD).pack(pady=4)

        self._load_table_editor()
        self._load_probe_fields()

    def _check_update(self):
        """Check GitHub Releases; optionally download + verify + launch the Setup installer."""
        from ..update import check_update

        def work():
            return check_update()

        def done(info):
            if not isinstance(info, dict):
                return
            current = info.get("current")
            if not info.get("update_available"):
                messagebox.showinfo("检查更新", f"当前已是最新版本（{current}）。", parent=self.root)
                return
            rel = info.get("release") or {}
            url = str(rel.get("html_url") or "")
            answer = messagebox.askyesnocancel(
                "检查更新",
                f"发现新版本 {info.get('latest')}（当前 {current}）。\n\n"
                "是：下载并运行安装程序（会先用 SHA-256 校验）\n"
                "否：用浏览器打开 Release 下载页\n"
                "取消：暂不更新\n\n" + url,
                parent=self.root,
            )
            if answer is None:
                return
            if not answer:
                try:
                    if url:
                        webbrowser.open(url)
                except Exception:  # noqa: BLE001
                    pass
                return
            from ..update import launch_installer, prepare_installer

            def download():
                return prepare_installer(info)

            def ready(art):
                pid = launch_installer(art.get("path"))
                messagebox.showinfo(
                    "检查更新",
                    f"安装器已启动（PID {pid}）。\nSHA256: {art.get('sha256')}\n\n"
                    "请按安装器提示完成升级；完成后重新启动 NetOps。",
                    parent=self.root,
                )

            self._run_bg("下载更新", download, ready)

        self._run_bg("检查更新", work, done)

    def _load_table_editor(self):
        if not hasattr(self, "txt_table"):
            return
        path = self._table_path()
        text = ""
        try:
            if path.exists():
                text = path.read_text(encoding="utf-8")
        except Exception:
            text = ""
        if not text.strip():
            example = PACKAGE_DIR / "action_codes.example.json"
            try:
                if example.exists():
                    text = example.read_text(encoding="utf-8")
            except Exception:
                pass
        self.txt_table.configure(state="normal")
        self.txt_table.delete("1.0", "end")
        self.txt_table.insert("1.0", text)
        self.txt_table.edit_reset()
        try:
            self.txt_table.edit_modified(False)
        except Exception:
            pass

    def _save_action_table(self):
        from ..decide import table as table_mod
        text = self.txt_table.get("1.0", "end-1c")
        try:
            json.loads(text)
        except Exception as exc:  # noqa: BLE001
            self._msg_error("动作码表格式错误", f"JSON 解析失败：{exc}\n\n未保存，原文件保持不变。")
            return
        path = self._table_path()
        tmp = path.with_name(path.name + ".tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(text, encoding="utf-8")
            table, err = table_mod.load_table(tmp)
        except Exception as exc:  # noqa: BLE001
            self._msg_error("校验失败", f"{type(exc).__name__}: {exc}\n\n未保存，原文件保持不变。")
            return
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass
        if err or not table:
            self._msg_error("校验失败", f"{err or '动作码表结构非法'}\n\n未保存，原文件保持不变。")
            return
        bak = path.with_name(path.name + ".bak")
        try:
            if path.exists():
                shutil.copy2(path, bak)
            path.write_text(text, encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            self._msg_error("保存失败", f"{type(exc).__name__}: {exc}")
            return
        self._refresh_table_status()
        self.status_lbl.configure(text=f"动作码表已保存：{path}")
        backup_note = f"\n旧文件备份：{bak}" if bak.exists() else ""
        self._msg_info("已保存", f"动作码表已保存并通过校验（共 {len(table.get('codes', {}))} 个动作码）。{backup_note}")

    def _refresh_table_status(self):
        if not hasattr(self, "lbl_table_status"):
            return
        try:
            from ..decide import table as table_mod
            table, err = table_mod.load_table(self._table_path())
        except Exception as exc:  # noqa: BLE001
            table, err = None, f"{type(exc).__name__}: {exc}"
        if table:
            text = f"状态：已加载，共 {len(table.get('codes', {}))} 个动作码"
            color = "#3fb950"
        else:
            text = f"状态：未加载（{err or '文件不存在'}）"
            color = "#d29922"
        self.lbl_table_status.configure(text=text, fg=color)

    def _load_probe_fields(self):
        if not hasattr(self, "txt_probe_dns"):
            return
        dns, tcp, https = presenters.format_probe_settings(self.cfg.get("probe") or {})
        for widget, text in ((self.txt_probe_dns, dns), (self.txt_probe_tcp, tcp), (self.txt_probe_https, https)):
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.insert("1.0", text)

    def _save_probe_settings(self):
        vals, err = presenters.parse_probe_settings(
            self.txt_probe_dns.get("1.0", "end-1c"),
            self.txt_probe_tcp.get("1.0", "end-1c"),
            self.txt_probe_https.get("1.0", "end-1c"))
        if err:
            self._msg_error("探测目标格式错误", f"{err}\n\n未保存，原配置保持不变。")
            return
        probe = self.cfg.setdefault("probe", {})
        probe["dns_domains"] = vals["dns_domains"]
        probe["tcp_targets"] = vals["tcp_targets"]
        probe["https_urls"] = vals["https_urls"]
        if not self._write_cfg():
            self._msg_error("保存失败", f"无法写入 {self._config_path()}：{self._cfg_write_error}")
            return
        try:
            self.cfg = load_config(self._config_path())
        except Exception:
            pass
        self._load_probe_fields()
        self._refresh_data_safety()
        self.status_lbl.configure(text=f"探测目标已保存：{self._config_path()}")
        self._msg_info("已保存", f"探测目标已保存到：\n{self._config_path()}")

    def _refresh_data_safety(self):
        if not hasattr(self, "lbl_data_safety"):
            return
        logs = self._logs_dir()
        inc_dir = logs / "incidents"
        try:
            n_inc = len(_incident_files(inc_dir))
        except Exception:
            n_inc = 0
        text = (
            "· 本程序全程只读：只采集信息、分析、给建议，不会自动修改网卡、DNS、代理或交换机配置。\n"
            "· 任何建议动作都必须由你本人确认后另行执行；程序标注 requires_approval = 是。\n"
            f"· 历史记录保存在：{inc_dir}（当前 {n_inc} 条）\n"
            f"· 抓包文件保存在：{logs / 'pcap'}\n"
            f"· 配置文件：{self._config_path()}\n"
            f"· 程序目录：{PACKAGE_DIR}"
        )
        self.lbl_data_safety.configure(text=text)

    def _refresh_settings_status(self):
        """Refresh status labels only (keeps unsaved editor content)."""
        self._refresh_table_status()
        self._refresh_data_safety()
        self._refresh_env_summary()

    def _refresh_settings(self):
        self._refresh_settings_status()
        self._load_probe_fields()

    def _open_netops_dir(self):
        try:
            target = WORKSPACE / "netops"
            os.startfile(str(target if target.exists() else PACKAGE_DIR))
        except Exception as exc:
            messagebox.showerror("无法打开", str(exc), parent=self.root)

    # ============================================================
    # raw json popup
    # ============================================================
    def _show_raw(self, key: str):
        data = self._raw_json.get(key)
        if data is None:
            messagebox.showinfo("提示", "还没有数据，请先执行一次检查。", parent=self.root)
            return
        win = tk.Toplevel(self.root)
        win.title("原始数据（JSON）")
        win.geometry("900x640")
        win.configure(bg=BG)
        txt = tk.Text(win, bg=CARD, fg=FG, font=FONT_MONO, bd=0, wrap="none", padx=12, pady=10)
        txt.pack(fill="both", expand=True, padx=12, pady=12)
        txt.insert("1.0", json.dumps(data, ensure_ascii=False, indent=2))
        txt.configure(state="disabled")
