"""First-run onboarding wizard + delivery helpers safe for GUI use.

The heavy lifting (Npcap detection, environment checks, download link) lives in
``netops.delivery``, which is imported lazily on every call so the GUI never
fails to start when that module is missing or broken.  The fallbacks here are
deliberately small and read-only (one tiny write-probe in the logs directory).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import tkinter as tk

from ..config import PACKAGE_DIR, WORKSPACE
from .app import (
    ACCENT,  # noqa: F401  (legacy re-export)
    BG,
    BORDER,
    CARD,
    FG,
    FONT,
    FONT_B,
    FONT_H,
    FONT_T,
    INFO,  # noqa: F401
    MUTED,
    PANEL,
    SOFT,  # noqa: F401
    ScrollFrame,
    _btn,
)

NPCAP_URL = "https://npcap.com/#download"
NPCAP_NOTE = "Npcap 未随本程序分发（再分发需 Nmap Software LLC 的 OEM 许可）；本程序只做检测与官方下载引导。"
WIZARD_TITLE = "NetOps 首次使用向导"
WELCOME_TITLE = "欢迎使用 NetOps 网络诊断助手"

STATUS_MARKERS = {"ok": "[ok]", "warn": "[warn]", "info": "[info]"}
STATUS_COLORS = {"ok": "#3fb950", "warn": "#d29922", "info": "#58a6ff"}

BULLETS = (
    "· 一键体检：检查本机网卡、网关、DNS、系统代理与连通性，给出诊断结论、判断依据与处理建议。",
    "· 交换机 / 路由器配置分析：离线解析配置，或在线只读采集（SSH / SNMP），支持批量与规划基线对比、合规检查。",
    "· 抓包深挖：实时抓包或分析 pcap / pcapng，查看 DNS、TCP、TLS、ICMP / ARP 异常与耗时指标。",
    "· 只读安全：默认全程只读采集与分析；不会向设备下发配置命令，历史记录与报告保存在本机 netops/logs。",
)


# --------------------------------------------------------------------------
# delivery bridge (lazy import + tolerant fallbacks)
# --------------------------------------------------------------------------

def _delivery():
    """Return the ``netops.delivery`` module, or None when unavailable."""
    try:
        from .. import delivery as _d
        return _d
    except Exception:
        return None


def safe_detect_npcap() -> dict:
    """Detect Npcap via ``delivery.detect_npcap``; never raises."""
    mod = _delivery()
    if mod is not None:
        try:
            info = mod.detect_npcap()
            if isinstance(info, dict):
                return info
        except Exception:
            pass
    return {
        "installed": False,
        "paths": [],
        "packet_dll": False,
        "version": None,
        "source": "none",
        "download_url": NPCAP_URL,
        "license_note": "Npcap 未随包附带（再分发需 OEM 许可）",
        "message": "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响",
    }


def _fallback_checks(cfg) -> list[dict]:
    cfg = cfg if isinstance(cfg, dict) else {}
    paths = cfg.get("paths") if isinstance(cfg.get("paths"), dict) else {}
    logs_raw = paths.get("logs_dir") or "netops/logs"
    try:
        from ..config import resolve_path
        logs_path = resolve_path(logs_raw)
    except Exception:
        logs_path = WORKSPACE / "netops" / "logs"

    info = safe_detect_npcap()
    installed = bool(info.get("installed"))
    checks: list[dict] = [
        {"id": "runtime", "label": "运行方式", "status": "info",
         "detail": f"源码 Python {sys.version.split()[0]}"},
        {"id": "npcap", "label": "Npcap 驱动", "status": "ok" if installed else "warn",
         "detail": str(info.get("message") or ("已安装 Npcap" if installed else
                                               "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响"))},
    ]
    try:
        logs_path.mkdir(parents=True, exist_ok=True)
        probe = logs_path / ".netops-write-test"
        probe.write_text("ok", encoding="utf-8")
        try:
            probe.unlink()
        except Exception:
            pass
        checks.append({"id": "logs", "label": "日志目录", "status": "ok",
                       "detail": f"日志目录可写：{logs_path}"})
    except Exception as exc:  # noqa: BLE001
        checks.append({"id": "logs", "label": "日志目录", "status": "warn",
                       "detail": f"日志目录不可写：{logs_path}（{type(exc).__name__}: {exc}）"})
    config_path = WORKSPACE / "netops" / "config.json"
    try:
        has_cfg = config_path.exists()
    except Exception:
        has_cfg = False
    checks.append({"id": "config", "label": "配置文件", "status": "info",
                   "detail": f"已保存配置：{config_path}" if has_cfg else "尚未生成配置（将使用默认值）"})
    return checks


def safe_delivery_checks(cfg) -> list[dict]:
    """Environment checks via ``delivery.delivery_checks``; never raises."""
    mod = _delivery()
    if mod is not None:
        try:
            checks = mod.delivery_checks(cfg)
            if isinstance(checks, list) and checks:
                out = [c for c in checks if isinstance(c, dict)]
                if out:
                    return out
        except Exception:
            pass
    try:
        return _fallback_checks(cfg)
    except Exception:
        return []


def _fallback_guidance(info) -> str:
    info = info if isinstance(info, dict) else safe_detect_npcap()
    installed = bool(info.get("installed"))
    status = ("已检测到 Npcap，可进行实时抓包。" if installed else
              "未检测到 Npcap：实时抓包不可用；离线 pcap 分析、SSH/SNMP 采集、配置分析与一键体检等其余功能不受影响。")
    return "\n".join([
        "Npcap 抓包驱动安装指引",
        "",
        f"当前状态：{status}",
        "",
        "安装步骤：",
        f"1. 打开官方下载页：{NPCAP_URL}",
        "2. 运行下载的安装程序，按提示完成安装（安装 Npcap 通常需要管理员权限；勾选 WinPcap API 兼容模式可兼容旧工具）。",
        "3. 安装完成后重新打开 NetOps，或在抓包页点击「刷新网卡」/「重新检测」。",
        "",
        "许可说明：" + NPCAP_NOTE,
    ])


def safe_npcap_guidance(info=None) -> str:
    """Chinese multi-line Npcap guidance via ``delivery.npcap_guidance``."""
    if info is None:
        info = safe_detect_npcap()
    mod = _delivery()
    if mod is not None:
        try:
            text = mod.npcap_guidance(info)
            if isinstance(text, str) and text.strip():
                return text
        except Exception:
            pass
    return _fallback_guidance(info)


def safe_open_npcap_download() -> bool:
    """Open the official Npcap download page; never raises."""
    mod = _delivery()
    if mod is not None:
        try:
            return bool(mod.open_npcap_download())
        except Exception:
            pass
    try:
        import webbrowser
        return bool(webbrowser.open(NPCAP_URL))
    except Exception:
        return False


def npcap_status_text(info) -> str:
    info = info if isinstance(info, dict) else {}
    installed = bool(info.get("installed"))
    msg = str(info.get("message") or "").strip()
    if not msg:
        msg = ("已安装 Npcap，可进行实时抓包" if installed else
               "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响")
    extras: list[str] = []
    ver = info.get("version")
    if installed and ver and str(ver) not in msg:
        extras.append(f"版本 {ver}")
    paths = info.get("paths")
    if installed and isinstance(paths, (list, tuple)) and paths:
        first = str(paths[0])
        if first and first not in msg:
            extras.append(first)
    tail = f"（{'；'.join(extras)}）" if extras else ""
    return f"Npcap 状态：{msg}{tail}"


def checks_summary_text(checks) -> str:
    counts = {"ok": 0, "warn": 0, "info": 0}
    for c in checks or []:
        if isinstance(c, dict):
            st = str(c.get("status") or "info").lower()
            counts[st if st in counts else "info"] += 1
    total = sum(counts.values())
    return f"共 {total} 项：[ok] {counts['ok']} · [warn] {counts['warn']} · [info] {counts['info']}"


def env_summary_text(checks) -> str:
    parts: list[str] = []
    for c in checks or []:
        if not isinstance(c, dict):
            continue
        label = str(c.get("label") or c.get("id") or "").strip()
        detail = str(c.get("detail") or "").strip()
        st = str(c.get("status") or "info").lower()
        marker = STATUS_MARKERS.get(st, "[info]")
        if not label and not detail:
            continue
        parts.append(f"{marker} {label}：{detail}" if detail else f"{marker} {label}")
    return "  ·  ".join(parts) if parts else "暂无环境检查结果"


def manual_path() -> Path | None:
    """Locate 使用说明.txt in the workspace / packaging directory."""
    candidates = [
        WORKSPACE / "使用说明.txt",
        WORKSPACE / "packaging" / "使用说明.txt",
        PACKAGE_DIR / "使用说明.txt",
        PACKAGE_DIR.parent / "使用说明.txt",
    ]
    for p in candidates:
        try:
            if p.is_file():
                return p
        except Exception:
            continue
    return None


# --------------------------------------------------------------------------
# wizard
# --------------------------------------------------------------------------

class OnboardingWizard(tk.Toplevel):
    """First-run wizard (non-modal by default so headless tests never block)."""

    def __init__(self, app, modal: bool = False):
        super().__init__(app.root)
        self.app = app
        self.modal = bool(modal)
        self._closed = False
        self.checks: list[dict] = []
        self.npcap_info: dict = {}
        self._check_labels: list[tk.Label] = []

        self.title(WIZARD_TITLE)
        self.configure(bg=BG)
        self.resizable(True, True)
        self.minsize(660, 520)
        self._place_window(780, 640)

        self._build_header()
        self._build_footer()
        self._build_body()

        try:
            self.protocol("WM_DELETE_WINDOW", lambda: self._finish(mark=False))
            self.bind("<Escape>", lambda _e: self._finish(mark=False))
        except Exception:
            pass

        self._refresh_checks()
        if self.modal:
            try:
                self.update_idletasks()
                self.transient(app.root)
                self.grab_set()
                self.focus_set()
            except Exception:
                pass

    # ---------------- layout ----------------
    def _place_window(self, width: int, height: int) -> None:
        try:
            root = self.app.root
            root.update_idletasks()
            rx = root.winfo_rootx()
            ry = root.winfo_rooty()
            rw = root.winfo_width()
            rh = root.winfo_height()
            x = rx + max(0, (rw - width) // 2)
            y = ry + max(0, (rh - height) // 2)
            self.geometry(f"{width}x{height}+{x}+{y}")
        except Exception:
            self.geometry(f"{width}x{height}")

    def _build_header(self) -> None:
        head = tk.Frame(self, bg=BG)
        head.pack(side="top", fill="x", padx=24, pady=(18, 8))
        tk.Label(head, text=WELCOME_TITLE, font=FONT_T, bg=BG, fg=FG, anchor="w").pack(anchor="w")
        tk.Label(head, text="首次使用向导 · 30 秒了解 NetOps 能做什么、需要什么环境，以及它的安全边界。",
                 font=FONT, bg=BG, fg=MUTED, anchor="w", justify="left", wraplength=720).pack(anchor="w", pady=(4, 0))

    def _build_footer(self) -> None:
        foot = tk.Frame(self, bg=PANEL)
        foot.pack(side="bottom", fill="x", padx=0, pady=0)
        inner = tk.Frame(foot, bg=PANEL)
        inner.pack(fill="x", padx=22, pady=12)
        self.btn_manual = _btn(inner, "查看使用说明", self._open_manual, kind="ghost")
        self.btn_manual.pack(side="left")
        self.btn_start = _btn(inner, "开始体检", self._start_checkup, kind="primary")
        self.btn_start.pack(side="right")
        self.btn_done = _btn(inner, "完成", self._finish, kind="info")
        self.btn_done.pack(side="right", padx=(0, 8))
        self.btn_skip = _btn(inner, "跳过", lambda: self._finish(mark=True, skipped=True), kind="ghost")
        self.btn_skip.pack(side="right", padx=(0, 8))

    def _build_body(self) -> None:
        scroll = ScrollFrame(self, bg=BG)
        scroll.pack(side="top", fill="both", expand=True, padx=22, pady=(0, 8))
        self.scroll = scroll
        inner = scroll.inner

        # 1) what NetOps does
        intro = tk.Frame(inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        intro.pack(fill="x", pady=(0, 10))
        tk.Label(intro, text="能做什么", font=FONT_H, bg=CARD, fg=FG, anchor="w").pack(fill="x", padx=16, pady=(12, 4))
        for line in BULLETS:
            tk.Label(intro, text=line, font=FONT, bg=CARD, fg=FG, anchor="w", justify="left",
                     wraplength=690).pack(fill="x", padx=16, pady=2)
        tk.Frame(intro, bg=CARD, height=8).pack()

        # 2) environment checklist
        env_card = tk.Frame(inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        env_card.pack(fill="x", pady=(0, 10))
        row = tk.Frame(env_card, bg=CARD)
        row.pack(fill="x", padx=16, pady=(12, 2))
        tk.Label(row, text="环境检查", font=FONT_H, bg=CARD, fg=FG, anchor="w").pack(side="left")
        self.lbl_checks_summary = tk.Label(row, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w")
        self.lbl_checks_summary.pack(side="left", padx=(10, 0))
        tk.Label(env_card, text="[ok] 正常 · [warn] 需注意（通常仍可继续使用）· [info] 提示；环境检查不会修改系统设置。",
                 font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED, anchor="w", justify="left").pack(fill="x", padx=16)
        self.checks_frame = tk.Frame(env_card, bg=CARD)
        self.checks_frame.pack(fill="x", padx=16, pady=(6, 12))

        # 3) Npcap card
        np_card = tk.Frame(inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        np_card.pack(fill="x", pady=(0, 10))
        tk.Label(np_card, text="Npcap 抓包驱动（实时抓包可选）", font=FONT_H, bg=CARD, fg=FG,
                 anchor="w").pack(fill="x", padx=16, pady=(12, 4))
        self.lbl_npcap = tk.Label(np_card, text="", font=FONT_B, bg=CARD, fg=FG, anchor="w",
                                  justify="left", wraplength=690)
        self.lbl_npcap.pack(fill="x", padx=16, pady=(0, 4))
        tk.Label(np_card, text=("说明：" + NPCAP_NOTE + " 未安装 Npcap 时，一键体检、配置分析、SSH/SNMP 采集和离线 pcap 分析仍可正常使用；"
                                            "安装完成后请回到抓包页点击「刷新网卡」，或点下方「重新检测」。"),
                 font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                 wraplength=690).pack(fill="x", padx=16)
        np_btns = tk.Frame(np_card, bg=CARD)
        np_btns.pack(fill="x", padx=16, pady=(8, 12))
        self.btn_npcap_download = _btn(np_btns, "打开 Npcap 下载页", self._open_npcap_download, kind="info")
        self.btn_npcap_download.pack(side="left")
        self.btn_recheck = _btn(np_btns, "重新检测", self._refresh_checks, kind="ghost")
        self.btn_recheck.pack(side="left", padx=(8, 0))
        self.lbl_npcap_hint = tk.Label(np_btns, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w")
        self.lbl_npcap_hint.pack(side="left", padx=(12, 0))

        # 4) safety
        safe_card = tk.Frame(inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        safe_card.pack(fill="x", pady=(0, 10))
        tk.Label(safe_card, text="安全边界", font=FONT_H, bg=CARD, fg=FG, anchor="w").pack(fill="x", padx=16, pady=(12, 4))
        tk.Label(safe_card, text=("· 全程只读，只有白名单本机动作（DNS修复 / 代理修复）在人工确认后才执行；不会向设备下发命令。\n"
                                  "· 设备侧只使用只读 show/display 命令；SNMP 只读；合规检查中的建议命令仅为文本，程序不会自动下发。\n"
                                  "· 所有采集与操作记录保存在本机 netops/logs，便于审计、复测与回滚。"),
                 font=FONT, bg=CARD, fg=FG, anchor="w", justify="left", wraplength=690).pack(fill="x", padx=16, pady=(0, 12))

    # ---------------- data / refresh ----------------
    def _refresh_checks(self):
        """Re-run Npcap detection + environment checks and rebuild colored rows."""
        try:
            info = safe_detect_npcap()
        except Exception:
            info = {}
        self.npcap_info = info if isinstance(info, dict) else {}
        try:
            checks = safe_delivery_checks(self.app.cfg)
        except Exception:
            checks = []
        self.checks = [c for c in (checks or []) if isinstance(c, dict)]

        # Npcap status label
        try:
            self.lbl_npcap.configure(
                text=npcap_status_text(self.npcap_info),
                fg=STATUS_COLORS["ok"] if self.npcap_info.get("installed") else STATUS_COLORS["warn"],
            )
        except Exception:
            pass
        try:
            self.lbl_checks_summary.configure(text=checks_summary_text(self.checks))
        except Exception:
            pass

        # rebuild checklist rows
        try:
            for child in list(self.checks_frame.winfo_children()):
                child.destroy()
        except Exception:
            pass
        self._check_labels = []
        if not self.checks:
            lbl = tk.Label(self.checks_frame, text="[info] 暂无环境检查结果", font=FONT, bg=CARD,
                           fg=STATUS_COLORS["info"], anchor="w", justify="left", wraplength=690)
            lbl.pack(fill="x", pady=1)
            self._check_labels.append(lbl)
        for c in self.checks:
            st = str(c.get("status") or "info").lower()
            marker = STATUS_MARKERS.get(st, "[info]")
            color = STATUS_COLORS.get(st, STATUS_COLORS["info"])
            label = str(c.get("label") or c.get("id") or "检查项")
            detail = str(c.get("detail") or "")
            text = f"{marker} {label}：{detail}" if detail else f"{marker} {label}"
            lbl = tk.Label(self.checks_frame, text=text, font=FONT, bg=CARD, fg=color, anchor="w",
                           justify="left", wraplength=690)
            lbl.pack(fill="x", pady=1)
            self._check_labels.append(lbl)
        try:
            self.update_idletasks()
        except Exception:
            pass
        return self.checks

    # ---------------- actions ----------------
    def _open_npcap_download(self):
        ok = False
        try:
            ok = bool(safe_open_npcap_download())
        except Exception:
            ok = False
        try:
            if ok:
                self.lbl_npcap_hint.configure(text=f"已请求打开默认浏览器：{NPCAP_URL}", fg=STATUS_COLORS["ok"])
            else:
                self.lbl_npcap_hint.configure(text=f"无法自动打开浏览器，请手动访问：{NPCAP_URL}", fg=STATUS_COLORS["warn"])
        except Exception:
            pass
        return ok

    def _open_manual(self):
        path = manual_path()
        if path is None:
            try:
                self.app._msg_info("使用说明", "未找到 使用说明.txt；请查看项目 packaging 目录或随包附带的使用说明。")
            except Exception:
                pass
            return None
        try:
            os.startfile(str(path))  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001
            try:
                self.app._msg_info("无法打开使用说明", f"请手动打开：{path}\n（{type(exc).__name__}: {exc}）")
            except Exception:
                pass
        return path

    def _start_checkup(self):
        self._finish(mark=True)
        try:
            self.app.show_page("home")
        except Exception:
            pass

    def _skip(self):
        self._finish(mark=True, skipped=True)

    def _finish(self, mark: bool = True, skipped: bool = False):
        if self._closed:
            return
        self._closed = True
        if mark:
            try:
                self.app.mark_onboarding_done()
            except Exception:
                pass
            try:
                text = ("已跳过首次使用向导 · 可随时在「设置」中重新打开" if skipped else
                        "首次使用向导已完成 · 可随时在「设置」中重新打开")
                self.app.status_lbl.configure(text=text)
            except Exception:
                pass
        try:
            if self.grab_current() is self:
                self.grab_release()
        except Exception:
            pass
        try:
            if getattr(self.app, "_onboarding_win", None) is self:
                self.app._onboarding_win = None
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass
