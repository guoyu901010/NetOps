"""Optional Windows system-tray icon for NetOps (pywin32, imported lazily).

Nothing here runs at import time: ``win32gui/win32con/win32api`` are only
imported when :func:`tray_supported` or :meth:`TrayIcon.start` is called, so
the module imports fine without pywin32 and headless tests never create a real
tray icon.  Every Win32 call is wrapped in try/except; failures are recorded in
:attr:`TrayIcon.last_error` and never propagate into the Tk main loop.

Threading model: :meth:`TrayIcon.start` spins a daemon thread that owns a hidden
window and a message pump.  The menu / double-click handlers invoke the
``on_show`` / ``on_exit`` callbacks **on that tray thread**; the callbacks
passed by :mod:`netops.gui.app` are thread-safe (they enqueue work that the Tk
main thread drains via ``root.after``).
"""
from __future__ import annotations

import os
import sys
import threading

DEFAULT_TOOLTIP = "NetOps 网络诊断助手"
CMD_SHOW = 100
CMD_EXIT = 101
WM_TRAY_OFFSET = 20


def _load_win32():
    """Lazily import pywin32's tray modules; raises ImportError off Windows."""
    if sys.platform != "win32":
        raise ImportError("系统托盘仅支持 Windows")
    import win32api
    import win32con
    import win32gui
    return win32gui, win32con, win32api


def tray_supported() -> bool:
    """Return True only on Windows when win32gui/win32con/win32api import cleanly."""
    try:
        _load_win32()
        return True
    except Exception:
        return False


class TrayIcon:
    """Windows notification-area icon driven by a daemon message-loop thread.

    Parameters
    ----------
    on_show, on_exit:
        Callables invoked on the tray thread when the user chooses
        "打开主界面" / double-clicks the icon, or chooses "退出 NetOps".
    callbacks:
        Optional dict or object carrying ``on_show`` / ``on_exit`` instead of
        the keyword arguments.
    tooltip:
        Tray hover text (truncated to the Win32 limit of 127 chars).
    icon_path:
        Path to a `.ico` file; falls back to the stock application icon.
    """

    def __init__(self, on_show=None, on_exit=None, *, callbacks=None,
                 tooltip: str = DEFAULT_TOOLTIP, icon_path=None):
        if callbacks is not None:
            if isinstance(callbacks, dict):
                on_show = callbacks.get("on_show", callbacks.get("show", on_show))
                on_exit = callbacks.get("on_exit", callbacks.get("exit", on_exit))
            else:
                on_show = getattr(callbacks, "on_show", on_show)
                on_exit = getattr(callbacks, "on_exit", on_exit)
        self._on_show = on_show
        self._on_exit = on_exit
        self._tooltip = str(tooltip or DEFAULT_TOOLTIP)[:127]
        self._icon_path = str(icon_path) if icon_path else None

        self._thread: threading.Thread | None = None
        self._modules = None            # (win32gui, win32con, win32api)
        self._hwnd = None
        self._hicon = None
        self._class_atom = None
        self._class_name: str | None = None
        self._wm_tray: int | None = None
        self._wm_taskbar_created: int | None = None
        self._running = False
        self._icon_visible = False
        self._stop_requested = False
        self._error: str | None = None
        self._ready = threading.Event()
        self._state_lock = threading.Lock()
        self._nid_lock = threading.Lock()

    # ---------------- introspection ----------------
    @property
    def active(self) -> bool:
        """True while the message-loop thread is running and the icon was added."""
        thread = self._thread
        return bool(self._running and self._hwnd and thread is not None and thread.is_alive())

    def is_running(self) -> bool:
        return self.active

    @property
    def last_error(self) -> str | None:
        return self._error

    @property
    def tooltip(self) -> str:
        return self._tooltip

    @property
    def icon_path(self) -> str | None:
        return self._icon_path

    # ---------------- lifecycle ----------------
    def start(self) -> bool:
        """Create the tray icon on a daemon thread. Returns True when ready."""
        with self._state_lock:
            thread = self._thread
            if thread is not None and thread.is_alive():
                if self._running and self._hwnd:
                    return True
                self._ready.wait(timeout=4.0)
                return bool(self._running and self._hwnd)
            try:
                mods = _load_win32()
            except Exception as exc:  # noqa: BLE001
                self._error = f"{type(exc).__name__}: {exc}"
                return False
            self._modules = mods
            self._error = None
            self._stop_requested = False
            self._ready.clear()
            self._running = False
            self._icon_visible = False
            thread = threading.Thread(target=self._thread_main, name="NetOpsTray", daemon=True)
            self._thread = thread
            thread.start()
        ready = self._ready.wait(timeout=4.0)
        return bool(ready and self._running and self._hwnd)

    def stop(self) -> None:
        """Remove the tray icon and stop the message loop. Idempotent/thread-safe."""
        self._stop_requested = True
        with self._state_lock:
            thread = self._thread
            hwnd = self._hwnd
            mods = self._modules
        if hwnd and mods is not None:
            try:
                mods[0].PostMessage(hwnd, mods[1].WM_CLOSE, 0, 0)
            except Exception:
                pass
        # Ask the shell to remove the icon right away as well (idempotent).
        self._remove_icon()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            try:
                thread.join(timeout=2.0)
            except Exception:
                pass
        with self._state_lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None
                self._running = False

    def notify(self, title: str, text: str) -> bool:
        """Best-effort balloon notification; returns False when unavailable."""
        mods = self._modules
        hwnd = self._hwnd
        if mods is None or not hwnd or not self._running:
            return False
        win32gui = mods[0]
        try:
            # pywin32 NOTIFYICONDATA tuple:
            # (hWnd, uID, uFlags, uCallbackMessage, hIcon, Tip, Info,
            #  uTimeout, InfoTitle, dwInfoFlags)
            nid = (hwnd, 0, win32gui.NIF_INFO, self._wm_tray or 0, self._hicon or 0,
                   self._tooltip, str(text)[:255], 5000, str(title)[:63],
                   getattr(win32gui, "NIIF_INFO", 1))
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, nid)
            return True
        except Exception as exc:  # noqa: BLE001
            self._error = f"notify: {type(exc).__name__}: {exc}"
            return False

    # ---------------- internal helpers ----------------
    def _fire(self, kind: str) -> None:
        cb = self._on_show if kind == "show" else self._on_exit
        if cb is None:
            if kind == "exit":
                self._post_close()
            return
        try:
            cb()
        except Exception as exc:  # noqa: BLE001
            self._error = f"callback({kind}): {type(exc).__name__}: {exc}"

    def _post_close(self) -> None:
        mods = self._modules
        hwnd = self._hwnd
        if mods is None or not hwnd:
            return
        try:
            mods[0].PostMessage(hwnd, mods[1].WM_CLOSE, 0, 0)
        except Exception:
            pass

    def _load_icon(self, win32gui, win32con, hinst):
        hicon = None
        if self._icon_path:
            try:
                if os.path.isfile(self._icon_path):
                    hicon = win32gui.LoadImage(
                        hinst, self._icon_path, win32con.IMAGE_ICON, 0, 0,
                        win32con.LR_LOADFROMFILE | win32con.LR_DEFAULTSIZE | win32con.LR_SHARED)
            except Exception:
                hicon = None
        if not hicon:
            try:
                hicon = win32gui.LoadIcon(0, win32con.IDI_APPLICATION)
            except Exception:
                hicon = None
        return hicon

    def _add_icon(self) -> bool:
        mods = self._modules
        with self._nid_lock:
            if self._icon_visible:
                return True
            if mods is None or not self._hwnd:
                return False
            win32gui = mods[0]
            nid = (self._hwnd, 0,
                   win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
                   self._wm_tray, self._hicon or 0, self._tooltip)
            try:
                ret = win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, nid)
            except Exception as exc:  # noqa: BLE001
                self._error = f"Shell_NotifyIcon(NIM_ADD): {type(exc).__name__}: {exc}"
                return False
            # pywin32 returns None on success (and raises on failure), but be tolerant.
            if ret is False or ret == 0:
                self._error = "Shell_NotifyIcon(NIM_ADD) 返回失败"
                return False
            self._icon_visible = True
            return True

    def _remove_icon(self) -> None:
        mods = self._modules
        if mods is None:
            return
        with self._nid_lock:
            if not self._icon_visible:
                return
            self._icon_visible = False
            hwnd = self._hwnd
            if not hwnd:
                return
            try:
                mods[0].Shell_NotifyIcon(mods[0].NIM_DELETE, (hwnd, 0))
            except Exception:
                pass

    def _show_menu(self, hwnd) -> None:
        mods = self._modules
        if mods is None:
            return
        win32gui, win32con, win32api = mods
        menu = None
        try:
            menu = win32gui.CreatePopupMenu()
            win32gui.AppendMenu(menu, win32con.MF_STRING, CMD_SHOW, "打开主界面")
            win32gui.AppendMenu(menu, win32con.MF_STRING, CMD_EXIT, "退出 NetOps")
            try:
                win32gui.SetMenuDefaultItem(menu, CMD_SHOW, 0)
            except Exception:
                pass
            try:
                pos = win32api.GetCursorPos()
            except Exception:
                pos = win32gui.GetCursorPos()
            try:
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                pass
            flags = win32con.TPM_LEFTALIGN | win32con.TPM_RIGHTBUTTON | win32con.TPM_RETURNCMD | win32con.TPM_NONOTIFY
            cmd = win32gui.TrackPopupMenu(menu, flags, pos[0], pos[1], 0, hwnd, None)
            try:
                win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)
            except Exception:
                pass
            if cmd == CMD_SHOW:
                self._fire("show")
            elif cmd == CMD_EXIT:
                self._fire("exit")
        except Exception as exc:  # noqa: BLE001
            self._error = f"tray menu: {type(exc).__name__}: {exc}"
        finally:
            if menu is not None:
                try:
                    win32gui.DestroyMenu(menu)
                except Exception:
                    pass

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        mods = self._modules
        if mods is None:
            return 0
        win32gui, win32con, _win32api = mods
        try:
            if msg == win32con.WM_DESTROY:
                self._running = False
                self._remove_icon()
                try:
                    win32gui.PostQuitMessage(0)
                except Exception:
                    pass
                return 0
            if msg == win32con.WM_CLOSE:
                try:
                    win32gui.DestroyWindow(hwnd)
                except Exception:
                    try:
                        win32gui.PostQuitMessage(0)
                    except Exception:
                        pass
                return 0
            if self._wm_taskbar_created and msg == self._wm_taskbar_created:
                # Explorer restarted: the old icon is gone, add it again.
                self._icon_visible = False
                self._add_icon()
                return 0
            if msg == self._wm_tray:
                if lparam == win32con.WM_LBUTTONDBLCLK:
                    self._fire("show")
                    return 0
                if lparam in (win32con.WM_RBUTTONUP, win32con.WM_CONTEXTMENU):
                    self._show_menu(hwnd)
                    return 0
                return 0
            if msg == win32con.WM_COMMAND:
                cmd = int(wparam) & 0xFFFF
                if cmd == CMD_SHOW:
                    self._fire("show")
                    return 0
                if cmd == CMD_EXIT:
                    self._fire("exit")
                    return 0
                return 0
        except Exception as exc:  # noqa: BLE001
            self._error = f"WndProc: {type(exc).__name__}: {exc}"
            return 0
        try:
            return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)
        except Exception:
            return 0

    def _thread_main(self) -> None:
        mods = self._modules
        win32gui, win32con, win32api = mods
        hinst = None
        try:
            self._wm_tray = win32con.WM_USER + WM_TRAY_OFFSET
            try:
                self._wm_taskbar_created = win32gui.RegisterWindowMessage("TaskbarCreated")
            except Exception:
                self._wm_taskbar_created = None
            wc = win32gui.WNDCLASS()
            hinst = wc.hInstance = win32api.GetModuleHandle(None)
            self._class_name = f"NetOpsTrayIcon_{os.getpid()}_{id(self)}"
            wc.lpszClassName = self._class_name
            wc.lpfnWndProc = self._wnd_proc
            try:
                wc.style = win32con.CS_VREDRAW | win32con.CS_HREDRAW
                wc.hCursor = win32api.LoadCursor(0, win32con.IDC_ARROW)
                wc.hbrBackground = win32con.COLOR_WINDOW
            except Exception:
                pass
            try:
                self._class_atom = win32gui.RegisterClass(wc)
            except Exception:
                # Class may survive a previous run in this process; reuse by name.
                self._class_atom = self._class_name
            style = win32con.WS_OVERLAPPED | win32con.WS_SYSMENU
            self._hwnd = win32gui.CreateWindow(self._class_atom, "NetOps Tray", style,
                                               0, 0, 0, 0, 0, 0, hinst, None)
            if not self._hwnd:
                raise RuntimeError("CreateWindow 失败")
            if self._stop_requested:
                raise RuntimeError("已取消启动")
            self._hicon = self._load_icon(win32gui, win32con, hinst)
            if not self._add_icon():
                raise RuntimeError(self._error or "无法添加托盘图标")
            self._running = True
            self._ready.set()
            win32gui.PumpMessages()
        except Exception as exc:  # noqa: BLE001
            if not self._error:
                self._error = f"{type(exc).__name__}: {exc}"
            self._running = False
            self._ready.set()
            try:
                if self._hwnd:
                    win32gui.DestroyWindow(self._hwnd)
            except Exception:
                pass
        finally:
            self._running = False
            self._remove_icon()
            try:
                if self._hwnd:
                    win32gui.DestroyWindow(self._hwnd)
            except Exception:
                pass
            try:
                if self._class_atom is not None and isinstance(self._class_atom, int):
                    win32gui.UnregisterClass(self._class_atom, hinst)
            except Exception:
                pass
            self._hwnd = None
            self._ready.set()
