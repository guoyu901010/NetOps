"""GUI smoke test: build the window, run one home diagnosis, screenshot, close."""
from __future__ import annotations

import sys
import time

import tkinter as tk

from ..config import WORKSPACE
from .app import App


def run(out_png: str) -> int:
    from PIL import ImageGrab

    root = tk.Tk()
    app = App(root)
    root.geometry("1240x840+30+20")
    root.update()

    app.var_home_dev.set(True)
    app.var_home_dev_path.set(str(WORKSPACE / "device_running_config.txt"))
    app.start_diagnose()
    deadline = time.time() + 60
    while time.time() < deadline and (app._busy or not app._home_done):
        root.update()
        time.sleep(0.05)
    for _ in range(10):
        root.update()
        time.sleep(0.05)
    root.lift()
    root.attributes("-topmost", True)
    root.update()
    time.sleep(0.5)
    root.update()
    ImageGrab.grab().save(out_png)
    print("home_done", app._home_done, "page", "home")

    for page in ("endpoint", "device", "pcap", "history", "settings"):
        app.show_page(page)
        root.update()
        time.sleep(0.1)
        root.update()
    print("pages_ok")
    root.destroy()
    return 0 if app._home_done else 1


def _wait(root, app, timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline and app._busy:
        root.update()
        time.sleep(0.05)
    for _ in range(8):
        root.update()
        time.sleep(0.05)


def run_pages(out_png: str, pcap_path: str) -> int:
    from PIL import ImageGrab

    root = tk.Tk()
    app = App(root)
    root.geometry("1240x840+30+20")
    root.update()

    app.show_page("endpoint")
    root.update()
    app.run_endpoint_check()
    _wait(root, app)
    ep_rows = len(app.ep_tree.get_children())

    app.show_page("pcap")
    root.update()
    app.var_pcap_file.set(pcap_path)
    app.run_pcap_file()
    _wait(root, app)
    pcap_rows = len(getattr(app, "pcap_conv_items", []) or [])
    root.update()
    root.lift()
    root.attributes("-topmost", True)
    root.update()
    time.sleep(0.4)
    root.update()
    ImageGrab.grab().save(out_png)

    app.show_page("history")
    root.update()
    kids = app.hist_tree.get_children()
    if kids:
        app.hist_tree.selection_set(kids[0])
        root.update()
    app.show_page("settings")
    root.update()
    print("endpoint_rows", ep_rows, "pcap_rows", pcap_rows, "history_rows", len(kids))
    root.destroy()
    return 0 if ep_rows >= 4 else 1


def run_device(out_png: str, cfg_path: str) -> int:
    from PIL import ImageGrab

    root = tk.Tk()
    app = App(root)
    root.geometry("1240x840+30+20")
    root.update()
    app.show_page("device")
    root.update()
    app.var_dev_path.set(cfg_path)
    app.run_device_check()
    _wait(root, app)
    rows = len(app.dev_tree.get_children())
    root.lift()
    root.attributes("-topmost", True)
    root.update()
    time.sleep(0.4)
    root.update()
    ImageGrab.grab().save(out_png)
    print("device_rows", rows, "|", app.dev_summary.cget("text"))
    root.destroy()
    return 0 if rows >= 4 else 1


def run_capture_smoke(out_png: str, iface: str = "WLAN", duration: int = 3) -> int:
    from PIL import ImageGrab

    root = tk.Tk()
    app = App(root)
    app.silent_errors = True
    root.geometry("1240x840+30+20")
    root.update()
    app.show_page("pcap")
    root.update()
    app._refresh_ifaces()
    print("ifaces:", app.iface_box.cget("values"), "selected:", app.var_iface.get())
    app.var_iface.set(iface)
    app.var_duration.set(str(duration))
    app.var_bpf.set("")
    app.run_capture()
    _wait(root, app, timeout=60)
    err = getattr(app, "last_error", None)
    if err:
        print("CAPTURE_ERROR:", err[0])
        print(err[1][-1500:])
    print("pcap rows:", len(getattr(app, "pcap_conv_items", []) or []), "file:", app.var_pcap_file.get())
    root.update()
    root.lift()
    root.attributes("-topmost", True)
    root.update()
    time.sleep(0.4)
    root.update()
    ImageGrab.grab().save(out_png)
    root.destroy()
    return 0 if not err else 1


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--pages":
        raise SystemExit(run_pages(sys.argv[2], sys.argv[3]))
    if len(sys.argv) > 2 and sys.argv[1] == "--capture":
        raise SystemExit(run_capture_smoke(sys.argv[2]))
    if len(sys.argv) > 3 and sys.argv[1] == "--device":
        raise SystemExit(run_device(sys.argv[2], sys.argv[3]))
    out = sys.argv[1] if len(sys.argv) > 1 else "netops-gui-smoke.png"
    raise SystemExit(run(out))
