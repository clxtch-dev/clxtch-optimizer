"""clxtch Optimizer — Copyright © 2026 clxtch. All rights reserved."""

import ctypes as ct
import subprocess
import sys
from ctypes import wintypes as wt
from pathlib import Path

import customtkinter as ctk

from optimizer.core import APP
from optimizer.ui import Optimizer
from optimizer.windows import CLOSE, KERNEL, SHELL, SYSTEM, api


def dialog(text):
    box = api(ct.WinDLL("user32"), "MessageBoxW", ct.c_int, wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.UINT)
    box(None, text, APP, 0x40)


def elevate():
    execute = api(SHELL, "ShellExecuteW", ct.c_void_p, wt.HWND, wt.LPCWSTR,
                  wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ct.c_int)
    args = ["--elevation-attempted"]
    if not getattr(sys, "frozen", False):
        args.insert(0, str(Path(__file__).resolve()))
    return (execute(None, "runas", sys.executable, subprocess.list2cmdline(args), str(SYSTEM), 1) or 0) > 32


def main():
    admin = bool(ct.windll.shell32.IsUserAnAdmin())
    if not admin and "--elevation-attempted" not in sys.argv:
        if elevate():
            return
        dialog("Administrator approval was unavailable. clxtch Optimizer will open in read-only mode.")
    mutex = None
    if admin:
        create_mutex = api(KERNEL, "CreateMutexW", wt.HANDLE, ct.c_void_p, wt.BOOL, wt.LPCWSTR)
        mutex = create_mutex(None, False, "Global\\clxtch.Optimizer.v1")
        if not mutex or ct.get_last_error() == 183:
            if mutex:
                CLOSE(mutex)
            dialog("Another administrator session is already running or Windows blocked the session lock.")
            return
    try:
        ctk.set_appearance_mode("dark")
        Optimizer(admin).mainloop()
    finally:
        if mutex:
            CLOSE(mutex)


if __name__ == "__main__":
    main()
