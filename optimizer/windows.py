"""Shared Windows API bindings and system commands."""

import ctypes as ct
import subprocess
from ctypes import wintypes as wt
from pathlib import Path

from .core import LOG

KERNEL = ct.WinDLL("kernel32", use_last_error=True)
SHELL = ct.WinDLL("shell32", use_last_error=True)
NTDLL = ct.WinDLL("ntdll")


def api(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


def windows_directory() -> Path:
    buffer = ct.create_unicode_buffer(32768)
    if not KERNEL.GetWindowsDirectoryW(buffer, len(buffer)):
        raise ct.WinError(ct.get_last_error())
    return Path(buffer.value)


def profile_directory(folder_id: int) -> Path:
    buffer = ct.create_unicode_buffer(260)
    get_folder = api(SHELL, "SHGetFolderPathW", ct.c_long, wt.HWND, ct.c_int,
                     wt.HANDLE, wt.DWORD, wt.LPWSTR)
    result = get_folder(None, folder_id, None, 0, buffer)
    if result:
        raise OSError(f"Windows could not resolve profile folder 0x{folder_id:x} ({result:#x})")
    return Path(buffer.value)


WINDOWS = windows_directory()
SYSTEM = WINDOWS / "System32"
LOCAL = profile_directory(0x001C)
ROAMING = profile_directory(0x001A)
NO_WINDOW = subprocess.CREATE_NO_WINDOW


def run_system(executable: str, *args: str, timeout: int = 35, encoding: str = "oem") -> str:
    result = subprocess.run(
        [str(SYSTEM / executable), *args], cwd=SYSTEM, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        creationflags=NO_WINDOW, encoding=encoding, errors="replace",
    )
    if result.returncode:
        detail = (result.stderr.strip() or result.stdout.strip())[:1200]
        raise RuntimeError(f"{Path(executable).name} exited with {result.returncode}: {detail}")
    return result.stdout.strip()


def powershell(script: str, timeout: int = 35) -> str:
    prefix = ("$ErrorActionPreference='Stop'; $env:PSModulePath=$PSHOME+'\\Modules'; "
              "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ")
    return run_system(r"WindowsPowerShell\v1.0\powershell.exe", "-NoProfile",
                      "-NonInteractive", "-Command", prefix + script,
                      timeout=timeout, encoding="utf-8")


CLOSE = api(KERNEL, "CloseHandle", wt.BOOL, wt.HANDLE)


def flush_dns() -> None:
    run_system("ipconfig.exe", "/flushdns")
    LOG.info("Flushed the Windows DNS resolver cache")


def flush_standby() -> None:
    adjust = api(NTDLL, "RtlAdjustPrivilege", ct.c_long, wt.ULONG, ct.c_ubyte,
                 ct.c_ubyte, ct.POINTER(ct.c_ubyte))
    set_info = api(NTDLL, "NtSetSystemInformation", ct.c_long, wt.ULONG, ct.c_void_p, wt.ULONG)
    previous = ct.c_ubyte()
    status = adjust(13, 1, 0, ct.byref(previous))  # SeProfileSingleProcessPrivilege
    if status:
        raise OSError(f"Could not enable standby-list privilege (0x{status & 0xffffffff:08X})")
    try:
        command = wt.ULONG(4)  # MemoryPurgeStandbyList
        status = set_info(80, ct.byref(command), ct.sizeof(command))  # SystemMemoryListInformation
        if status:
            raise OSError(f"Standby purge returned NTSTATUS 0x{status & 0xffffffff:08X}")
        LOG.info("Purged the Windows standby memory list")
    finally:
        restored = adjust(13, previous.value, 0, ct.byref(previous))
        if restored:
            LOG.error("Could not restore the previous token privilege state (0x%08X)",
                      restored & 0xffffffff)
