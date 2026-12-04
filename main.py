"""clxtch Optimizer — Copyright © 2026 clxtch. All rights reserved."""

import ctypes as ct
from ctypes import wintypes as wt
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
import json
import logging
import os
from pathlib import Path
from queue import Empty, Queue
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
import uuid
import winreg as reg

import customtkinter as ctk
import psutil


APP = "clxtch Optimizer"
VERSION = "0.0.1"
COPYRIGHT = "Copyright © 2026 clxtch. All rights reserved."
KERNEL = ct.WinDLL("kernel32", use_last_error=True)
SHELL = ct.WinDLL("shell32", use_last_error=True)
NTDLL = ct.WinDLL("ntdll")
LOG = logging.getLogger(APP)


def api(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


def windows_directory():
    buffer = ct.create_unicode_buffer(32768)
    if not KERNEL.GetWindowsDirectoryW(buffer, len(buffer)):
        raise ct.WinError(ct.get_last_error())
    return Path(buffer.value)


def profile_directory(folder_id):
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


def run_system(executable, *args, timeout=35, encoding="oem"):
    result = subprocess.run(
        [str(SYSTEM / executable), *args], cwd=SYSTEM, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        creationflags=NO_WINDOW, encoding=encoding, errors="replace",
    )
    if result.returncode:
        detail = (result.stderr.strip() or result.stdout.strip())[:1200]
        raise RuntimeError(f"{Path(executable).name} exited with {result.returncode}: {detail}")
    return result.stdout.strip()


def powershell(script, timeout=35):
    prefix = ("$ErrorActionPreference='Stop'; $env:PSModulePath=$PSHOME+'\\Modules'; "
              "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ")
    return run_system(r"WindowsPowerShell\v1.0\powershell.exe", "-NoProfile",
                      "-NonInteractive", "-Command", prefix + script,
                      timeout=timeout, encoding="utf-8")


def size_text(count):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if count < 1024 or unit == "TiB":
            return f"{count:,.0f} B" if unit == "B" else f"{count:,.2f} {unit}"
        count /= 1024


class FileInfo(ct.Structure):
    _fields_ = [
        ("attributes", wt.DWORD), ("creation", wt.FILETIME), ("access", wt.FILETIME),
        ("write", wt.FILETIME), ("volume", wt.DWORD), ("size_high", wt.DWORD),
        ("size_low", wt.DWORD), ("links", wt.DWORD), ("index_high", wt.DWORD),
        ("index_low", wt.DWORD),
    ]


class FileStandardInfo(ct.Structure):
    _fields_ = [("allocated", ct.c_longlong), ("length", ct.c_longlong),
                ("links", wt.DWORD), ("pending", ct.c_ubyte), ("directory", ct.c_ubyte)]


CREATE_FILE = api(KERNEL, "CreateFileW", wt.HANDLE, wt.LPCWSTR, wt.DWORD, wt.DWORD,
                  ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE)
CLOSE = api(KERNEL, "CloseHandle", wt.BOOL, wt.HANDLE)
GET_INFO = api(KERNEL, "GetFileInformationByHandle", wt.BOOL, wt.HANDLE, ct.POINTER(FileInfo))
GET_EXTENDED = api(KERNEL, "GetFileInformationByHandleEx", wt.BOOL, wt.HANDLE, ct.c_int,
                   ct.c_void_p, wt.DWORD)
SET_INFO = api(KERNEL, "SetFileInformationByHandle", wt.BOOL, wt.HANDLE, ct.c_int,
               ct.c_void_p, wt.DWORD)
BAD_HANDLE = ct.c_void_p(-1).value
REPARSE = stat.FILE_ATTRIBUTE_REPARSE_POINT
DIRECTORY = stat.FILE_ATTRIBUTE_DIRECTORY
READONLY = stat.FILE_ATTRIBUTE_READONLY
TEMP_AGE = 24 * 60 * 60


def extended_path(path):
    if (not path.is_absolute() or not re.fullmatch(r"[A-Za-z]:", path.drive)
            or any(part in (".", "..") or ":" in part for part in path.parts[1:])):
        raise ValueError(f"Expected a local absolute path: {path}")
    return "\\\\?\\" + str(path)


@contextmanager
def file_handle(path, directory=False):
    # Open the reparse point itself. Directory handles deny writes and renames
    # while the path is in use. File handles request DELETE with exclusive sharing.
    access = 0x81 if directory else 0x10080  # FILE_READ_ATTRIBUTES and FILE_LIST_DIRECTORY or DELETE
    flags = 0x02200000  # BACKUP_SEMANTICS | OPEN_REPARSE_POINT
    handle = CREATE_FILE(extended_path(path), access, 1 if directory else 0,
                         None, 3, flags, None)
    if handle == BAD_HANDLE:
        raise ct.WinError(ct.get_last_error())
    try:
        info = FileInfo()
        if not GET_INFO(handle, ct.byref(info)):
            raise ct.WinError(ct.get_last_error())
        if info.attributes & REPARSE or bool(info.attributes & DIRECTORY) != directory:
            raise ValueError("Reparse point or unexpected file type")
        yield handle, info
    finally:
        CLOSE(handle)


def lock_parents(path, stack):
    for parent in reversed(path.parents):
        stack.enter_context(file_handle(parent, directory=True))


def fingerprint(info):
    return (info.volume, info.index_high, info.index_low,
            info.creation.dwHighDateTime, info.creation.dwLowDateTime,
            info.write.dwHighDateTime, info.write.dwLowDateTime,
            info.size_high, info.size_low)


def allocated_size(handle, info):
    if info.attributes & READONLY or info.links != 1:
        raise ValueError("Read-only or multiply linked file")
    details = FileStandardInfo()
    if not GET_EXTENDED(handle, 1, ct.byref(details), ct.sizeof(details)):
        raise ct.WinError(ct.get_last_error())
    if details.links != 1 or details.pending:
        raise ValueError("File has additional links or deletion is pending")
    return details.allocated


class RecycleInfo(ct.Structure):
    # SHQUERYRBINFO is packed on 32-bit Windows.
    if ct.sizeof(ct.c_void_p) == 4:
        _pack_ = 1
    _fields_ = [("struct_size", wt.DWORD), ("size", ct.c_longlong), ("items", ct.c_longlong)]


QUERY_BIN = api(SHELL, "SHQueryRecycleBinW", ct.c_long, wt.LPCWSTR, ct.POINTER(RecycleInfo))
EMPTY_BIN = api(SHELL, "SHEmptyRecycleBinW", ct.c_long, wt.HWND, wt.LPCWSTR, wt.DWORD)


def recycle_bin():
    info = RecycleInfo()
    info.struct_size = ct.sizeof(info)
    result = QUERY_BIN(None, ct.byref(info))
    if result:
        raise OSError(f"Recycle Bin query returned HRESULT 0x{result & 0xffffffff:08X}")
    return info.items, info.size


CATEGORIES = {
    "temp": "Windows and current-user temp",
    "update": "Windows Update download cache",
    "prefetch": "Windows Prefetch",
    "browser": "Chrome, Edge, Brave and Firefox caches",
    "bin": "Recycle Bin across drives",
}


def cache_children(parent):
    try:
        with ExitStack() as stack:
            lock_parents(parent, stack)
            stack.enter_context(file_handle(parent, directory=True))
            with os.scandir(extended_path(parent)) as entries:
                return [parent / entry.name for entry in entries if entry.is_dir(follow_symlinks=False)]
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        LOG.warning("Could not enumerate %s — %s", parent, exc)
        return []


def browser_roots():
    for product in ("Google/Chrome", "Microsoft/Edge", "BraveSoftware/Brave-Browser"):
        for profile in cache_children(LOCAL / product / "User Data"):
            for cache in ("Cache", "Code Cache", "GPUCache", "Media Cache"):
                yield profile / cache
    for base in (LOCAL, ROAMING):
        for profile in cache_children(base / "Mozilla" / "Firefox" / "Profiles"):
            for cache in ("cache2", "startupCache"):
                yield profile / cache


def temp_roots():
    # A reconfigured TEMP is eligible only below the current user's Local AppData.
    # Never take a system-wide deletion root directly from an environment variable.
    standard = LOCAL / "Temp"
    yield standard
    yield WINDOWS / "Temp"
    configured = Path(os.environ.get("TEMP", str(standard)))
    if (configured != standard and configured != LOCAL and configured.is_relative_to(LOCAL)
            and configured.parent == LOCAL and configured.name.lower().startswith("temp")):
        yield configured
    elif configured != standard:
        LOG.warning("Custom TEMP outside the supported temp folders was skipped — %s", configured)


def update_idle():
    busy = []
    for name in ("wuauserv", "bits", "DoSvc"):
        try:
            if psutil.win_service_get(name).status() != "stopped":
                busy.append(name)
        except psutil.NoSuchProcess:
            continue
        except (OSError, psutil.Error) as exc:
            LOG.warning("Update cache skipped because %s status could not be verified — %s", name, exc)
            return False
    if busy:
        LOG.warning("Update cache skipped while services are active — %s", ", ".join(busy))
    return not busy


@dataclass(frozen=True)
class Candidate:
    category: str
    path: Path
    identity: tuple
    allocated: int


@dataclass
class Scan:
    categories: tuple
    files: list = field(default_factory=list)
    totals: dict = field(default_factory=dict)
    skipped: int = 0
    bin_items: int = 0
    bin_bytes: int = 0


def scan_directory(plan, category, path, cutoff):
    try:
        with file_handle(path, directory=True), os.scandir(extended_path(path)) as entries:
            for entry in entries:
                child = path / entry.name
                try:
                    metadata = entry.stat(follow_symlinks=False)
                    if metadata.st_file_attributes & REPARSE:
                        raise ValueError("Reparse point")
                    if stat.S_ISDIR(metadata.st_mode):
                        if category != "prefetch":
                            scan_directory(plan, category, child, cutoff)
                        continue
                    if category == "prefetch" and child.suffix.lower() != ".pf":
                        continue
                    if getattr(sys, "_MEIPASS", None) and child.is_relative_to(Path(sys._MEIPASS)):
                        continue
                    with file_handle(child) as (handle, info):
                        write_time = (info.write.dwHighDateTime << 32) | info.write.dwLowDateTime
                        modified = write_time / 10_000_000 - 11_644_473_600
                        if modified > cutoff:
                            continue
                        allocated = allocated_size(handle, info)
                        plan.files.append(Candidate(category, child, fingerprint(info), allocated))
                        plan.totals[category] += allocated
                except (OSError, ValueError) as exc:
                    plan.skipped += 1
                    LOG.warning("Scan skipped %s — %s", child, exc)
    except FileNotFoundError:
        return
    except (OSError, ValueError, RecursionError) as exc:
        plan.skipped += 1
        LOG.warning("Scan skipped %s — %s", path, exc)


def scan_cleanup(categories):
    plan = Scan(categories, totals=dict.fromkeys(categories, 0))
    for category in categories:
        LOG.info("Scanning %s", CATEGORIES[category])
        if category == "bin":
            try:
                plan.bin_items, plan.bin_bytes = recycle_bin()
            except OSError as exc:
                plan.skipped += 1
                LOG.warning("%s", exc)
            continue
        if category == "temp":
            roots, cutoff = temp_roots(), time.time() - TEMP_AGE
        elif category == "browser":
            roots, cutoff = browser_roots(), float("inf")
        elif category == "prefetch":
            roots, cutoff = (WINDOWS / "Prefetch",), float("inf")
        elif update_idle():
            roots, cutoff = (WINDOWS / "SoftwareDistribution" / "Download",), float("inf")
        else:
            plan.skipped += 1
            continue
        visited = set()
        for root in roots:
            if root in visited:
                continue
            visited.add(root)
            try:
                with ExitStack() as stack:
                    lock_parents(root, stack)
                    scan_directory(plan, category, root, cutoff)
            except FileNotFoundError:
                continue
            except (OSError, ValueError) as exc:
                plan.skipped += 1
                LOG.warning("Scan skipped %s — %s", root, exc)
    LOG.info("Scan found %s files, %s allocated (%s bytes), and %s Recycle Bin items",
             len(plan.files), size_text(sum(plan.totals.values())),
             sum(plan.totals.values()), plan.bin_items)
    return plan


def delete_candidate(candidate):
    with ExitStack() as stack:
        lock_parents(candidate.path, stack)
        with file_handle(candidate.path) as (handle, info):
            actual = allocated_size(handle, info)
            if fingerprint(info) != candidate.identity or actual != candidate.allocated:
                raise ValueError("Changed since scan")
            disposition = ct.c_ubyte(1)
            if not SET_INFO(handle, 4, ct.byref(disposition), ct.sizeof(disposition)):
                raise ct.WinError(ct.get_last_error())
        return actual


def clean_preview(plan):
    deleted = released = skipped = bin_removed = bin_bytes = 0
    update_blocked = False
    update_checked = 0.0
    for candidate in plan.files:
        if candidate.category == "update":
            if time.monotonic() >= update_checked:
                update_blocked = not update_idle()
                update_checked = time.monotonic() + 1
            if update_blocked:
                skipped += 1
                continue
        try:
            freed = delete_candidate(candidate)
            deleted += 1
            released += freed
            LOG.info("Deleted %s (%s allocated bytes)", candidate.path, freed)
        except (OSError, ValueError) as exc:
            skipped += 1
            LOG.warning("Clean skipped %s — %s", candidate.path, exc)
    if plan.bin_items:
        try:
            if recycle_bin() != (plan.bin_items, plan.bin_bytes):
                raise ValueError("Recycle Bin totals changed. Scan again before emptying.")
            result = EMPTY_BIN(None, None, 7)  # no confirmation, progress UI, or sound
            remaining, remaining_bytes = recycle_bin()
            bin_removed = max(0, plan.bin_items - remaining)
            bin_bytes = max(0, plan.bin_bytes - remaining_bytes)
            LOG.info("Recycle Bin removed %s items (%s reported bytes); %s remain",
                     bin_removed, bin_bytes, remaining)
            if result or remaining:
                raise OSError(f"Recycle Bin returned 0x{result & 0xffffffff:08X}; {remaining} items remain")
        except (OSError, ValueError) as exc:
            skipped += 1
            LOG.warning("%s", exc)
    summary = (f"Deleted {deleted:,} files · {size_text(released)} allocated space released · "
               f"{skipped:,} skipped")
    if plan.bin_items:
        summary += f" · Recycle Bin: {bin_removed:,} items / {size_text(bin_bytes)} reported"
    LOG.info("%s", summary)
    return summary


def flush_dns():
    run_system("ipconfig.exe", "/flushdns")
    LOG.info("Flushed the Windows DNS resolver cache")


def flush_standby():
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


def smart_boost():
    summary = clean_preview(scan_cleanup(("temp",)))
    for name, function in (("Standby list", flush_standby), ("DNS", flush_dns)):
        try:
            function()
            summary += f" · {name} flushed"
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            LOG.warning("%s flush failed — %s", name, exc)
            summary += f" · {name} flush failed"
    return summary


OPEN_PROCESS = api(KERNEL, "OpenProcess", wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
PROCESS_TIMES = api(KERNEL, "GetProcessTimes", wt.BOOL, wt.HANDLE,
                    *([ct.POINTER(wt.FILETIME)] * 4))
PROCESS_SESSION = api(KERNEL, "ProcessIdToSessionId", wt.BOOL, wt.DWORD, ct.POINTER(wt.DWORD))
PROCESS_CRITICAL = api(KERNEL, "IsProcessCritical", wt.BOOL, wt.HANDLE, ct.POINTER(wt.BOOL))
GET_PRIORITY = api(KERNEL, "GetPriorityClass", wt.DWORD, wt.HANDLE)
SET_PRIORITY = api(KERNEL, "SetPriorityClass", wt.BOOL, wt.HANDLE, wt.DWORD)
EMPTY_WORKING_SET = api(KERNEL, "K32EmptyWorkingSet", wt.BOOL, wt.HANDLE)
PROCESS_MEMORY = api(KERNEL, "K32GetProcessMemoryInfo", wt.BOOL, wt.HANDLE, ct.c_void_p, wt.DWORD)
CREATE_JOB = api(KERNEL, "CreateJobObjectW", wt.HANDLE, ct.c_void_p, wt.LPCWSTR)
ASSIGN_JOB = api(KERNEL, "AssignProcessToJobObject", wt.BOOL, wt.HANDLE, wt.HANDLE)
SET_JOB = api(KERNEL, "SetInformationJobObject", wt.BOOL, wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD)
QUERY_JOB = api(KERNEL, "QueryInformationJobObject", wt.BOOL, wt.HANDLE, ct.c_int,
                ct.c_void_p, wt.DWORD, ct.c_void_p)
CPU_RATE_CONTROL = 15


class WorkingSetCounters(ct.Structure):
    _fields_ = [("length", wt.DWORD), ("page_faults", wt.DWORD),
                ("peak_working_set", ct.c_size_t), ("working_set", ct.c_size_t),
                ("peak_paged_pool", ct.c_size_t), ("paged_pool", ct.c_size_t),
                ("peak_nonpaged_pool", ct.c_size_t), ("nonpaged_pool", ct.c_size_t),
                ("pagefile", ct.c_size_t), ("peak_pagefile", ct.c_size_t)]


class JobAccounting(ct.Structure):
    _fields_ = [("total_user", ct.c_longlong), ("total_kernel", ct.c_longlong),
                ("period_user", ct.c_longlong), ("period_kernel", ct.c_longlong),
                ("page_faults", wt.DWORD), ("total", wt.DWORD),
                ("active", wt.DWORD), ("terminated", wt.DWORD)]


class CpuRate(ct.Structure):
    _fields_ = [("flags", wt.DWORD), ("rate", wt.DWORD)]


@dataclass(frozen=True)
class RunningApp:
    pid: int
    created: float
    name: str
    memory: int = 0
    cpu: float = 0
    cap: int = 0
    running: bool = True
    background: bool = False

    @property
    def identity(self):
        return self.pid, self.created


@dataclass
class CpuJob:
    handle: int
    app: RunningApp
    percent: int


def session_id(pid):
    session = wt.DWORD()
    if not PROCESS_SESSION(pid, ct.byref(session)):
        raise ct.WinError(ct.get_last_error())
    return session.value


def process_start_time(handle):
    created, exited, kernel, user = (wt.FILETIME() for _ in range(4))
    if not PROCESS_TIMES(handle, ct.byref(created), ct.byref(exited), ct.byref(kernel), ct.byref(user)):
        raise ct.WinError(ct.get_last_error())
    ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
    return (ticks - 116_444_736_000_000_000) / 10_000_000


def working_set(handle):
    counters = WorkingSetCounters()
    counters.length = ct.sizeof(counters)
    if not PROCESS_MEMORY(handle, ct.byref(counters), counters.length):
        raise ct.WinError(ct.get_last_error())
    return counters.working_set


def set_cpu_rate(handle, percent):
    rate = CpuRate(0x5, percent * 100) if percent else CpuRate(0, 0)  # enable | hard cap
    if not SET_JOB(handle, CPU_RATE_CONTROL, ct.byref(rate), ct.sizeof(rate)):
        raise ct.WinError(ct.get_last_error())


class ResourceControls:
    """Manage user-process CPU jobs on the serialized operations worker."""

    def __init__(self):
        self.jobs = {}
        self.priorities = {}
        self.owner = psutil.Process()
        self.username = self.owner.username().casefold()
        self.session = session_id(self.owner.pid)
        self.excluded = {self.owner.pid, *(parent.pid for parent in self.owner.parents())}

    def eligible(self, process):
        if process.pid in self.excluded or session_id(process.pid) != self.session:
            return False
        with process.oneshot():
            if process.username().casefold() != self.username:
                return False
            path = Path(process.exe())
            if not path.is_absolute() or path.is_relative_to(WINDOWS):
                return False
            return not getattr(sys, "frozen", False) or path != Path(sys.executable)

    @contextmanager
    def target(self, app, access):
        handle = OPEN_PROCESS(access | 0x1000, False, app.pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            raise ct.WinError(ct.get_last_error())
        try:
            if abs(process_start_time(handle) - app.created) > 0.00001:
                raise ValueError("The process exited or its ID was reused. Refresh the list.")
            critical = wt.BOOL()
            if not PROCESS_CRITICAL(handle, ct.byref(critical)):
                raise ct.WinError(ct.get_last_error())
            if critical.value or not self.eligible(psutil.Process(app.pid)):
                raise ValueError("Select an eligible app in the current user's Windows session.")
            yield handle
        finally:
            CLOSE(handle)

    def snapshot(self):
        self.remove_finished_jobs()
        self.remove_finished_priorities()
        samples = []
        cores = psutil.cpu_count() or 1
        for pid in psutil.pids():
            try:
                process = psutil.Process(pid)
                if self.eligible(process):
                    cpu = process.cpu_times()
                    samples.append((process.pid, process.create_time(), cpu.user + cpu.system,
                                    time.monotonic()))
            except (OSError, psutil.Error):
                continue
        time.sleep(0.4)
        apps = {}
        for pid, created, previous, sampled_at in samples:
            try:
                process = psutil.Process(pid)
                with process.oneshot():
                    if process.create_time() != created:
                        continue
                    cpu = process.cpu_times()
                    elapsed = time.monotonic() - sampled_at
                    share = max(0, (cpu.user + cpu.system - previous) * 100 / elapsed / cores)
                    app = RunningApp(pid, created, process.name(), process.memory_info().rss,
                                     min(100, share), self.cap_for((pid, created)),
                                     background=(pid, created) in self.priorities)
                    apps[app.identity] = app
            except (OSError, psutil.Error):
                continue
        for identity, job in self.jobs.items():
            if job.percent and identity not in apps:
                apps[identity] = RunningApp(job.app.pid, job.app.created, job.app.name,
                                            cap=job.percent, running=False)
        for identity, (app, _) in self.priorities.items():
            if identity not in apps:
                apps[identity] = RunningApp(app.pid, app.created, app.name, running=False, background=True)
        return list(apps.values())

    def cap_for(self, identity):
        job = self.jobs.get(identity)
        return job.percent if job else 0

    def remove_finished_jobs(self):
        for identity, job in list(self.jobs.items()):
            totals = JobAccounting()
            if QUERY_JOB(job.handle, 1, ct.byref(totals), ct.sizeof(totals), None) and not totals.active:
                CLOSE(job.handle)
                del self.jobs[identity]

    def cap(self, app, percent):
        if not 1 <= percent <= 100:
            raise ValueError("Choose a CPU cap from 1 to 100 percent.")
        self.remove_finished_jobs()
        # AssignProcessToJobObject requires PROCESS_SET_QUOTA and PROCESS_TERMINATE.
        # This CPU-only job never calls TerminateProcess or requests kill on close.
        with self.target(app, 0x0101) as process:
            job = self.jobs.get(app.identity)
            if job:
                set_cpu_rate(job.handle, percent)
                job.percent = percent
            else:
                handle = CREATE_JOB(None, None)
                if not handle:
                    raise ct.WinError(ct.get_last_error())
                try:
                    set_cpu_rate(handle, percent)
                    if not ASSIGN_JOB(handle, process):
                        raise ct.WinError(ct.get_last_error())
                except Exception:
                    CLOSE(handle)
                    raise
                self.jobs[app.identity] = CpuJob(handle, app, percent)
        LOG.info("Applied %s%% CPU cap to %s (PID %s)", percent, app.name, app.pid)
        return f"{app.name} · CPU cap set to {percent}%"

    def release(self, identity):
        job = self.jobs.get(identity)
        if job and job.percent:
            set_cpu_rate(job.handle, 0)
            job.percent = 0
            LOG.info("Released the CPU cap on %s (PID %s)", job.app.name, job.app.pid)

    def trim(self, app):
        with self.target(app, 0x0100) as process:  # PROCESS_SET_QUOTA
            before = working_set(process)
            if not EMPTY_WORKING_SET(process):
                raise ct.WinError(ct.get_last_error())
            after = working_set(process)
        LOG.info("Trimmed working set of %s (PID %s): %s → %s bytes", app.name, app.pid, before, after)
        return f"{app.name} · working set {size_text(before)} → {size_text(after)}"

    def remove_finished_priorities(self):
        for identity in list(self.priorities):
            pid, created = identity
            try:
                if psutil.Process(pid).create_time() == created:
                    continue
            except psutil.NoSuchProcess:
                pass
            except psutil.AccessDenied:
                continue
            del self.priorities[identity]

    def set_background(self, app):
        with self.target(app, 0x0200) as process:  # PROCESS_SET_INFORMATION
            previous = GET_PRIORITY(process)
            if not previous:
                raise ct.WinError(ct.get_last_error())
            if previous in (psutil.IDLE_PRIORITY_CLASS, psutil.BELOW_NORMAL_PRIORITY_CLASS):
                return f"{app.name} already runs at reduced priority"
            if previous not in (psutil.NORMAL_PRIORITY_CLASS, psutil.ABOVE_NORMAL_PRIORITY_CLASS):
                raise ValueError("Only normal and above-normal app priorities can be lowered here.")
            if not SET_PRIORITY(process, psutil.BELOW_NORMAL_PRIORITY_CLASS):
                raise ct.WinError(ct.get_last_error())
            self.priorities.setdefault(app.identity, (app, previous))
        LOG.info("Lowered CPU priority of %s (PID %s)", app.name, app.pid)
        return f"{app.name} · lower CPU priority"

    def restore_priority(self, identity):
        self.remove_finished_priorities()
        saved = self.priorities.get(identity)
        if not saved:
            return
        app, original = saved
        with self.target(app, 0x0200) as process:
            current = GET_PRIORITY(process)
            if not current:
                raise ct.WinError(ct.get_last_error())
            if current == psutil.BELOW_NORMAL_PRIORITY_CLASS:
                if not SET_PRIORITY(process, original):
                    raise ct.WinError(ct.get_last_error())
                LOG.info("Restored CPU priority of %s (PID %s)", app.name, app.pid)
            else:
                LOG.info("Kept the newer CPU priority of %s (PID %s)", app.name, app.pid)
        del self.priorities[identity]

    def restore_app(self, identity):
        errors = []
        for restore in (self.release, self.restore_priority):
            try:
                restore(identity)
            except (OSError, ValueError, psutil.Error) as exc:
                errors.append(str(exc))
        if errors:
            raise RuntimeError(" | ".join(errors))

    def restore_all(self, close_handles=False):
        self.remove_finished_jobs()
        self.remove_finished_priorities()
        errors = []
        for identity in self.jobs.keys() | self.priorities.keys():
            try:
                self.restore_app(identity)
            except RuntimeError as exc:
                errors.append(f"PID {identity[0]}: {exc}")
            else:
                if close_handles and identity in self.jobs:
                    CLOSE(self.jobs.pop(identity).handle)
        if errors:
            raise RuntimeError("Some app settings could not be restored. " + " | ".join(errors))
        return "CPU caps and app priorities restored"


def batch_apps(apps, operation, action):
    completed, failed = [], []
    for app in apps:
        try:
            completed.append(operation(app))
        except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
            failed.append(f"{app.name}: {exc}")
            LOG.warning("%s skipped %s (PID %s) — %s", action, app.name, app.pid, exc)
    if len(apps) == 1:
        return completed[0] if completed else failed[0]
    summary = f"{action} · {len(completed)} completed · {len(failed)} skipped"
    if failed:
        summary += " · See Activity for details"
    return summary


def reduce_standby_ram():
    before = psutil.virtual_memory().available
    flush_standby()
    after = psutil.virtual_memory().available
    return f"Standby list purged · available RAM {size_text(before)} → {size_text(after)}"


HKCU, HKLM = reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE
HIVES = {"HKCU": HKCU, "HKLM": HKLM}
NATIVE_VIEW = reg.KEY_WOW64_64KEY
STATE_KEY = r"Software\clxtch\Optimizer\Tweaks"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DISABLED_KEY = r"Software\clxtch\Optimizer\DisabledRun"
TELEMETRY = r"Software\Policies\Microsoft\Windows\DataCollection"
DIAGTRACK = r"SYSTEM\CurrentControlSet\Services\DiagTrack"
TCP_INTERFACES = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
THROTTLE = r"Software\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
ULTIMATE = "e9a42b02-d5df-448d-aa00-03f14749eb61"
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def read_value(hive, path, name, view=NATIVE_VIEW):
    try:
        with reg.OpenKey(hive, path, 0, reg.KEY_QUERY_VALUE | view) as key:
            return reg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


def write_value(hive, path, name, value, view=NATIVE_VIEW):
    if value is None:
        try:
            with reg.OpenKey(hive, path, 0, reg.KEY_SET_VALUE | view) as key:
                reg.DeleteValue(key, name)
        except FileNotFoundError:
            pass
    else:
        with reg.CreateKeyEx(hive, path, 0, reg.KEY_SET_VALUE | view) as key:
            reg.SetValueEx(key, name, 0, value[1], value[0])


def persist_value(hive, path, name, value, view=NATIVE_VIEW):
    write_value(hive, path, name, value, view)
    with reg.OpenKey(hive, path, 0, reg.KEY_QUERY_VALUE | view) as key:
        reg.FlushKey(key)


def write_setting(hive, path, name, value):
    write_value(HIVES[hive], path, name, value)
    LOG.info("%s\\%s → %s = %s", hive, path, name,
             "unset" if value is None else f"{value[0]!r} (type {value[1]})")


def registry_targets(tweak):
    if tweak == "telemetry":
        return [("HKLM", TELEMETRY, "AllowTelemetry", 0)]
    if tweak == "background":
        return [("HKCU", r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
                 "GlobalUserDisabled", 1)]
    if tweak == "dvr":
        return [
            ("HKCU", r"System\GameConfigStore", "GameDVR_Enabled", 0),
            ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0),
        ]
    if tweak == "network":
        targets = [("HKLM", THROTTLE, "NetworkThrottlingIndex", 0xFFFFFFFF)]
        with reg.OpenKey(HKLM, TCP_INTERFACES, 0, reg.KEY_READ | NATIVE_VIEW) as key:
            for index in range(reg.QueryInfoKey(key)[0]):
                name = reg.EnumKey(key, index)
                if GUID.fullmatch(name.strip("{}")):
                    targets.extend(("HKLM", TCP_INTERFACES + "\\" + name, setting, 1)
                                   for setting in ("TcpAckFrequency", "TCPNoDelay"))
        return targets
    raise ValueError(f"Unknown registry tweak {tweak}")


def encode_value(value):
    if value is None:
        return None
    data, value_type = value
    return [data.hex() if isinstance(data, bytes) else data, value_type, isinstance(data, bytes)]


def decode_value(encoded):
    if encoded is None:
        return None
    data, value_type, binary = encoded
    return (bytes.fromhex(data) if binary else data, value_type)


def journal_location(tweak):
    hive = HKCU if tweak in ("background", "dvr") else HKLM
    return hive, STATE_KEY


def journal(tweak):
    raw = read_value(*journal_location(tweak), tweak)
    return json.loads(raw[0]) if raw else None


def save_journal(tweak, record):
    persist_value(*journal_location(tweak), tweak,
                  (json.dumps(record, ensure_ascii=False), reg.REG_SZ))


def active_plan():
    guid = GUID.search(run_system("powercfg.exe", "-getactivescheme"))
    if not guid:
        raise ValueError("Windows did not report an active power-plan GUID")
    return guid[0].lower()


def installed_plans():
    return {guid.lower() for guid in GUID.findall(run_system("powercfg.exe", "-list"))}


def service_state(name):
    return psutil.win_service_get(name).status()


def service_config():
    start = read_value(HKLM, DIAGTRACK, "Start")
    if start is None or start[0] not in (2, 3, 4):
        raise ValueError("DiagTrack is missing or has an unsupported startup mode")
    delayed = read_value(HKLM, DIAGTRACK, "DelayedAutoStart")
    return start[0], bool(delayed and delayed[0])


def wait_service(name, expected, timeout=25):
    deadline = time.monotonic() + timeout
    while service_state(name) != expected:
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{name} did not become {expected}")
        time.sleep(0.25)


def set_diagtrack_mode(start, delayed=False):
    mode = "delayed-auto" if start == 2 and delayed else {2: "auto", 3: "demand", 4: "disabled"}[start]
    run_system("sc.exe", "config", "DiagTrack", "start=", mode)
    LOG.info("DiagTrack startup mode set to %s", mode)


def set_diagtrack_running(running):
    expected = "running" if running else "stopped"
    current = service_state("DiagTrack")
    if current == expected:
        return
    if current == ("start_pending" if running else "stop_pending"):
        wait_service("DiagTrack", expected)
        return
    run_system("sc.exe", "start" if running else "stop", "DiagTrack")
    wait_service("DiagTrack", expected)
    LOG.info("DiagTrack is %s", expected)


TWEAKS = {
    "power": ("Ultimate Performance power plan", "Activate the Ultimate Performance power scheme."),
    "telemetry": ("Disable diagnostic telemetry and DiagTrack",
                  "Set the Windows diagnostic policy and stop and disable DiagTrack."),
    "background": ("Disable background apps", "Set the current user's background-apps registry preference."),
    "dvr": ("Disable Game DVR recording", "Disable current-user Game DVR and background capture."),
    "network": ("Optimize network timing",
                "Set legacy TCP delayed ACK, TCPNoDelay and multimedia throttling values."),
}


def tweak_state(tweak):
    record = journal(tweak)
    if tweak == "power":
        active = active_plan()
        return active == ULTIMATE or bool(record and active == record["created"]), bool(record)
    targets = registry_targets(tweak)
    configured = all(read_value(HIVES[hive], path, name) == (value, reg.REG_DWORD)
                     for hive, path, name, value in targets)
    if tweak == "telemetry":
        configured = configured and service_config()[0] == 4 and service_state("DiagTrack") == "stopped"
    return configured, bool(record)


def restore_tweak(tweak, record):
    if tweak == "power":
        installed = installed_plans()
        if active_plan() == record["created"]:
            run_system("powercfg.exe", "-setactive", record["previous"])
            LOG.info("Restored power plan %s", record["previous"])
        if record["created"] in installed:
            run_system("powercfg.exe", "-delete", record["created"])
            LOG.info("Removed the optimizer-created power plan %s", record["created"])
    else:
        errors = []
        for hive, path, name, original in record["values"]:
            try:
                write_setting(hive, path, name, decode_value(original))
            except OSError as exc:
                errors.append(f"{name}: {exc}")
        if tweak == "telemetry":
            try:
                start, delayed, running = record["service"]
                if running and start == 4:
                    set_diagtrack_mode(3)
                    set_diagtrack_running(True)
                    set_diagtrack_mode(4)
                else:
                    set_diagtrack_mode(start, delayed)
                    set_diagtrack_running(running)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                errors.append(f"DiagTrack: {exc}")
            else:
                write_setting("HKLM", DIAGTRACK, "DelayedAutoStart",
                              decode_value(record["delayed_value"]))
        if errors:
            raise RuntimeError("Restore incomplete. The backup remains available. " + "; ".join(errors))
    write_value(*journal_location(tweak), tweak, None)
    LOG.info("Restored settings for %s", TWEAKS[tweak][0])


def change_tweak(tweak, enable):
    record = journal(tweak)
    if record:
        if enable:
            raise ValueError("Restore the previous settings before applying this tweak again")
        restore_tweak(tweak, record)
        return
    if not enable:
        raise ValueError("No saved settings are available to restore")
    if tweak == "power":
        record = {"previous": active_plan(), "created": str(uuid.uuid4())}
        targets = []
    else:
        targets = registry_targets(tweak)
        record = {"values": [
            (hive, path, name, encode_value(read_value(HIVES[hive], path, name)))
            for hive, path, name, _ in targets
        ]}
        if tweak == "telemetry":
            status = service_state("DiagTrack")
            if status not in ("running", "stopped"):
                raise ValueError(f"DiagTrack is {status}. Try again when it is running or stopped.")
            record["service"] = [*service_config(), status == "running"]
            record["delayed_value"] = encode_value(read_value(HKLM, DIAGTRACK, "DelayedAutoStart"))
    save_journal(tweak, record)
    try:
        if tweak == "power":
            run_system("powercfg.exe", "-duplicatescheme", ULTIMATE, record["created"])
            run_system("powercfg.exe", "-setactive", record["created"])
            LOG.info("Activated Ultimate Performance plan %s", record["created"])
        else:
            for hive, path, name, value in targets:
                write_setting(hive, path, name, (value, reg.REG_DWORD))
            if tweak == "telemetry":
                set_diagtrack_mode(4)
                set_diagtrack_running(False)
        if not tweak_state(tweak)[0]:
            raise RuntimeError("Windows did not report all requested settings as applied")
    except Exception:
        LOG.exception("Applying %s failed. Attempting to restore saved settings.", TWEAKS[tweak][0])
        try:
            restore_tweak(tweak, record)
        except Exception:
            LOG.exception("Automatic rollback failed. The backup remains available in Performance.")
        raise


def all_tweak_states():
    statuses = {}
    for tweak in TWEAKS:
        try:
            statuses[tweak] = (*tweak_state(tweak), "")
        except Exception as exc:
            LOG.warning("Could not read %s — %s", TWEAKS[tweak][0], exc)
            try:
                has_backup = journal(tweak) is not None
            except Exception:
                has_backup = False
            statuses[tweak] = (False, has_backup, str(exc))
    return statuses


def restore_point():
    label = "clxtch Optimizer " + uuid.uuid4().hex[:12]
    powershell(
        f"Checkpoint-Computer -Description '{label}' -RestorePointType MODIFY_SETTINGS "
        "-WarningAction Stop; "
        f"if (!(Get-ComputerRestorePoint | Where-Object Description -eq '{label}')) "
        "{ throw 'A new restore point could not be verified.' }",
        timeout=180,
    )
    LOG.info("Created and verified System Restore point %s", label)
    return f"Restore point created · {label}"


def reset_winsock():
    messages = []
    try:
        flush_dns()
        messages.append("DNS flushed")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        LOG.warning("DNS flush failed — %s", exc)
        messages.append("DNS flush failed")
    output = run_system("netsh.exe", "winsock", "reset")
    LOG.info("Reset Winsock catalog — %s", " ".join(output.splitlines()))
    messages.append("Winsock reset · restart Windows to finish")
    return " · ".join(messages)


@dataclass(frozen=True)
class StartupItem:
    hive: str
    view: int
    name: str
    active: object
    backup: object


def startup_views():
    yield "HKCU", NATIVE_VIEW, "Current user"
    if os.environ.get("PROCESSOR_ARCHITEW6432") or ct.sizeof(ct.c_void_p) == 8:
        yield "HKLM", NATIVE_VIEW, "All users (64-bit)"
        yield "HKLM", reg.KEY_WOW64_32KEY, "All users (32-bit)"
    else:
        yield "HKLM", NATIVE_VIEW, "All users"


def registry_values(hive, path, view):
    try:
        with reg.OpenKey(hive, path, 0, reg.KEY_QUERY_VALUE | view) as key:
            values = [reg.EnumValue(key, index) for index in range(reg.QueryInfoKey(key)[1])]
    except FileNotFoundError:
        return {}
    return {name.casefold(): (name, (data, value_type)) for name, data, value_type in values}


def startup_items():
    items = []
    for label, view, scope in startup_views():
        try:
            active = registry_values(HIVES[label], RUN_KEY, view)
            backup = registry_values(HIVES[label], DISABLED_KEY, view)
            for key in sorted(active.keys() | backup.keys()):
                name, value = active.get(key, ("", None))
                saved_name, saved = backup.get(key, ("", None))
                items.append((scope, StartupItem(label, view, name if value is not None else saved_name,
                                                 value, saved)))
        except OSError as exc:
            LOG.warning("Could not read startup values for %s — %s", scope, exc)
    LOG.info("Loaded %s Run entries and backups", len(items))
    return items


def change_startup(item, enable):
    hive, view, name = HIVES[item.hive], item.view, item.name
    active = read_value(hive, RUN_KEY, name, view)
    saved = read_value(hive, DISABLED_KEY, name, view)
    if (active, saved) != (item.active, item.backup):
        raise ValueError("The startup entry changed. Refresh the list and try again.")
    if active is not None and saved is not None and active != saved:
        raise ValueError("The live entry and backup conflict. Both values were preserved.")
    if enable and saved is not None:
        persist_value(hive, RUN_KEY, name, saved, view)
        persist_value(hive, DISABLED_KEY, name, None, view)
    elif not enable and active is not None:
        persist_value(hive, DISABLED_KEY, name, active, view)
        persist_value(hive, RUN_KEY, name, None, view)
    else:
        return
    LOG.info("%s Run entry %s\\%s (view 0x%x)", "Restored" if enable else "Backed up and disabled",
             item.hive, name or "(Default)", view)


def startup_snapshot():
    services = []
    for name in ("DiagTrack", "wuauserv", "bits", "DoSvc"):
        try:
            service = psutil.win_service_get(name)
            services.append(f"{service.display_name()}  {service.status()}  ({service.start_type()})")
        except (OSError, psutil.Error) as exc:
            LOG.warning("Could not read service %s — %s", name, exc)
    return startup_items(), services


def hardware():
    version = sys.getwindowsversion()
    edition = "Windows 11" if version.major == 10 and version.build >= 22000 else "Windows 10"
    cpu = read_value(HKLM, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
    gpu = "Unavailable"
    try:
        output = powershell("(Get-CimInstance Win32_VideoController).Name | ConvertTo-Json -Compress")
        if output:
            names = json.loads(output)
            gpu = ", ".join(names) if isinstance(names, list) else names
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        LOG.warning("GPU query failed — %s", exc)
    return {
        "Operating system": f"{edition} · build {version.build}",
        "Processor": (cpu[0].strip() if cpu else os.environ.get("PROCESSOR_IDENTIFIER", "Unavailable")),
        "Graphics": gpu,
        "Installed memory": size_text(psutil.virtual_memory().total),
    }


def telemetry():
    memory = psutil.virtual_memory()
    usage = psutil.cpu_percent()
    try:
        disk = shutil.disk_usage("C:\\")
        space = size_text(disk.free), (disk.total - disk.free) / disk.total
    except OSError:
        space = "Unavailable", 0
    tick = api(KERNEL, "GetTickCount64", ct.c_ulonglong)()
    return (
        (f"{usage:.0f}%", usage / 100),
        (f"{size_text(memory.total - memory.available)} / {size_text(memory.total)}", memory.percent / 100),
        space,
        (str(timedelta(seconds=tick // 1000)), None),
    )


BG = "#10141d"
SURFACE = "#1b2230"
SIDEBAR = "#151b27"
ACCENT = "#285ccd"
HOVER = "#214eae"
SELECTED = "#273954"
MUTED = "#adb9cd"
WHITE = "#f1f5fc"
NAV = {
    "Dashboard": ("System Dashboard", "Live metrics refresh every 1.5 seconds."),
    "RAM & CPU": ("RAM & CPU", "Find heavy apps, trim their RAM working sets, and cap CPU use."),
    "Cleaner": ("Junk & Cache Cleaner", "Scan selected locations before permanently deleting their contents."),
    "Performance": ("Performance & Registry Tweaks", "Review current settings and restore saved values."),
    "Startup": ("Startup & Services Manager", "Manage Run entries and review Windows service status."),
    "Activity": ("Activity Console", "Actions and errors from this session."),
}


class QueueLog(logging.Handler):
    def __init__(self, messages):
        super().__init__()
        self.messages = messages
        self.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-7s  %(message)s", "%H:%M:%S"))

    def emit(self, record):
        self.messages.put(self.format(record))


class Optimizer(ctk.CTk):
    def __init__(self, admin):
        super().__init__(fg_color=BG)
        self.title(APP)
        self.geometry("1100x740")
        self.minsize(850, 610)
        self.admin = admin
        self.busy = False
        self.stop = threading.Event()
        self.messages, self.results, self.metrics = Queue(), Queue(), Queue(maxsize=1)
        self.handler = QueueLog(self.messages)
        LOG.setLevel(logging.INFO)
        LOG.addHandler(self.handler)
        self.actions = []
        self.resources = ResourceControls()
        self.app_rows = {}
        self.running_apps = []
        self.changed_apps = 0
        self.pages, self.navigation, self.tweak_switches = {}, {}, {}
        self.loaded = set()
        self.scan = None
        self.page = None
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, fg_color=SIDEBAR, width=200, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)
        sidebar.grid_rowconfigure(7, weight=1)
        self.label(sidebar, APP, 19, bold=True).grid(row=0, column=0, sticky="w", padx=16, pady=(28, 22))
        for index, name in enumerate(NAV, 1):
            button = ctk.CTkButton(sidebar, text=name, height=41, anchor="w", corner_radius=8,
                                   fg_color="transparent", hover_color=SELECTED, text_color=WHITE,
                                   command=lambda key=name: self.show(key))
            button.grid(row=index, column=0, sticky="ew", padx=12, pady=3)
            self.navigation[name] = button
        access = "Administrator" if admin else "Read-only session"
        self.label(sidebar, f"{VERSION}  ·  {access}", 12, color=MUTED).grid(
            row=8, column=0, sticky="w", padx=16, pady=(0, 5))
        self.label(sidebar, COPYRIGHT, 11, color=MUTED, wraplength=165, justify="left").grid(
            row=9, column=0, sticky="w", padx=16, pady=(0, 18))

        content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        content.grid(row=0, column=1, sticky="nsew", padx=22, pady=(20, 12))
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)
        for key, (title, subtitle) in NAV.items():
            frame = ctk.CTkFrame(content, fg_color="transparent")
            frame.grid(row=0, column=0, sticky="nsew")
            frame.grid_columnconfigure(0, weight=1)
            frame.grid_rowconfigure(2, weight=1)
            self.label(frame, title, 28, bold=True).grid(row=0, column=0, sticky="w")
            self.label(frame, subtitle, 13, color=MUTED, wraplength=560, justify="left").grid(
                row=1, column=0, sticky="w", pady=(2, 14))
            self.pages[key] = frame
            frame.grid_remove()

        self.status = self.label(content, "Ready", 12, color=MUTED, wraplength=620, justify="left")
        self.status.grid(row=2, column=0, sticky="w", pady=(7, 0))
        self.progress = ctk.CTkProgressBar(content, height=4, mode="indeterminate", progress_color="#6c98ff")
        self.progress.grid(row=1, column=0, sticky="ew", pady=(5, 0))
        self.progress.grid_remove()
        self.dashboard()
        self.resource_page()
        self.cleaner()
        self.performance()
        self.startup()
        self.activity()
        self.show("Dashboard")
        self.sync_actions()
        LOG.info("%s started (%s)", APP, "administrator" if admin else "read-only")
        threading.Thread(target=self.poll_system, name="Telemetry", daemon=True).start()
        self.after(80, self.pump)

    @staticmethod
    def label(parent, text, size=14, *, bold=False, color=WHITE, **options):
        return ctk.CTkLabel(parent, text=text, text_color=color,
                            font=ctk.CTkFont("Segoe UI", size, weight="bold" if bold else "normal"),
                            **options)

    def button(self, parent, text, command, *, admin=False, secondary=False, available=None):
        button = ctk.CTkButton(parent, text=text, command=command, height=36,
                               fg_color=SELECTED if secondary else ACCENT,
                               hover_color=HOVER, text_color=WHITE)
        self.actions.append((button, admin, available))
        return button

    def sync_actions(self):
        self.actions = [(widget, elevated, condition) for widget, elevated, condition in self.actions
                        if widget.winfo_exists()]
        for widget, elevated, condition in self.actions:
            enabled = not self.busy and (self.admin or not elevated) and (condition is None or condition())
            widget.configure(state="normal" if enabled else "disabled")

    @staticmethod
    def scroll(parent):
        frame = ctk.CTkScrollableFrame(parent, fg_color="transparent", scrollbar_button_color=SELECTED)
        frame.grid(row=2, column=0, sticky="nsew")
        frame.grid_columnconfigure(0, weight=1)
        return frame

    def dashboard(self):
        body = self.scroll(self.pages["Dashboard"])
        metrics = ctk.CTkFrame(body, fg_color="transparent")
        metrics.grid(row=0, column=0, sticky="ew")
        self.metric_widgets = []
        for index, name in enumerate(("CPU usage", "RAM used / total", "Disk C: free", "System uptime")):
            row, column = divmod(index, 2)
            metrics.grid_columnconfigure(column, weight=1, uniform="metrics")
            card = ctk.CTkFrame(metrics, fg_color=SURFACE, corner_radius=12)
            card.grid(row=row, column=column, sticky="nsew",
                      padx=(0, 5) if column == 0 else (5, 0), pady=(0, 10))
            card.grid_columnconfigure(0, weight=1)
            self.label(card, name, 13, color=MUTED).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 0))
            value = self.label(card, "…", 23, bold=True)
            value.grid(row=1, column=0, sticky="w", padx=14)
            bar = None
            if index != 3:
                bar = ctk.CTkProgressBar(card, height=5, fg_color=SELECTED, progress_color="#6c98ff")
                bar.grid(row=2, column=0, sticky="ew", padx=14, pady=(3, 11))
                bar.set(0)
            self.metric_widgets.append((value, bar))
        boost = ctk.CTkFrame(body, fg_color=SURFACE, corner_radius=12)
        boost.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        boost.grid_columnconfigure(0, weight=1)
        self.label(boost, "Smart Boost", 16, bold=True).grid(row=0, column=0, sticky="w", padx=14, pady=(9, 0))
        self.label(boost, "Clean temp files older than 24 hours and flush standby memory and DNS.",
                   12, color=MUTED, wraplength=370, justify="left").grid(
                       row=1, column=0, sticky="w", padx=14, pady=(0, 9))
        self.button(boost, "1-Click Smart Boost", lambda: self.start_job("Running Smart Boost", smart_boost),
                    admin=True).grid(row=0, column=1, rowspan=2, padx=14, pady=10)
        self.button(boost, "RAM & CPU controls", lambda: self.show("RAM & CPU"), secondary=True).grid(
            row=2, column=0, sticky="w", padx=14, pady=(0, 10))
        hardware_card = ctk.CTkFrame(body, fg_color=SURFACE, corner_radius=12)
        hardware_card.grid(row=2, column=0, sticky="ew")
        hardware_card.grid_columnconfigure(1, weight=1)
        self.label(hardware_card, "Hardware", 16, bold=True).grid(row=0, column=0, sticky="w", padx=14,
                                                                 pady=(9, 2))
        self.hardware_labels = {}
        for row, heading in enumerate(("Operating system", "Processor", "Graphics", "Installed memory"), 1):
            self.label(hardware_card, heading, 12, color=MUTED).grid(row=row, column=0, sticky="nw", padx=14)
            label = self.label(hardware_card, "Loading…", 13, wraplength=390, justify="left")
            label.grid(row=row, column=1, sticky="w", padx=(0, 12), pady=(0, 8 if row == 4 else 1))
            self.hardware_labels[heading] = label

    def resource_page(self):
        page = self.pages["RAM & CPU"]
        panel = ctk.CTkFrame(page, fg_color="transparent")
        panel.grid(row=2, column=0, sticky="nsew")
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(2, weight=1)
        toolbar = ctk.CTkFrame(panel, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.button(toolbar, "Refresh apps", self.refresh_apps, secondary=True).pack(side="left")
        self.button(toolbar, "Purge standby RAM", self.purge_standby, admin=True,
                    secondary=True).pack(side="left", padx=8)
        self.button(toolbar, "Restore all apps", self.restore_all_apps, admin=True,
                    secondary=True, available=lambda: bool(self.changed_apps)).pack(side="left")
        search = ctk.CTkFrame(panel, fg_color="transparent")
        search.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        self.app_query = tk.StringVar()
        filter_field = ctk.CTkEntry(search, textvariable=self.app_query, placeholder_text="Filter by name or PID",
                                    fg_color=SURFACE, border_color=SELECTED, width=200)
        filter_field.pack(side="left")
        self.app_query.trace_add("write", lambda *_: self.show_apps(self.running_apps))
        self.app_state = self.label(search, "Sampling CPU and RAM…", 12, color=MUTED)
        self.app_state.pack(side="left", padx=10)

        table = ctk.CTkFrame(panel, fg_color=SURFACE, corner_radius=8)
        table.grid(row=2, column=0, sticky="nsew")
        table.grid_columnconfigure(0, weight=1)
        table.grid_rowconfigure(0, weight=1)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Resources.Treeview", background=SURFACE, fieldbackground=SURFACE,
                        foreground=WHITE, borderwidth=0, rowheight=29, font=("Segoe UI", 10))
        style.configure("Resources.Treeview.Heading", background=SELECTED, foreground=WHITE,
                        relief="flat", font=("Segoe UI", 10, "bold"))
        style.map("Resources.Treeview", background=[("selected", ACCENT)])
        style.map("Resources.Treeview.Heading", background=[("active", HOVER)])
        columns = ("name", "pid", "memory", "cpu", "cap", "background")
        self.app_table = ttk.Treeview(table, columns=columns, show="headings",
                                      selectmode="extended", style="Resources.Treeview")
        self.app_sort = ("memory", True)
        for col, title, width in zip(columns, ("App", "PID", "RAM", "CPU", "CPU cap", "Priority"),
                                     (166, 55, 86, 64, 68, 77)):
            self.app_table.heading(col, text=title, command=lambda key=col: self.sort_apps(key))
            self.app_table.column(col, width=width, minwidth=width, stretch=col == "name",
                                  anchor="w" if col == "name" else "e")
        scrollbar = ctk.CTkScrollbar(table, command=self.app_table.yview, button_color=SELECTED)
        self.app_table.configure(yscrollcommand=scrollbar.set)
        self.app_table.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=6)
        self.app_table.bind("<<TreeviewSelect>>", self.app_selected)

        controls = ctk.CTkFrame(panel, fg_color=SURFACE, corner_radius=8)
        controls.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        controls.grid_columnconfigure(1, weight=1)
        self.label(controls, "CPU cap", 14, bold=True).grid(row=0, column=0, padx=12, pady=(9, 3))
        self.cpu_percent = tk.IntVar(value=25)
        self.cap_label = self.label(controls, "25% of CPU capacity", 12, color=MUTED)
        self.cap_label.grid(row=0, column=2, padx=(0, 12), pady=(9, 3))
        slider = ctk.CTkSlider(controls, from_=1, to=100, number_of_steps=99, variable=self.cpu_percent,
                               button_color=ACCENT, command=self.show_cap_percent)
        slider.grid(row=0, column=1, sticky="ew", padx=(2, 12), pady=(9, 3))
        self.actions.append((slider, True, lambda: self.app_available()))
        buttons = ctk.CTkFrame(controls, fg_color="transparent")
        buttons.grid(row=1, column=0, columnspan=3, sticky="w", padx=12, pady=(3, 7))
        self.button(buttons, "Set CPU cap", self.apply_app_cap, admin=True,
                    available=self.app_available).pack(side="left")
        self.button(buttons, "Trim RAM", self.trim_apps, admin=True, secondary=True,
                    available=self.app_available).pack(side="left", padx=(6, 0))
        self.button(buttons, "Lower priority", self.lower_app_priority, admin=True, secondary=True,
                    available=self.app_available).pack(side="left", padx=(6, 0))
        self.button(buttons, "Restore selected", self.restore_selected_apps, admin=True, secondary=True,
                    available=lambda: any(app.cap or app.background for app in self.selected_apps())).pack(
                        side="left", padx=(6, 0))
        self.label(controls, "Ctrl-click or Shift-click to select multiple apps. Lower priority yields CPU "
                   "time to other apps when the CPU is busy.", 12, color=MUTED, wraplength=525, justify="left").grid(
                       row=2, column=0, columnspan=3, sticky="w", padx=12, pady=(0, 7))

    def show_cap_percent(self, _=None):
        self.cap_label.configure(text=f"{self.cpu_percent.get()}% of CPU capacity")

    def selected_apps(self, running=False):
        apps = [self.app_rows[row] for row in self.app_table.selection() if row in self.app_rows]
        return [app for app in apps if app.running] if running else apps

    def app_available(self):
        return bool(self.selected_apps(running=True))

    def app_selected(self, _event):
        selection = self.selected_apps()
        if len(selection) == 1 and selection[0].cap:
            self.cpu_percent.set(selection[0].cap)
            self.show_cap_percent()
        self.update_app_count()
        self.sync_actions()

    def sort_apps(self, key):
        current, descending = self.app_sort
        self.app_sort = (key, not descending if key == current else key != "name")
        self.show_apps(self.running_apps)

    def refresh_apps(self):
        self.start_job("Sampling apps", self.resources.snapshot, self.show_apps)

    def show_apps(self, apps):
        selected = {app.identity for app in self.selected_apps()}
        self.running_apps = apps
        self.changed_apps = sum(bool(app.cap or app.background) for app in apps)
        rows = self.app_table.get_children()
        if rows:
            self.app_table.delete(*rows)
        self.app_rows.clear()
        key, descending = self.app_sort
        query = self.app_query.get().strip().casefold()
        visible = [app for app in apps if query in app.name.casefold() or query in str(app.pid)]
        restored = []
        for app in sorted(visible, key=lambda entry: getattr(entry, key), reverse=descending):
            name = app.name if app.running else f"{app.name} (managed)"
            row = self.app_table.insert("", "end", values=(
                name, app.pid, size_text(app.memory) if app.running else "—",
                f"{app.cpu:.1f}%" if app.running else "—", f"{app.cap}%" if app.cap else "—",
                "Low" if app.background else "—"))
            self.app_rows[row] = app
            if app.identity in selected:
                restored.append(row)
        if restored:
            self.app_table.selection_set(restored)
        self.update_app_count()
        self.sync_actions()

    def update_app_count(self):
        self.app_state.configure(text=f"{len(self.app_rows)} shown · {len(self.selected_apps())} selected"
                                     f" · {self.changed_apps} managed")

    def app_operation(self, description, operation):
        def run():
            try:
                summary = operation()
            except (OSError, RuntimeError, ValueError, psutil.Error) as exc:
                LOG.warning("%s — %s", description, exc)
                summary = str(exc)
            return summary, self.resources.snapshot()

        def finish(result):
            summary, apps = result
            self.show_apps(apps)
            self.status.configure(text=summary)

        self.start_job(description, run, finish)

    def purge_standby(self):
        self.start_job("Purging standby RAM", reduce_standby_ram)

    def apply_app_cap(self):
        percent = self.cpu_percent.get()
        self.batch_operation("CPU cap", lambda app: self.resources.cap(app, percent),
                             self.selected_apps(running=True))

    def restore_selected_apps(self):
        def restore(app):
            self.resources.restore_app(app.identity)
            return f"{app.name} · restored CPU settings"

        self.batch_operation("Restore", restore,
                             [app for app in self.selected_apps() if app.cap or app.background])

    def restore_all_apps(self):
        self.app_operation("Restoring all apps", self.resources.restore_all)

    def trim_apps(self):
        self.batch_operation("RAM trim", self.resources.trim, self.selected_apps(running=True))

    def lower_app_priority(self):
        self.batch_operation("Lower priority", self.resources.set_background, self.selected_apps(running=True))

    def batch_operation(self, title, operation, apps):
        if apps:
            self.app_operation(title, lambda: batch_apps(apps, operation, title))

    def cleaner(self):
        body = self.scroll(self.pages["Cleaner"])
        self.selection, self.scan_labels = {}, {}
        choices = ctk.CTkFrame(body, fg_color=SURFACE)
        choices.grid(row=0, column=0, sticky="ew")
        choices.grid_columnconfigure(0, weight=1)
        for row, (key, description) in enumerate(CATEGORIES.items()):
            variable = tk.BooleanVar(value=key == "temp")
            self.selection[key] = variable
            checkbox = ctk.CTkCheckBox(choices, text=description, variable=variable,
                                       text_color=WHITE, fg_color=ACCENT, command=self.reset_scan)
            checkbox.grid(row=row, column=0, sticky="w", padx=14, pady=9)
            self.actions.append((checkbox, False, None))
            total = self.label(choices, "—", 12, color=MUTED)
            total.grid(row=row, column=1, sticky="e", padx=14)
            self.scan_labels[key] = total
        self.preview_label = self.label(body, "Select locations and scan to preview eligible files.",
                                        13, color=MUTED, wraplength=520, justify="left")
        self.preview_label.grid(row=1, column=0, sticky="w", pady=(10, 4))
        self.label(body, "Temp cleanup keeps files modified in the last 24 hours. Windows Update cache is "
                   "eligible when update services are idle. Recycle Bin sizes come from Windows.",
                   12, color=MUTED, wraplength=520, justify="left").grid(row=2, column=0, sticky="w")
        buttons = ctk.CTkFrame(body, fg_color="transparent")
        buttons.grid(row=3, column=0, sticky="w", pady=12)
        self.button(buttons, "Scan", self.do_scan, secondary=True,
                    available=lambda: bool(self.selected())).pack(side="left", padx=(0, 8))
        self.button(buttons, "Clean Selected", self.do_cleanup, admin=True,
                    available=lambda: bool(self.scan and (self.scan.files or self.scan.bin_items))).pack(side="left")

    def selected(self):
        return tuple(key for key, value in self.selection.items() if value.get())

    def reset_scan(self):
        self.scan = None
        self.preview_label.configure(text="Select locations and scan to preview eligible files.")
        for label in self.scan_labels.values():
            label.configure(text="—")
        self.sync_actions()

    def do_scan(self):
        selection = self.selected()
        self.reset_scan()
        self.start_job("Scanning selected locations", lambda: scan_cleanup(selection), self.show_scan)

    def show_scan(self, plan):
        self.scan = plan
        for key in plan.categories:
            count = plan.bin_bytes if key == "bin" else plan.totals[key]
            self.scan_labels[key].configure(text=size_text(count))
        amount = sum(plan.totals.values())
        summary = (f"{len(plan.files):,} eligible files · {size_text(amount)} allocated "
                   f"({amount:,} bytes) · {plan.skipped:,} skipped")
        if "bin" in plan.categories:
            summary += f" · Recycle Bin {plan.bin_items:,} items / {plan.bin_bytes:,} reported bytes"
        self.preview_label.configure(text=summary)
        self.status.configure(text="Scan complete")

    def do_cleanup(self):
        plan = self.scan
        if plan is None or plan.categories != self.selected():
            return
        count = len(plan.files)
        description = f"Permanently delete up to {count:,} scanned files"
        if plan.bin_items:
            description += f" and empty {plan.bin_items:,} items from the Recycle Bin"
        if messagebox.askyesno("Clean Selected", description + "?", parent=self):
            self.reset_scan()
            self.start_job("Cleaning verified files", lambda: clean_preview(plan), self.show_cleanup)

    def show_cleanup(self, summary):
        self.preview_label.configure(text=summary)
        self.status.configure(text="Cleanup complete")

    def performance(self):
        body = self.scroll(self.pages["Performance"])
        header = ctk.CTkFrame(body, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.button(header, "Create System Restore Point",
                    lambda: self.start_job("Creating a System Restore point", restore_point),
                    admin=True).pack(side="left", padx=(0, 8))
        self.button(header, "Refresh", self.refresh_tweaks, secondary=True).pack(side="left")
        for row, (key, (title, description)) in enumerate(TWEAKS.items(), 1):
            card = ctk.CTkFrame(body, fg_color=SURFACE, corner_radius=10)
            card.grid(row=row, column=0, sticky="ew", pady=(0, 7))
            card.grid_columnconfigure(0, weight=1)
            self.label(card, title, 14, bold=True).grid(row=0, column=0, sticky="w", padx=12, pady=(6, 0))
            self.label(card, description, 12, color=MUTED, wraplength=395, justify="left").grid(
                row=1, column=0, sticky="w", padx=12)
            status = self.label(card, "Loading…", 11, color=MUTED, wraplength=395, justify="left")
            status.grid(row=2, column=0, sticky="w", padx=12, pady=(0, 5))
            variable = tk.BooleanVar()
            switch = ctk.CTkSwitch(card, text="", width=42, variable=variable, progress_color=ACCENT,
                                   command=lambda name=key: self.switch_tweak(name))
            switch.grid(row=0, column=1, rowspan=3, padx=(0, 8))
            self.tweak_switches[key] = (variable, status)
            self.actions.append((switch, True, lambda name=key: self.can_toggle(name)))
        self.states = {}
        self.button(body, "Flush DNS & Reset Winsock", self.ask_winsock, admin=True, secondary=True).grid(
            row=6, column=0, sticky="w", pady=(3, 7))

    def can_toggle(self, key):
        enabled, backup, error = self.states.get(key, (False, False, "Loading"))
        return backup or (not enabled and not error)

    def refresh_tweaks(self):
        self.start_job("Reading performance settings", all_tweak_states, self.show_tweaks)

    def show_tweaks(self, states):
        self.states = states
        for key, (enabled, backup, error) in states.items():
            variable, label = self.tweak_switches[key]
            variable.set(enabled or backup)
            if error:
                description = "State unavailable · " + error
                if backup:
                    description += " · backup available"
            elif backup:
                description = ("Applied" if enabled else "Settings changed since applying") + " · backup available"
            elif enabled:
                description = "Configured outside clxtch Optimizer"
            else:
                description = "Off"
            label.configure(text=description)
        self.status.configure(text="Performance settings updated")

    def switch_tweak(self, key):
        enabled = bool(self.tweak_switches[key][0].get())
        action = "Apply" if enabled else "Restore"
        question = f"{action} settings for {TWEAKS[key][0]}?"
        if enabled:
            question += "\n\nA restore point is recommended. Use the settings above to create one."
        if messagebox.askyesno(APP, question, parent=self):
            self.start_job(f"{action} performance settings", lambda: change_tweak(key, enabled),
                           refresh=self.refresh_tweaks)
        else:
            self.show_tweaks(self.states)

    def ask_winsock(self):
        if messagebox.askyesno("Reset Winsock", "Reset the Winsock catalog and flush DNS? Custom providers "
                               "may need to be reinstalled. Restart Windows afterward.", parent=self):
            self.start_job("Resetting Winsock and flushing DNS", reset_winsock)

    def startup(self):
        body = self.scroll(self.pages["Startup"])
        self.button(body, "Refresh startup and services", self.refresh_startup, secondary=True).grid(
            row=0, column=0, sticky="w", pady=(0, 10))
        self.services = self.label(body, "Loading Windows services…", 12, color=MUTED,
                                   wraplength=520, justify="left")
        self.services.grid(row=1, column=0, sticky="w", pady=(0, 10))
        self.startup_list = ctk.CTkFrame(body, fg_color="transparent")
        self.startup_list.grid(row=2, column=0, sticky="ew")
        self.startup_list.grid_columnconfigure(0, weight=1)

    def refresh_startup(self):
        self.start_job("Reading startup entries and services", startup_snapshot, self.show_startup)

    def show_startup(self, snapshot):
        for widget in self.startup_list.winfo_children():
            widget.destroy()
        items, services = snapshot
        self.services.configure(text="\n".join(services) or "Windows service status unavailable.")
        if not items:
            self.label(self.startup_list, "No startup Run entries found.", 13, color=MUTED).grid(
                row=0, column=0, sticky="w")
        for row, (scope, item) in enumerate(items):
            card = ctk.CTkFrame(self.startup_list, fg_color=SURFACE, corner_radius=8)
            card.grid(row=row, column=0, sticky="ew", pady=(0, 6))
            card.grid_columnconfigure(0, weight=1)
            active = item.active is not None
            conflict = active and item.backup is not None and item.active != item.backup
            text = str((item.active if active else item.backup)[0])
            self.label(card, item.name or "(Default)", 14, bold=True).grid(
                row=0, column=0, sticky="w", padx=12, pady=(5, 0))
            details = scope + (" · conflicting backup" if conflict else
                               (" · in Run" if active else " · backed up"))
            self.label(card, details, 12, color=MUTED).grid(row=1, column=0, sticky="w", padx=12)
            self.label(card, text, 11, color=MUTED, wraplength=445, justify="left").grid(
                row=2, column=0, sticky="w", padx=12, pady=(0, 5))
            switch = ctk.CTkSwitch(card, text="", width=42, progress_color=ACCENT,
                                   command=lambda entry=item: self.toggle_startup(entry))
            if active:
                switch.select()
            switch.grid(row=0, column=1, rowspan=3, padx=(4, 9))
            self.actions.append((switch, True, lambda valid=not conflict: valid))
        self.status.configure(text=f"Loaded {len(items):,} startup entries")

    def toggle_startup(self, item):
        enabled = item.active is None
        self.start_job("Restoring startup entry" if enabled else "Backing up startup entry",
                       lambda: change_startup(item, enabled), refresh=self.refresh_startup)

    def activity(self):
        page = self.pages["Activity"]
        box = ctk.CTkFrame(page, fg_color="transparent")
        box.grid(row=2, column=0, sticky="nsew")
        box.grid_columnconfigure(0, weight=1)
        box.grid_rowconfigure(0, weight=1)
        self.console = ctk.CTkTextbox(box, fg_color=SURFACE, text_color=WHITE, wrap="word",
                                      font=ctk.CTkFont("Consolas", 12), state="disabled")
        self.console.grid(row=0, column=0, sticky="nsew")
        self.label(box, "Shows the latest 2,500 log lines.", 11, color=MUTED).grid(
            row=1, column=0, sticky="w", pady=(6, 0))

    def show(self, page):
        if self.page is not None:
            self.pages[self.page].grid_remove()
        self.pages[page].grid()
        self.page = page
        for key, button in self.navigation.items():
            button.configure(fg_color=SELECTED if key == page else "transparent")
        self.load_page()

    def load_page(self):
        if self.busy or self.page in self.loaded:
            return
        self.loaded.add(self.page)
        if self.page == "Dashboard":
            self.start_job("Reading hardware", hardware, self.show_hardware)
        elif self.page == "RAM & CPU":
            self.refresh_apps()
        elif self.page == "Performance":
            self.refresh_tweaks()
        elif self.page == "Startup":
            self.refresh_startup()

    def show_hardware(self, data):
        for key, label in self.hardware_labels.items():
            label.configure(text=data[key] or "Unavailable")
        self.status.configure(text="Ready")

    def poll_system(self):
        psutil.cpu_percent()
        while not self.stop.wait(1.5):
            try:
                data = telemetry()
                if self.metrics.full():
                    try:
                        self.metrics.get_nowait()
                    except Empty:
                        pass
                self.metrics.put_nowait(data)
            except Exception:
                LOG.exception("Telemetry sample failed")

    def start_job(self, description, function, success=None, refresh=None):
        if self.busy:
            return
        self.busy = True
        self.status.configure(text=description + "…")
        self.progress.grid()
        self.progress.start()
        self.sync_actions()

        def run():
            try:
                ole = ct.OleDLL("ole32")
                ole.CoInitializeEx(None, 2)  # apartment initialization for the Windows Shell
                try:
                    result, error = function(), None
                finally:
                    ole.CoUninitialize()
            except Exception as exc:
                LOG.exception("%s failed", description)
                result, error = None, str(exc)
            self.results.put((description, result, error, success, refresh))

        threading.Thread(target=run, name="Optimizer operation", daemon=True).start()

    def pump(self):
        try:
            samples = self.metrics.get_nowait()
        except Empty:
            pass
        else:
            for (label, bar), (value, fraction) in zip(self.metric_widgets, samples):
                label.configure(text=value)
                if bar is not None:
                    bar.set(fraction)
        lines = []
        for _ in range(225):
            try:
                lines.append(self.messages.get_nowait())
            except Empty:
                break
        if lines:
            at_bottom = self.console.yview()[1] >= 0.99
            self.console.configure(state="normal")
            self.console.insert("end", "\n".join(lines) + "\n")
            overflow = int(self.console.index("end-1c").split(".")[0]) - 2501
            if overflow > 0:
                self.console.delete("1.0", f"{overflow + 1}.0")
            if at_bottom:
                self.console.see("end")
            self.console.configure(state="disabled")
        try:
            description, result, error, success, refresh = self.results.get_nowait()
        except Empty:
            pass
        else:
            self.busy = False
            self.progress.stop()
            self.progress.grid_remove()
            if error is not None:
                self.status.configure(text=f"{description} failed")
                messagebox.showerror(APP, error, parent=self)
                if description == "Reading hardware":
                    self.show_hardware(dict.fromkeys(self.hardware_labels, "Unavailable"))
            elif success:
                success(result)
                if self.stop.is_set():
                    return
            else:
                self.status.configure(text=result if isinstance(result, str) else "Operation complete")
            if refresh:
                refresh()
            else:
                self.load_page()
            self.sync_actions()
        self.after(80, self.pump)

    def close(self):
        if self.busy:
            messagebox.showinfo(APP, "Wait for the current operation to finish before closing.", parent=self)
            return
        if self.resources.jobs or self.resources.priorities:
            self.start_job("Restoring app settings before closing",
                           lambda: self.resources.restore_all(close_handles=True), self.finish_close)
        else:
            self.finish_close()

    def finish_close(self, _result=None):
        self.stop.set()
        LOG.removeHandler(self.handler)
        self.destroy()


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
