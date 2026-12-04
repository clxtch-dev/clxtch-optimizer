"""Scan eligible files and safely delete a verified preview."""

import ctypes as ct
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as wt
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from .core import LOG, size_text
from .windows import (
    CLOSE,
    KERNEL,
    LOCAL,
    ROAMING,
    SHELL,
    WINDOWS,
    api,
    flush_dns,
    flush_standby,
)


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


def extended_path(path: Path) -> str:
    if (not path.is_absolute() or not re.fullmatch(r"[A-Za-z]:", path.drive)
            or any(part in (".", "..") or ":" in part for part in path.parts[1:])):
        raise ValueError(f"Expected a local absolute path: {path}")
    return "\\\\?\\" + str(path)


@contextmanager
def file_handle(path: Path, directory: bool = False) -> Iterator[tuple[int, FileInfo]]:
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


def lock_parents(path: Path, stack: ExitStack) -> None:
    for parent in reversed(path.parents):
        stack.enter_context(file_handle(parent, directory=True))


FileIdentity = tuple[int, int, int, int, int, int, int, int, int]


def fingerprint(info: FileInfo) -> FileIdentity:
    return (info.volume, info.index_high, info.index_low,
            info.creation.dwHighDateTime, info.creation.dwLowDateTime,
            info.write.dwHighDateTime, info.write.dwLowDateTime,
            info.size_high, info.size_low)


def allocated_size(handle: int, info: FileInfo) -> int:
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


def recycle_bin() -> tuple[int, int]:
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


def cache_children(parent: Path) -> list[Path]:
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


def browser_roots() -> Iterator[Path]:
    for product in ("Google/Chrome", "Microsoft/Edge", "BraveSoftware/Brave-Browser"):
        for profile in cache_children(LOCAL / product / "User Data"):
            for cache in ("Cache", "Code Cache", "GPUCache", "Media Cache"):
                yield profile / cache
    for base in (LOCAL, ROAMING):
        for profile in cache_children(base / "Mozilla" / "Firefox" / "Profiles"):
            for cache in ("cache2", "startupCache"):
                yield profile / cache


def temp_roots() -> Iterator[Path]:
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


def update_idle() -> bool:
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
    identity: FileIdentity
    allocated: int


@dataclass
class Scan:
    categories: tuple[str, ...]
    files: list[Candidate] = field(default_factory=list)
    totals: dict[str, int] = field(default_factory=dict)
    skipped: int = 0
    bin_items: int = 0
    bin_bytes: int = 0


def scan_directory(plan: Scan, category: str, path: Path, cutoff: float) -> None:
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


def scan_cleanup(categories: tuple[str, ...]) -> Scan:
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


def delete_candidate(candidate: Candidate) -> int:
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


def clean_preview(plan: Scan) -> str:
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


def smart_boost() -> str:
    summary = clean_preview(scan_cleanup(("temp",)))
    for name, function in (("Standby list", flush_standby), ("DNS", flush_dns)):
        try:
            function()
            summary += f" · {name} flushed"
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            LOG.warning("%s flush failed — %s", name, exc)
            summary += f" · {name} flush failed"
    return summary
