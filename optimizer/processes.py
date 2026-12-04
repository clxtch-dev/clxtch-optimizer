"""Process sampling, CPU job limits, priority and memory controls."""

import ctypes as ct
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from ctypes import wintypes as wt
from dataclasses import dataclass
from pathlib import Path

import psutil

from .core import LOG, size_text
from .windows import CLOSE, KERNEL, WINDOWS, api, flush_standby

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
ProcessIdentity = tuple[int, float]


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
    def identity(self) -> ProcessIdentity:
        return self.pid, self.created


@dataclass
class CpuJob:
    handle: int
    app: RunningApp
    percent: int


def session_id(pid: int) -> int:
    session = wt.DWORD()
    if not PROCESS_SESSION(pid, ct.byref(session)):
        raise ct.WinError(ct.get_last_error())
    return session.value


def process_start_time(handle: int) -> float:
    created, exited, kernel, user = (wt.FILETIME() for _ in range(4))
    if not PROCESS_TIMES(handle, ct.byref(created), ct.byref(exited), ct.byref(kernel), ct.byref(user)):
        raise ct.WinError(ct.get_last_error())
    ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
    return (ticks - 116_444_736_000_000_000) / 10_000_000


def working_set(handle: int) -> int:
    counters = WorkingSetCounters()
    counters.length = ct.sizeof(counters)
    if not PROCESS_MEMORY(handle, ct.byref(counters), counters.length):
        raise ct.WinError(ct.get_last_error())
    return counters.working_set


def set_cpu_rate(handle: int, percent: int) -> None:
    rate = CpuRate(0x5, percent * 100) if percent else CpuRate(0, 0)  # enable | hard cap
    if not SET_JOB(handle, CPU_RATE_CONTROL, ct.byref(rate), ct.sizeof(rate)):
        raise ct.WinError(ct.get_last_error())


class ResourceControls:
    """Manage user-process CPU jobs on the serialized operations worker."""

    def __init__(self) -> None:
        self.jobs: dict[ProcessIdentity, CpuJob] = {}
        self.priorities: dict[ProcessIdentity, tuple[RunningApp, int]] = {}
        self.owner = psutil.Process()
        self.username = self.owner.username().casefold()
        self.session = session_id(self.owner.pid)
        self.excluded = {self.owner.pid, *(parent.pid for parent in self.owner.parents())}

    def eligible(self, process: psutil.Process) -> bool:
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
    def target(self, app: RunningApp, access: int) -> Iterator[int]:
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

    def snapshot(self) -> list[RunningApp]:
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

    def cap_for(self, identity: ProcessIdentity) -> int:
        job = self.jobs.get(identity)
        return job.percent if job else 0

    def remove_finished_jobs(self) -> None:
        for identity, job in list(self.jobs.items()):
            totals = JobAccounting()
            if QUERY_JOB(job.handle, 1, ct.byref(totals), ct.sizeof(totals), None) and not totals.active:
                CLOSE(job.handle)
                del self.jobs[identity]

    def cap(self, app: RunningApp, percent: int) -> str:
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

    def release(self, identity: ProcessIdentity) -> None:
        job = self.jobs.get(identity)
        if job and job.percent:
            set_cpu_rate(job.handle, 0)
            job.percent = 0
            LOG.info("Released the CPU cap on %s (PID %s)", job.app.name, job.app.pid)

    def trim(self, app: RunningApp) -> str:
        with self.target(app, 0x0100) as process:  # PROCESS_SET_QUOTA
            before = working_set(process)
            if not EMPTY_WORKING_SET(process):
                raise ct.WinError(ct.get_last_error())
            after = working_set(process)
        LOG.info("Trimmed working set of %s (PID %s): %s → %s bytes", app.name, app.pid, before, after)
        return f"{app.name} · working set {size_text(before)} → {size_text(after)}"

    def remove_finished_priorities(self) -> None:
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

    def set_background(self, app: RunningApp) -> str:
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

    def restore_priority(self, identity: ProcessIdentity) -> None:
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

    def restore_app(self, identity: ProcessIdentity) -> None:
        errors = []
        for restore in (self.release, self.restore_priority):
            try:
                restore(identity)
            except (OSError, ValueError, psutil.Error) as exc:
                errors.append(str(exc))
        if errors:
            raise RuntimeError(" | ".join(errors))

    def restore_all(self, close_handles: bool = False) -> str:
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


def batch_apps(apps: Sequence[RunningApp], operation: Callable[[RunningApp], str], action: str) -> str:
    if not apps:
        return f"{action} · no apps selected"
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


def reduce_standby_ram() -> str:
    before = psutil.virtual_memory().available
    flush_standby()
    after = psutil.virtual_memory().available
    return f"Standby list purged · available RAM {size_text(before)} → {size_text(after)}"
