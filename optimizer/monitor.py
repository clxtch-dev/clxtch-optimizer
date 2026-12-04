"""System hardware and dashboard telemetry."""

import ctypes as ct
import json
import os
import shutil
import subprocess
import sys
from datetime import timedelta

import psutil

from .core import LOG, size_text
from .settings import HKLM, read_value
from .windows import KERNEL, api, powershell


def hardware() -> dict[str, str]:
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


def telemetry() -> tuple[tuple[str, float | None], ...]:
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
