"""Reversible registry, power, startup and service settings."""

import ctypes as ct
import json
import os
import re
import subprocess
import time
import uuid
import winreg as reg
from dataclasses import dataclass
from typing import TypeAlias

import psutil

from .core import LOG
from .windows import flush_dns, powershell, run_system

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
RegistryData: TypeAlias = str | int | bytes | list[str] | None
RegistryValue: TypeAlias = tuple[RegistryData, int]
RegistryTarget: TypeAlias = tuple[str, str, str, int]
TweakStatus: TypeAlias = tuple[bool, bool, str]


def read_value(hive: int, path: str, name: str, view: int = NATIVE_VIEW) -> RegistryValue | None:
    try:
        with reg.OpenKey(hive, path, 0, reg.KEY_QUERY_VALUE | view) as key:
            return reg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


def write_value(hive: int, path: str, name: str, value: RegistryValue | None, view: int = NATIVE_VIEW) -> None:
    if value is None:
        try:
            with reg.OpenKey(hive, path, 0, reg.KEY_SET_VALUE | view) as key:
                reg.DeleteValue(key, name)
        except FileNotFoundError:
            pass
    else:
        with reg.CreateKeyEx(hive, path, 0, reg.KEY_SET_VALUE | view) as key:
            reg.SetValueEx(key, name, 0, value[1], value[0])


def persist_value(hive: int, path: str, name: str, value: RegistryValue | None, view: int = NATIVE_VIEW) -> None:
    write_value(hive, path, name, value, view)
    with reg.OpenKey(hive, path, 0, reg.KEY_QUERY_VALUE | view) as key:
        reg.FlushKey(key)


def write_setting(hive: str, path: str, name: str, value: RegistryValue | None) -> None:
    write_value(HIVES[hive], path, name, value)
    LOG.info("%s\\%s → %s = %s", hive, path, name,
             "unset" if value is None else f"{value[0]!r} (type {value[1]})")


def registry_targets(tweak: str) -> list[RegistryTarget]:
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


def tweak_state(tweak: str) -> tuple[bool, bool]:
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


def change_tweak(tweak: str, enable: bool) -> None:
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


def all_tweak_states() -> dict[str, TweakStatus]:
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


def restore_point() -> str:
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


def reset_winsock() -> str:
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
    active: RegistryValue | None
    backup: RegistryValue | None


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


def startup_items() -> list[tuple[str, StartupItem]]:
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


def change_startup(item: StartupItem, enable: bool) -> None:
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


def startup_snapshot() -> tuple[list[tuple[str, StartupItem]], list[str]]:
    services = []
    for name in ("DiagTrack", "wuauserv", "bits", "DoSvc"):
        try:
            service = psutil.win_service_get(name)
            services.append(f"{service.display_name()}  {service.status()}  ({service.start_type()})")
        except (OSError, psutil.Error) as exc:
            LOG.warning("Could not read service %s — %s", name, exc)
    return startup_items(), services
