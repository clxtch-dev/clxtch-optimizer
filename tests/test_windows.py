"""Windows checks using disposable files, isolated registry keys, and a child process."""

import ctypes as ct
import os
import subprocess
import sys
import unittest
import winreg
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import psutil

from optimizer import cleanup, processes, settings
from optimizer.core import LOG


class CleanupTests(unittest.TestCase):
    def test_cleanup_rechecks_identity_and_leaves_locked_files_and_junctions(self):
        with TemporaryDirectory(prefix="clxtch-test-") as temp:
            keep = Path(temp) / "keep"
            target = Path(temp) / "cache"
            keep.mkdir()
            target.mkdir()
            outside = keep / "outside"
            outside.write_bytes(b"preserve")
            os.link(outside, target / "hardlink")
            junction = target / "junction"
            subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(keep)],
                           check=True, capture_output=True)
            eligible, replaced, locked = (target / name for name in ("eligible", "replaced", "locked"))
            for path in (eligible, replaced, locked):
                path.write_bytes(b"x" * 32_768)

            with locked.open("rb"), ExitStack() as stack:
                plan = cleanup.Scan(("browser",), totals={"browser": 0})
                cleanup.lock_parents(target, stack)
                with self.assertLogs(LOG, level="WARNING"):
                    cleanup.scan_directory(plan, "browser", target, float("inf"))
            self.assertEqual({entry.path for entry in plan.files}, {eligible, replaced})
            self.assertEqual(plan.skipped, 3)
            replaced.unlink()
            replaced.write_bytes(b"new content")
            with locked.open("rb"), self.assertLogs(LOG, level="WARNING"):
                cleanup.clean_preview(plan)
            self.assertFalse(eligible.exists())
            self.assertEqual(replaced.read_bytes(), b"new content")
            self.assertEqual(outside.read_bytes(), b"preserve")
            self.assertTrue(locked.exists())


class RegistryTests(unittest.TestCase):
    def test_startup_and_tweak_backups_preserve_values_and_types(self):
        base = r"Software\clxtch-test-" + uuid4().hex
        run, backup, journal, preference = [base + "\\" + name for name in ("Run", "Backup", "Tweaks", "Preference")]
        with patch.multiple(settings, RUN_KEY=run, DISABLED_KEY=backup, STATE_KEY=journal):
            try:
                original = (r"%SystemRoot%\test.exe", winreg.REG_EXPAND_SZ)
                active = settings.StartupItem("HKCU", settings.NATIVE_VIEW, "fixture", original, None)
                inactive = settings.StartupItem("HKCU", settings.NATIVE_VIEW, "fixture", None, original)
                settings.write_value(settings.HKCU, run, "fixture", original)
                settings.change_startup(active, False)
                self.assertIsNone(settings.read_value(settings.HKCU, run, "fixture"))
                self.assertEqual(settings.read_value(settings.HKCU, backup, "fixture"), original)
                settings.change_startup(inactive, True)
                self.assertEqual(settings.read_value(settings.HKCU, run, "fixture"), original)
                self.assertIsNone(settings.read_value(settings.HKCU, backup, "fixture"))
                binary = (b"\x03\x05", winreg.REG_BINARY)
                settings.write_value(settings.HKCU, preference, "Example", binary)
                with patch.object(settings, "registry_targets", return_value=[("HKCU", preference, "Example", 1)]):
                    settings.change_tweak("background", True)
                    self.assertEqual(settings.tweak_state("background"), (True, True))
                    settings.change_tweak("background", False)
                    self.assertEqual(settings.tweak_state("background"), (False, False))
                self.assertEqual(settings.read_value(settings.HKCU, preference, "Example"), binary)
            finally:
                for key in (run, backup, journal, preference, base):
                    try:
                        winreg.DeleteKeyEx(settings.HKCU, key, settings.NATIVE_VIEW)
                    except FileNotFoundError:
                        pass


class ProcessTests(unittest.TestCase):
    def test_empty_batch_does_not_call_operation(self):
        self.assertEqual(processes.batch_apps([], self.fail, "RAM trim"), "RAM trim · no apps selected")

    def test_working_set_cpu_cap_priority_and_restore(self):
        worker = ("import sys; data = bytearray(32*1024*1024); data[::4096] = b'x'*8192; "
                  "print('ready', flush=True); sys.stdin.read()")
        with subprocess.Popen([sys._base_executable, "-c", worker], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as child:
            controls = processes.ResourceControls()
            try:
                self.assertEqual(child.stdout.readline().strip(), "ready")
                app = next(entry for entry in controls.snapshot() if entry.pid == child.pid)
                self.assertGreaterEqual(app.memory, 32 * 1024 * 1024)
                controls.trim(app)
                process = psutil.Process(child.pid)
                self.assertLess(process.memory_info().rss, app.memory)
                process.nice(psutil.NORMAL_PRIORITY_CLASS)
                controls.set_background(app)
                self.assertEqual(process.nice(), psutil.BELOW_NORMAL_PRIORITY_CLASS)
                controls.cap(app, 7)
                job = controls.jobs[app.identity].handle
                rate = processes.CpuRate()
                self.assertTrue(processes.QUERY_JOB(job, processes.CPU_RATE_CONTROL, ct.byref(rate),
                                               ct.sizeof(rate), None))
                self.assertEqual((rate.flags, rate.rate), (5, 700))
                controls.restore_app(app.identity)
                self.assertTrue(processes.QUERY_JOB(job, processes.CPU_RATE_CONTROL, ct.byref(rate),
                                               ct.sizeof(rate), None))
                self.assertEqual(rate.flags, 0)
                self.assertEqual(process.nice(), psutil.NORMAL_PRIORITY_CLASS)
                self.assertIsNone(child.poll())
            finally:
                child.terminate()
                child.wait(timeout=5)
                controls.restore_all(close_handles=True)

    def test_batch_continues_after_one_app_exits(self):
        gone = processes.RunningApp(1, 1, "exited fixture")
        live = processes.RunningApp(2, 2, "live fixture")
        seen = []

        def operate(app):
            if app == gone:
                raise ValueError("Process exited")
            seen.append(app)
            return "Done"

        with self.assertLogs(LOG, level="WARNING"):
            summary = processes.batch_apps([gone, live], operate, "RAM trim")
        self.assertEqual(seen, [live])
        self.assertIn("1 completed · 1 skipped", summary)
