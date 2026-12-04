"""Windows checks using disposable files, isolated registry keys, and a child process."""

from contextlib import ExitStack
import ctypes as ct
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4
import winreg

import psutil

import main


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
                plan = main.Scan(("browser",), totals={"browser": 0})
                main.lock_parents(target, stack)
                with self.assertLogs(main.LOG, level="WARNING"):
                    main.scan_directory(plan, "browser", target, float("inf"))
            self.assertEqual({entry.path for entry in plan.files}, {eligible, replaced})
            self.assertEqual(plan.skipped, 3)
            replaced.unlink()
            replaced.write_bytes(b"new content")
            with locked.open("rb"), self.assertLogs(main.LOG, level="WARNING"):
                main.clean_preview(plan)
            self.assertFalse(eligible.exists())
            self.assertEqual(replaced.read_bytes(), b"new content")
            self.assertEqual(outside.read_bytes(), b"preserve")
            self.assertTrue(locked.exists())


class RegistryTests(unittest.TestCase):
    def test_startup_and_tweak_backups_preserve_values_and_types(self):
        base = r"Software\clxtch-test-" + uuid4().hex
        run, backup, journal, preference = [base + "\\" + name for name in ("Run", "Backup", "Tweaks", "Preference")]
        with patch.multiple(main, RUN_KEY=run, DISABLED_KEY=backup, STATE_KEY=journal):
            try:
                original = (r"%SystemRoot%\test.exe", winreg.REG_EXPAND_SZ)
                active = main.StartupItem("HKCU", main.NATIVE_VIEW, "fixture", original, None)
                inactive = main.StartupItem("HKCU", main.NATIVE_VIEW, "fixture", None, original)
                main.write_value(main.HKCU, run, "fixture", original)
                main.change_startup(active, False)
                self.assertIsNone(main.read_value(main.HKCU, run, "fixture"))
                self.assertEqual(main.read_value(main.HKCU, backup, "fixture"), original)
                main.change_startup(inactive, True)
                self.assertEqual(main.read_value(main.HKCU, run, "fixture"), original)
                self.assertIsNone(main.read_value(main.HKCU, backup, "fixture"))
                binary = (b"\x03\x05", winreg.REG_BINARY)
                main.write_value(main.HKCU, preference, "Example", binary)
                with patch.object(main, "registry_targets", return_value=[("HKCU", preference, "Example", 1)]):
                    main.change_tweak("background", True)
                    self.assertEqual(main.tweak_state("background"), (True, True))
                    main.change_tweak("background", False)
                    self.assertEqual(main.tweak_state("background"), (False, False))
                self.assertEqual(main.read_value(main.HKCU, preference, "Example"), binary)
            finally:
                for key in (run, backup, journal, preference, base):
                    try:
                        winreg.DeleteKeyEx(main.HKCU, key, main.NATIVE_VIEW)
                    except FileNotFoundError:
                        pass


class ProcessTests(unittest.TestCase):
    def test_working_set_cpu_cap_priority_and_restore(self):
        worker = ("import sys; data = bytearray(32*1024*1024); data[::4096] = b'x'*8192; "
                  "print('ready', flush=True); sys.stdin.read()")
        with subprocess.Popen([sys._base_executable, "-c", worker], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as child:
            controls = main.ResourceControls()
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
                rate = main.CpuRate()
                self.assertTrue(main.QUERY_JOB(job, main.CPU_RATE_CONTROL, ct.byref(rate),
                                               ct.sizeof(rate), None))
                self.assertEqual((rate.flags, rate.rate), (5, 700))
                controls.restore_app(app.identity)
                self.assertTrue(main.QUERY_JOB(job, main.CPU_RATE_CONTROL, ct.byref(rate),
                                               ct.sizeof(rate), None))
                self.assertEqual(rate.flags, 0)
                self.assertEqual(process.nice(), psutil.NORMAL_PRIORITY_CLASS)
                self.assertIsNone(child.poll())
            finally:
                child.terminate()
                child.wait(timeout=5)
                controls.restore_all(close_handles=True)

    def test_batch_continues_after_one_app_exits(self):
        gone = main.RunningApp(1, 1, "exited fixture")
        live = main.RunningApp(2, 2, "live fixture")
        seen = []

        def operate(app):
            if app == gone:
                raise ValueError("Process exited")
            seen.append(app)
            return "Done"

        with self.assertLogs(main.LOG, level="WARNING"):
            summary = main.batch_apps([gone, live], operate, "RAM trim")
        self.assertEqual(seen, [live])
        self.assertIn("1 completed · 1 skipped", summary)
