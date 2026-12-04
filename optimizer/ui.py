"""CustomTkinter desktop application and worker dispatch."""

import ctypes as ct
import logging
import threading
import tkinter as tk
from collections.abc import Callable
from dataclasses import dataclass
from queue import Empty, Queue
from tkinter import messagebox, ttk
from typing import Any, TypeVar

import customtkinter as ctk
import psutil

from .cleanup import CATEGORIES, Scan, clean_preview, scan_cleanup, smart_boost
from .core import APP, COPYRIGHT, LOG, VERSION, size_text
from .monitor import hardware, telemetry
from .processes import ResourceControls, RunningApp, batch_apps, reduce_standby_ram
from .settings import (
    TWEAKS,
    all_tweak_states,
    change_startup,
    change_tweak,
    reset_winsock,
    restore_point,
    startup_snapshot,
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
Result = TypeVar("Result")


@dataclass(frozen=True)
class OperationResult:
    description: str
    value: Any
    error: str | None
    success: Callable[[Any], None] | None
    refresh: Callable[[], None] | None


class QueueLog(logging.Handler):
    def __init__(self, messages):
        super().__init__()
        self.messages = messages
        self.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-7s  %(message)s", "%H:%M:%S"))

    def emit(self, record):
        self.messages.put(self.format(record))


class Optimizer(ctk.CTk):
    def __init__(self, admin: bool) -> None:
        super().__init__(fg_color=BG)
        self.title(APP)
        self.geometry("1100x740")
        self.minsize(850, 610)
        self.admin = admin
        self.busy = False
        self.stop = threading.Event()
        self.messages: Queue[str] = Queue()
        self.results: Queue[OperationResult] = Queue()
        self.metrics: Queue[tuple[tuple[str, float | None], ...]] = Queue(maxsize=1)
        self.handler = QueueLog(self.messages)
        LOG.setLevel(logging.INFO)
        LOG.addHandler(self.handler)
        self.actions = []
        self.resources = ResourceControls()
        self.app_rows: dict[str, RunningApp] = {}
        self.running_apps: list[RunningApp] = []
        self.changed_apps = 0
        self.pages, self.navigation, self.tweak_switches = {}, {}, {}
        self.loaded = set()
        self.scan: Scan | None = None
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

    def selected_apps(self, running: bool = False) -> list[RunningApp]:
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

    def show_apps(self, apps: list[RunningApp]) -> None:
        selected = {app.identity for app in self.selected_apps()}
        self.running_apps = apps
        self.changed_apps = sum(bool(app.cap or app.background) for app in apps)
        rows = self.app_table.get_children()
        if rows:
            self.app_table.delete(*rows)
        self.app_rows.clear()
        key, descending = self.app_sort
        query = self.app_query.get().strip().casefold()
        if query.isdecimal():
            visible = [app for app in apps if query == str(app.pid)]
        else:
            visible = [app for app in apps if query in app.name.casefold()]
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

    def start_job(
        self,
        description: str,
        function: Callable[[], Result],
        success: Callable[[Result], None] | None = None,
        refresh: Callable[[], None] | None = None,
    ) -> None:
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
            self.results.put(OperationResult(description, result, error, success, refresh))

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
            outcome = self.results.get_nowait()
        except Empty:
            pass
        else:
            self.busy = False
            self.progress.stop()
            self.progress.grid_remove()
            if outcome.error is not None:
                self.status.configure(text=f"{outcome.description} failed")
                messagebox.showerror(APP, outcome.error, parent=self)
                if outcome.description == "Reading hardware":
                    self.show_hardware(dict.fromkeys(self.hardware_labels, "Unavailable"))
            elif outcome.success:
                outcome.success(outcome.value)
                if self.stop.is_set():
                    return
            else:
                message = outcome.value if isinstance(outcome.value, str) else "Operation complete"
                self.status.configure(text=message)
            if outcome.refresh:
                outcome.refresh()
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
