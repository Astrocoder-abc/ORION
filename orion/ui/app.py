"""Native Tkinter command centre and explicitly user-invoked offline workbench.
Assessment actions go through Application; the workbench analyzes supplied data locally.
"""
from __future__ import annotations

import time
import subprocess
import sys
from pathlib import Path
import tkinter as tk
from tkinter import font as tkfont
from tkinter import filedialog, messagebox, simpledialog, ttk

from .. import __version__
from ..core import health as H
from ..core.application import Application
from ..evidence.models import SEVERITY_ORDER

BG, PANEL, EDGE = "#0b0e11", "#12171c", "#1f2933"
FG, DIM = "#c9d4dc", "#6b7a86"
CYAN, TEAL, BLUE = "#22d3ee", "#14b8a6", "#3b82f6"
GOOD, WARN, BAD = "#34d399", "#f59e0b", "#ef4444"
STATE_COLOR = {H.OK: GOOD, H.STARTING: BLUE, H.UNAVAILABLE: WARN, H.ERROR: BAD}
SEV_COLOR = {"critical": BAD, "high": BAD, "medium": WARN, "low": CYAN, "info": DIM}


class OrionWindow(tk.Tk):
    def __init__(self, app: Application) -> None:
        super().__init__()
        self.app = app
        self.title("Orion")
        self.geometry("1180x720")
        self.minsize(760, 480)
        self.configure(bg=BG)
        self._history: list = []
        self._hist_pos = 0
        self._voice_state = "idle"
        self._mono = self._pick_font()
        self._style()
        self._build()
        self._bindings()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self._apply_mode(app.config.minimal_mode)
        self._refresh_all()
        self._write(f"Orion {__version__} ready. Type 'help', or press Ctrl+L to talk.", "dim")
        self.after(50, self._poll)

    # -- construction ----------------------------------------------------
    def _pick_font(self) -> tkfont.Font:
        families = set(tkfont.families())
        for name in ("Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Menlo", "Courier New"):
            if name in families:
                return tkfont.Font(family=name, size=10)
        return tkfont.nametofont("TkFixedFont")

    def _style(self) -> None:
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("TFrame", background=BG)
        s.configure("TButton", background=PANEL, foreground=CYAN, bordercolor=EDGE, focusthickness=0,
                    padding=(10, 5), font=self._mono)
        s.map("TButton", background=[("active", EDGE), ("disabled", BG)], foreground=[("disabled", DIM)])
        s.configure("Stop.TButton", background=BAD, foreground="white")
        s.map("Stop.TButton", background=[("active", "#b91c1c")])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=DIM, padding=(14, 6), font=self._mono)
        s.map("TNotebook.Tab", background=[("selected", EDGE)], foreground=[("selected", CYAN)])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=24,
                    bordercolor=EDGE, font=self._mono)
        s.configure("Treeview.Heading", background=EDGE, foreground=CYAN, font=self._mono)
        s.map("Treeview", background=[("selected", "#164e63")])

    def _text(self, parent, **kw) -> tk.Text:
        t = tk.Text(parent, bg=PANEL, fg=FG, font=self._mono, wrap="word", relief="flat", state="disabled",
                    padx=10, pady=8, insertbackground=CYAN, highlightthickness=1, highlightbackground=EDGE, **kw)
        for tag, color in (("info", FG), ("user", CYAN), ("warn", WARN), ("error", BAD), ("dim", DIM)):
            t.tag_configure(tag, foreground=color)
        return t

    def _tree(self, parent, cols, widths, height=8) -> ttk.Treeview:
        tv = ttk.Treeview(parent, columns=[c for c, _ in cols], show="headings", height=height, selectmode="browse")
        for (cid, label), w in zip(cols, widths):
            tv.heading(cid, text=label)
            tv.column(cid, width=w, anchor="w", stretch=(cid == cols[-1][0]))
        for sev, col in SEV_COLOR.items():
            tv.tag_configure(sev, foreground=col)
        return tv

    def _build(self) -> None:
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(header, text="ORION", fg=CYAN, bg=BG, font=(self._mono.actual("family"), 18, "bold")).pack(side="left")
        tk.Label(header, text="  security assessment platform", fg=DIM, bg=BG, font=self._mono).pack(side="left")
        self.estop_btn = ttk.Button(header, text="■ EMERGENCY STOP", style="Stop.TButton", command=self._estop)
        self.estop_btn.pack(side="right")
        self.clock = tk.Label(header, fg=DIM, bg=BG, font=self._mono)
        self.clock.pack(side="right", padx=14)
        self.banner = tk.Label(self, text="", fg="white", bg=BAD, font=self._mono)

        self.body = tk.Frame(self, bg=BG)
        self.body.pack(fill="both", expand=True, padx=14)
        self.body.columnconfigure(0, weight=1)
        self.body.rowconfigure(0, weight=1)
        self.tabs = ttk.Notebook(self.body)
        self.tabs.grid(row=0, column=0, sticky="nsew")
        self._build_console()
        self._build_assessment()
        self._build_findings()
        self._build_tools()
        self._build_workbench()
        self._build_reports()

        self.side = tk.Frame(self.body, bg=PANEL, width=260, highlightbackground=EDGE, highlightthickness=1)
        self.side.grid(row=0, column=1, sticky="ns", padx=(10, 0))
        self.side.grid_propagate(False)
        tk.Label(self.side, text="COMPONENTS", fg=DIM, bg=PANEL, font=self._mono).pack(anchor="w", padx=12, pady=(10, 4))
        self.health_box = tk.Frame(self.side, bg=PANEL)
        self.health_box.pack(fill="x", padx=12)

        bottom = tk.Frame(self, bg=BG)
        bottom.pack(fill="x", padx=14, pady=(8, 12))
        self.partial = tk.Label(bottom, text="", fg=TEAL, bg=BG, font=self._mono, anchor="w")
        self.partial.pack(fill="x")
        row = tk.Frame(bottom, bg=BG)
        row.pack(fill="x", pady=(4, 0))
        self.entry = tk.Entry(row, bg=PANEL, fg=FG, insertbackground=CYAN, relief="flat", font=self._mono,
                              highlightthickness=1, highlightbackground=EDGE, highlightcolor=CYAN)
        self.entry.pack(side="left", fill="x", expand=True, ipady=7)
        ttk.Button(row, text="Send", command=self._send).pack(side="left", padx=(8, 0))
        self.listen_btn = ttk.Button(row, text="● Listen", command=self._toggle_listen)
        self.listen_btn.pack(side="left", padx=(8, 0))
        self.speech_btn = ttk.Button(row, text="Speech", command=self._toggle_speech)
        self.speech_btn.pack(side="left", padx=(8, 0))
        self.entry.focus_set()

    def _build_console(self) -> None:
        f = tk.Frame(self.tabs, bg=BG)
        self.tabs.add(f, text="Console")
        self.console = self._text(f)
        sb = ttk.Scrollbar(f, command=self.console.yview)
        self.console.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.console.pack(fill="both", expand=True)

    def _build_assessment(self) -> None:
        f = tk.Frame(self.tabs, bg=BG)
        self.tabs.add(f, text="Assessment")
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", pady=(8, 4))
        for label, cmd in (("New…", self._new_assessment), ("Add target…", lambda: self._scope_dialog(False)),
                           ("Exclude…", lambda: self._scope_dialog(True)), ("Confirm authorization", self._authorize),
                           ("Plan", lambda: self.app.submit_command("plan", "ui")),
                           ("Start", lambda: self.app.submit_command("start assessment", "ui")),
                           ("Retest", lambda: self.app.submit_command("retest", "ui"))):
            ttk.Button(bar, text=label, command=cmd).pack(side="left", padx=(0, 6))
        self.scope_text = self._text(f, height=9)
        self.scope_text.pack(fill="x", pady=4)
        tk.Label(f, text="PENDING APPROVALS", fg=DIM, bg=BG, font=self._mono).pack(anchor="w", pady=(6, 2))
        self.appr_tree = self._tree(f, [("id", "ID"), ("desc", "Action")], [80, 600], 3)
        self.appr_tree.pack(fill="x")
        ab = tk.Frame(f, bg=BG)
        ab.pack(fill="x", pady=4)
        ttk.Button(ab, text="Approve", command=lambda: self._resolve(True)).pack(side="left", padx=(0, 6))
        ttk.Button(ab, text="Deny", command=lambda: self._resolve(False)).pack(side="left")
        tk.Label(f, text="TASKS", fg=DIM, bg=BG, font=self._mono).pack(anchor="w", pady=(6, 2))
        self.task_tree = self._tree(f, [("id", "ID"), ("name", "Task"), ("state", "State"), ("msg", "Detail")],
                                    [60, 280, 90, 400], 5)
        self.task_tree.pack(fill="both", expand=True)
        ttk.Button(f, text="Cancel selected task", command=self._cancel_task).pack(anchor="w", pady=4)

    def _build_findings(self) -> None:
        f = tk.Frame(self.tabs, bg=BG)
        self.tabs.add(f, text="Findings")
        filters = tk.Frame(f, bg=BG)
        filters.pack(fill="x", pady=(8, 0))
        tk.Label(filters, text="FILTER", fg=DIM, bg=BG, font=self._mono).pack(side="left", padx=(0, 6))
        self.find_query = tk.StringVar()
        search = tk.Entry(filters, textvariable=self.find_query, bg=PANEL, fg=FG, insertbackground=CYAN,
                          relief="flat", font=self._mono, width=18)
        search.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        self.find_severity = tk.StringVar(value="All severities")
        severity = ttk.Combobox(filters, textvariable=self.find_severity, state="readonly", width=15,
                                values=("All severities", *SEVERITY_ORDER))
        severity.pack(side="left", padx=(0, 6))
        self.find_count = tk.StringVar(value="0 findings")
        tk.Label(filters, textvariable=self.find_count, fg=DIM, bg=BG, font=self._mono).pack(side="left")
        self.find_tree = self._tree(f, [("id", "ID"), ("sev", "Severity"), ("conf", "Confidence"),
                                        ("status", "Validation"), ("asset", "Asset"), ("title", "Title")],
                                    [70, 80, 90, 130, 240, 360], 10)
        self.find_tree.pack(fill="x", pady=(8, 4))
        self.find_tree.bind("<<TreeviewSelect>>", self._on_finding)
        self.find_query.trace_add("write", lambda *_: self._refresh_findings())
        severity.bind("<<ComboboxSelected>>", lambda _e: self._refresh_findings())
        self.detail = self._text(f)
        self.detail.pack(fill="both", expand=True)

    def _build_tools(self) -> None:
        f = tk.Frame(self.tabs, bg=BG)
        self.tabs.add(f, text="Tools")
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", pady=(8, 4))
        ttk.Button(bar, text="Re-detect tools", command=self.app.redetect_tools_async).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Wordlist Studio", command=self._wordlist_studio).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Improvement plan", command=lambda: self.app.submit_command("improvement plan", "ui")).pack(side="left")
        offline = tk.Frame(f, bg=BG)
        offline.pack(fill="x", pady=(0, 4))
        ttk.Button(offline, text="Open offline workbench →", command=lambda: self.tabs.select(self.workbench_tab)).pack(side="left")
        tk.Label(offline, text="  Local analysis · no network", fg=DIM, bg=BG, font=self._mono).pack(side="left")
        self.tool_tree = self._tree(f, [("name", "Tool"), ("state", "State"), ("adapter", "Adapter"),
                                        ("license", "License"), ("note", "Notes")], [110, 230, 70, 190, 360], 12)
        self.tool_tree.pack(fill="both", expand=True)

    def _wordlist_studio(self) -> None:
        # A separate process keeps its Tk theme and optional microphone independent.
        try:
            subprocess.Popen([sys.executable, str(Path(__file__).resolve().parents[2] / "main.py"), "wordlist-gui"])
        except OSError as exc:
            messagebox.showerror("Wordlist Studio", str(exc), parent=self)

    def _build_workbench(self) -> None:
        from ..tools.workbench import TOOLS
        f = tk.Frame(self.tabs, bg=BG)
        self.workbench_tab = f
        self.tabs.add(f, text="Workbench")
        heading = tk.Frame(f, bg=BG)
        heading.pack(fill="x", pady=(10, 4))
        tk.Label(heading, text="OFFLINE WORKBENCH", fg=CYAN, bg=BG,
                 font=(self._mono.actual("family"), 13, "bold")).pack(side="left")
        tk.Label(heading, text="  /  LOCAL ONLY", fg=TEAL, bg=BG, font=self._mono).pack(side="left")
        tk.Label(f, text="Review supplied data without connecting to a target. Results are advisory, not assessment findings.",
                 fg=DIM, bg=BG, font=self._mono, anchor="w", justify="left", wraplength=800).pack(fill="x", pady=(0, 8))
        toolbar = tk.Frame(f, bg=BG)
        toolbar.pack(fill="x", pady=(0, 4))
        self.workbench_tool = tk.StringVar(value=TOOLS[0].name)
        picker = ttk.Combobox(toolbar, textvariable=self.workbench_tool, values=[tool.name for tool in TOOLS],
                              state="readonly", width=18)
        picker.pack(side="left", padx=(0, 6))
        picker.bind("<<ComboboxSelected>>", self._workbench_select)
        ttk.Button(toolbar, text="Open file…", command=self._workbench_load).pack(side="left", padx=(0, 6))
        ttk.Button(toolbar, text="Analyze", command=self._workbench_analyze).pack(side="left", padx=(0, 6))
        ttk.Button(toolbar, text="Clear", command=self._workbench_clear).pack(side="left")
        self.workbench_hint = tk.StringVar()
        tk.Label(f, textvariable=self.workbench_hint, fg=TEAL, bg=BG, font=self._mono,
                 anchor="w", justify="left", wraplength=800).pack(fill="x", pady=(0, 6))
        panes = tk.PanedWindow(f, orient="vertical", bg=EDGE, sashwidth=5, relief="flat", borderwidth=0)
        panes.pack(fill="both", expand=True)
        input_panel = tk.Frame(panes, bg=BG)
        result_panel = tk.Frame(panes, bg=BG)
        panes.add(input_panel, minsize=90)
        panes.add(result_panel, minsize=90)
        tk.Label(input_panel, text="INPUT  /  paste or open a file", fg=DIM, bg=BG, font=self._mono).pack(anchor="w")
        input_frame = tk.Frame(input_panel, bg=BG)
        input_frame.pack(fill="both", expand=True, pady=(4, 6))
        self.workbench_input = tk.Text(input_frame, height=6, bg=PANEL, fg=FG, insertbackground=CYAN,
                                       relief="flat", font=self._mono, wrap="word", padx=10, pady=8,
                                       undo=False, highlightthickness=1, highlightbackground=EDGE)
        input_scroll = ttk.Scrollbar(input_frame, command=self.workbench_input.yview)
        self.workbench_input.configure(yscrollcommand=input_scroll.set)
        input_scroll.pack(side="right", fill="y")
        self.workbench_input.pack(fill="both", expand=True)
        self.workbench_input.bind("<Control-Return>", self._workbench_analyze)
        tk.Label(result_panel, text="RESULT  /  read-only", fg=DIM, bg=BG, font=self._mono).pack(anchor="w", pady=(6, 0))
        result_frame = tk.Frame(result_panel, bg=BG)
        result_frame.pack(fill="both", expand=True, pady=(4, 0))
        self.workbench_result = self._text(result_frame, height=6)
        result_scroll = ttk.Scrollbar(result_frame, command=self.workbench_result.yview)
        self.workbench_result.configure(yscrollcommand=result_scroll.set)
        result_scroll.pack(side="right", fill="y")
        self.workbench_result.pack(fill="both", expand=True)
        self.workbench_status = tk.StringVar(value="Ready · Ctrl+Enter to analyze · Clear removes the visible input")
        tk.Label(f, textvariable=self.workbench_status, fg=DIM, bg=BG, font=self._mono,
                 anchor="w", justify="left", wraplength=800).pack(fill="x", pady=(6, 0))
        self._workbench_select()

    def _workbench_select(self, _event=None) -> None:
        from ..tools.workbench import BY_NAME
        tool = BY_NAME[self.workbench_tool.get()]
        self.workbench_hint.set(f"{tool.hint}  Limit: {tool.max_bytes:,} bytes.")
        self._set(self.workbench_result, "")
        self.workbench_status.set("Tool selected · input retained · Ctrl+Enter to analyze")

    def _workbench_clear(self) -> None:
        self.workbench_input.delete("1.0", "end")
        self._set(self.workbench_result, "")
        self.workbench_status.set("Ready · Ctrl+Enter to analyze · Input is not saved by Orion")

    def _workbench_load(self) -> None:
        from ..offline_cli import read_bounded
        from ..tools.workbench import BY_NAME
        tool = BY_NAME[self.workbench_tool.get()]
        path = filedialog.askopenfilename(parent=self, title=f"Open {tool.name} input")
        if not path:
            return
        try:
            text = read_bounded(path, tool.max_bytes)
        except (OSError, UnicodeError, ValueError) as exc:
            messagebox.showerror("Cannot open input", str(exc), parent=self)
            return
        self.workbench_input.delete("1.0", "end")
        self.workbench_input.insert("1.0", text)
        self._set(self.workbench_result, "")
        self.workbench_status.set("File loaded locally. Select Analyze to review it.")

    def _workbench_analyze(self, _event=None) -> str:
        from ..tools.workbench import BY_NAME, analyze
        tool = BY_NAME[self.workbench_tool.get()]
        try:
            result = analyze(tool, self.workbench_input.get("1.0", "end-1c"))
        except (ValueError, UnicodeError) as exc:
            self._set(self.workbench_result, f"Cannot analyze input: {exc}")
            self.workbench_status.set("Check the input and try again. Nothing was sent over the network.")
        else:
            self._set(self.workbench_result, result)
            self.workbench_status.set("Analysis complete · advisory only · input remains visible until cleared")
        return "break"

    def _build_reports(self) -> None:
        f = tk.Frame(self.tabs, bg=BG)
        self.tabs.add(f, text="Reports")
        ttk.Button(f, text="Generate report", command=lambda: self.app.submit_command("generate report", "ui")).pack(anchor="w", pady=(8, 4))
        self.report_tree = self._tree(f, [("file", "Report")], [900], 5)
        self.report_tree.pack(fill="x")
        self.report_tree.bind("<<TreeviewSelect>>", self._on_report)
        self.report_text = self._text(f)
        self.report_text.pack(fill="both", expand=True, pady=(4, 0))

    def _bindings(self) -> None:
        self.entry.bind("<Return>", lambda e: self._send())
        self.entry.bind("<Up>", lambda e: self._history_step(-1))
        self.entry.bind("<Down>", lambda e: self._history_step(1))
        self.bind("<Control-l>", lambda e: self._toggle_listen())
        self.bind("<Control-m>", lambda e: self._toggle_speech())
        self.bind("<Control-Shift-X>", lambda e: self._estop())
        self.bind("<Escape>", lambda e: (self.app.voice.stop_listening(), self.app.speaker.interrupt()))

    # -- actions ---------------------------------------------------------
    def _send(self) -> None:
        text = self.entry.get().strip()
        self.entry.delete(0, "end")
        if text:
            self._history.append(text)
            self._hist_pos = len(self._history)
            self.app.submit_command(text, "typed")

    def _history_step(self, delta: int) -> str:
        if self._history:
            self._hist_pos = max(0, min(len(self._history), self._hist_pos + delta))
            self.entry.delete(0, "end")
            if self._hist_pos < len(self._history):
                self.entry.insert(0, self._history[self._hist_pos])
        return "break"

    def _toggle_listen(self) -> None:
        if self.app.voice.listening:
            self.app.voice.stop_listening()
        else:
            ok, msg = self.app.voice.start_listening()
            if not ok:
                self._write(msg, "warn")

    def _toggle_speech(self) -> None:
        self.app.set_muted(not self.app.config.speech_muted)

    def _estop(self) -> None:
        self.app.submit_command("emergency stop", "ui")

    def _new_assessment(self) -> None:
        obj = simpledialog.askstring("New assessment", "Objective:", parent=self)
        if obj:
            self.app.submit_command(f"new assessment {obj}", "ui")

    def _scope_dialog(self, exclude: bool) -> None:
        t = simpledialog.askstring("Scope", "Target (path, IP, CIDR, hostname or *.domain):", parent=self)
        if t:
            self.app.submit_command(f"scope {'exclude' if exclude else 'add'} {t}", "ui")

    def _authorize(self) -> None:
        a = self.app.assessments.current
        if a is None:
            self._write("Create an assessment first.", "warn")
            return
        targets = "\n".join(f"  • {t}" for t in a.scope.authorized) or "  (none)"
        if messagebox.askyesno("Confirm authorization",
                               f"I confirm I own, or have explicit written permission to assess, these targets:\n\n{targets}\n\n"
                               "Orion will only act inside this scope.", parent=self):
            self.app.submit_command("confirm authorization", "ui")

    def _selected(self, tree) -> str:
        sel = tree.selection()
        return tree.item(sel[0])["values"][0] if sel else ""

    def _resolve(self, approve: bool) -> None:
        sel = self._selected(self.appr_tree)
        self.app.submit_command(f"{'approve' if approve else 'deny'} {sel}".strip(), "ui")

    def _cancel_task(self) -> None:
        tid = self._selected(self.task_tree)
        if tid and self.app.tasks.cancel(str(tid)):
            self._write(f"Cancellation requested for {tid}.", "dim")

    def _on_finding(self, _e=None) -> None:
        fid = self._selected(self.find_tree)
        if fid:
            self._set(self.detail, "Loading…")
            self.app.explain_async(str(fid))

    def _on_report(self, _e=None) -> None:
        name = self._selected(self.report_tree)
        for p in self.app.list_reports():
            if p.name == name:
                self._set(self.report_text, p.read_text(encoding="utf-8")[:40000])

    # -- rendering -------------------------------------------------------
    def _set(self, widget: tk.Text, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text, "info")
        widget.configure(state="disabled")

    def _write(self, text: str, tag: str = "info") -> None:
        c = self.console
        c.configure(state="normal")
        c.insert("end", f"{time.strftime('%H:%M:%S')}  ", "dim")
        c.insert("end", text + "\n", tag)
        if int(c.index("end-1c").split(".")[0]) > 2000:
            c.delete("1.0", "500.0")
        c.configure(state="disabled")
        c.see("end")

    def _refresh_all(self) -> None:
        for fn in (self._refresh_health, self._refresh_buttons, self._refresh_assessment, self._refresh_approvals,
                   self._refresh_tasks, self._refresh_findings, self._refresh_tools, self._refresh_reports, self._refresh_estop):
            fn()

    def _refresh_health(self) -> None:
        for child in self.health_box.winfo_children():
            child.destroy()
        for comp in self.app.health.snapshot():
            row = tk.Frame(self.health_box, bg=PANEL)
            row.pack(fill="x", pady=3)
            tk.Label(row, text="●", fg=STATE_COLOR.get(comp.state, DIM), bg=PANEL).pack(side="left")
            tk.Label(row, text=comp.name, fg=FG, bg=PANEL, font=self._mono).pack(side="left", padx=6)
            tk.Label(row, text=comp.state, fg=DIM, bg=PANEL, font=self._mono).pack(side="right")
            tk.Label(self.health_box, text=comp.detail, fg=DIM, bg=PANEL, font=self._mono, wraplength=232,
                     justify="left", anchor="w").pack(fill="x")

    def _refresh_buttons(self) -> None:
        labels = {"listening": "■ Stop", "loading": "… Loading"}
        self.listen_btn.configure(text=labels.get(self._voice_state, "● Listen"),
                                  state="normal" if self.app.voice.available else "disabled")
        self.speech_btn.configure(text="Speech: off" if self.app.config.speech_muted else "Speech: on",
                                  state="normal" if self.app.speaker.available else "disabled")

    def _refresh_assessment(self) -> None:
        a = self.app.assessments.current
        if a is None:
            self._set(self.scope_text, "No assessment yet. Press New… or type: new assessment <objective>")
            return
        s = a.scope
        auth = f"confirmed {a.authorized_at} via {a.authorized_via}" if a.authorized else "NOT confirmed: nothing can run"
        fs = self.app.store.findings(a.id)
        self._set(self.scope_text,
                  f"{a.id}   status: {a.status}\nObjective: {a.objective}\nAuthorization: {auth}\n"
                  f"Authorized targets: {', '.join(s.authorized) or '(none)'}\nExcluded: {', '.join(s.excluded) or '(none)'}\n"
                  f"Permitted categories: {', '.join(s.categories)}\n"
                  f"Findings: {len(fs)}   checks run: {len(self.app.store.checks(a.id))}")

    def _fill(self, tree, rows) -> None:
        for i in tree.get_children():
            tree.delete(i)
        for values, tags in rows:
            tree.insert("", "end", values=values, tags=tags)

    def _refresh_approvals(self) -> None:
        self._fill(self.appr_tree, [((p.id, p.description), ()) for p in self.app.approvals.pending()])

    def _refresh_tasks(self) -> None:
        self._fill(self.task_tree, [((t.id, t.name, t.state + (" (cancel requested)" if t.cancel_requested and not t.done else ""),
                                      t.message[:120]), ()) for t in self.app.tasks.list()[-30:]])

    def _refresh_findings(self) -> None:
        a = self.app.assessments.current
        fs = sorted(self.app.store.findings(a.id), key=lambda f: (SEVERITY_ORDER.index(f.severity), f.id)) if a else []
        total = len(fs)
        query = self.find_query.get().strip().casefold()
        severity = self.find_severity.get()
        fs = [f for f in fs if (severity == "All severities" or f.severity == severity)
              and (not query or query in " ".join((f.id, f.title, f.asset, f.status)).casefold())]
        self.find_count.set(f"{len(fs)}/{total}")
        selected = str(self._selected(self.find_tree))
        self._fill(self.find_tree, [((f.id, f.severity, f.confidence, f.status.replace("_", " "), f.asset, f.title), (f.severity,))
                                    for f in fs])
        for item in self.find_tree.get_children():
            if str(self.find_tree.item(item)["values"][0]) == selected:
                self.find_tree.selection_set(item)
                break
        else:
            self._set(self.detail, "")
        self._refresh_assessment()

    def _refresh_tools(self) -> None:
        self._fill(self.tool_tree, [((s.spec.name, s.summary(), "yes" if s.spec.adapter else "no", s.spec.license,
                                      s.error or ", ".join(s.spec.tasks)), ()) for s in self.app.registry.snapshot()])

    def _refresh_reports(self) -> None:
        self._fill(self.report_tree, [((p.name,), ()) for p in self.app.list_reports()[:50]])

    def _refresh_estop(self) -> None:
        if self.app.estop.active:
            self.banner.configure(text=f"  EMERGENCY STOP ACTIVE: new actions are blocked ({self.app.estop.reason}). "
                                       "Type 'resume operations' to continue.  ")
            self.banner.pack(fill="x", padx=14, before=self.body)
        else:
            self.banner.pack_forget()

    def _apply_mode(self, minimal: bool) -> None:
        self.side.grid_remove() if minimal else self.side.grid()

    def _poll(self) -> None:
        for ev in self.app.bus.drain():
            try:
                self._handle(ev)
            except Exception:
                self.app.log.exception("UI event failed: %s", ev.kind)
        self.clock.configure(text=time.strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(50, self._poll)

    def _handle(self, ev) -> None:
        kind, d = ev.kind, ev.data
        if kind == "console":
            tag, text = d.get("level", "info"), d["text"]
            if tag == "user":
                text = f"[{d.get('source', 'typed')}] › {text}"
            self._write(text, tag)
        elif kind == "clear":
            self._set(self.console, "")
        elif kind == "health":
            self._refresh_health()
            self._refresh_buttons()
        elif kind == "voice_state":
            self._voice_state = d["state"]
            if d["state"] == "error":
                self._write(f"Voice error: {d['detail']}", "error")
            self._write({"listening": "Listening…", "idle": "Microphone off."}.get(d["state"], ""), "dim") \
                if d["state"] in ("listening", "idle") else None
            self._refresh_buttons()
        elif kind == "partial":
            self.partial.configure(text=f"… {d['text']}" if d["text"] else "")
        elif kind == "mode":
            self._apply_mode(d["minimal"])
        elif kind == "speech":
            self._refresh_buttons()
        elif kind in ("assessment", "findings"):
            self._refresh_findings()
            self._refresh_tasks()
        elif kind == "approvals":
            self._refresh_approvals()
        elif kind == "tasks":
            self._refresh_tasks()
        elif kind == "tools":
            self._refresh_tools()
        elif kind == "reports":
            self._refresh_reports()
        elif kind == "estop":
            self._refresh_estop()
        elif kind == "finding_detail":
            if d["id"] == self._selected(self.find_tree):
                self._set(self.detail, d["text"])
        elif kind == "quit":
            self.after(400, self.close)

    def close(self) -> None:
        self.app.shutdown()
        self.destroy()


def run() -> int:
    app = Application()
    try:
        app.start()
    except Exception as exc:  # a core failure must be visible, not hidden
        app.log.exception("Core failed to start")
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Orion failed to start", f"{exc}\n\nSee the log in:\n{app.data_dir / 'logs'}")
        return 1
    OrionWindow(app).mainloop()
    return 0
