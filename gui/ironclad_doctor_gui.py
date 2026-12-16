#!/usr/bin/env python3
"""IRONCLAD Doctor: a simple desktop window for the ironclad-doctor CLI.

All diagnosis, safety checks and fix logic stay in the Rust binary. This window
only runs its read-only `--json` commands and draws the results. Anything that
changes the system goes through ironclad-doctor's own fix engine:
  * "Fix safe steps for me" runs `fix --auto-safe` with no keyboard attached, so
    it can only run AUTO-SAFE steps; anything else is answered "No".
  * "Walk me through fixes" opens a terminal so you answer y/N for each step.
"""
import datetime as dt
import json
import os
import shlex
import shutil
import subprocess
import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

BIN = shutil.which("ironclad-doctor") or os.path.expanduser("~/.local/bin/ironclad-doctor")

CSS = b"""
window, .page { background-color: #1c1e22; }
label { color: #e6e7e9; }
.caption { color: #868b94; font-size: 11px; letter-spacing: 1.5px; }
.dim { color: #868b94; }
.small { font-size: 12px; }
.mono { font-family: monospace; font-size: 12px; color: #c9ccd1; }
.status { font-size: 26px; font-weight: 300; }
.tile, .card { background-color: #25282d; border-radius: 10px; padding: 12px; }
.tile-value { font-size: 20px; font-weight: 300; }
.ok { color: #7cc48a; }
.info { color: #7aa7e0; }
.warning { color: #e0a84f; }
.error, .critical { color: #e06c5f; }
.tile.warning { border-left: 4px solid #e0a84f; }
.tile.error, .tile.critical { border-left: 4px solid #e06c5f; }
.tile.ok { border-left: 4px solid #3f6f4a; }
.badge { border-radius: 6px; padding: 1px 7px; font-size: 11px; background-color: #33373e; color: #c9ccd1; }
.badge.safe { background-color: #2c4a33; color: #a9dfb4; }
.badge.sudo { background-color: #54412a; color: #f0c98a; }
.badge.blocked { background-color: #4f2c2a; color: #f0a59c; }
stackswitcher button { padding: 4px 14px; }
textview, textview text { background-color: #15171a; color: #c9ccd1; font-family: monospace; font-size: 12px; }
"""

DOMAINS = {
    "net": "Network", "storage": "Storage", "system": "System",
    "hardware": "Hardware", "serial": "Serial ports", "offline": "Offline AI & library",
}
TIERS = {
    "read_only_probe": ("Just checks", "safe"),
    "auto_safe": ("Safe", "safe"),
    "confirm_local": ("Asks first", ""),
    "confirm_revertable": ("Can be undone", ""),
    "confirm_sudo": ("Needs password", "sudo"),
    "manual_only": ("Do it by hand", ""),
    "blocked_locked": ("Blocked by lock", "blocked"),
}
SEV_RANK = {"ok": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}
SITUATIONS = ["auto", "home", "mobile", "offline", "field", "ai", "tailscale"]
EXAMPLES = [
    "Why is my Wi-Fi slow", "The internet is down", "AI-Shared is stuck",
    "Laptop is running hot", "Make battery last longer", "Websites won't load",
]


# --------------------------------------------------------------------------- #
#  Running the CLI
# --------------------------------------------------------------------------- #

def run_cli(args, timeout=90):
    """Run ironclad-doctor with no stdin (so every prompt answers No). Returns (rc, out, err)."""
    try:
        p = subprocess.run([BIN, *args], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout, env={**os.environ, "NO_COLOR": "1"})
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"ironclad-doctor not found at {BIN}"
    except subprocess.TimeoutExpired:
        return 124, "", f"ironclad-doctor {' '.join(args)} took longer than {timeout}s"


def run_json(args, timeout=90):
    rc, out, err = run_cli([*args, "--json"], timeout)
    try:
        return json.loads(out), None
    except ValueError:
        return None, (err or out or f"exit code {rc}").strip()


def in_background(work, done):
    """Run work() in a thread and hand its result to done() on the GTK thread."""
    def target():
        try:
            res = work()
        except Exception as e:  # noqa: BLE001 - shown to the user, never swallowed
            res = e
        GLib.idle_add(done, res)
    threading.Thread(target=target, daemon=True).start()


def open_terminal(cmd_args, title, on_closed=None):
    """Open an interactive terminal running ironclad-doctor, call on_closed() when it closes."""
    line = " ".join(shlex.quote(a) for a in [BIN, *cmd_args])
    script = f"{line}; echo; read -r -p 'Done. Press Enter to close this window.' _"
    term = shutil.which("xfce4-terminal")
    if term:
        argv = [term, "--disable-server", "--title", title, "-x", "bash", "-c", script]
    else:
        argv = [shutil.which("x-terminal-emulator") or "xterm", "-e", "bash", "-c", script]

    def wait():
        try:
            subprocess.run(argv)
        except OSError:
            pass
    in_background(wait, lambda _r: on_closed and on_closed())


# --------------------------------------------------------------------------- #
#  Small widget helpers
# --------------------------------------------------------------------------- #

def lbl(text="", cls=(), wrap=False, xalign=0.0, selectable=False, markup=False):
    w = Gtk.Label()
    if markup:
        w.set_markup(text)
    else:
        w.set_text(text)
    w.set_xalign(xalign)
    if wrap:
        w.set_line_wrap(True)
        w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        w.set_max_width_chars(110)
    w.set_selectable(selectable)
    for c in ([cls] if isinstance(cls, str) else cls):
        w.get_style_context().add_class(c)
    return w


def add_cls(widget, *classes):
    for c in classes:
        if c:
            widget.get_style_context().add_class(c)
    return widget


def clear(box):
    for ch in box.get_children():
        box.remove(ch)


def vbox(spacing=8):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)


def hbox(spacing=8):
    return Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=spacing)


def scrolled(child):
    sw = Gtk.ScrolledWindow()
    sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    sw.add(child)
    return sw


def page_box():
    b = vbox(12)
    b.set_border_width(16)
    add_cls(b, "page")
    return b


def copy_text(text):
    Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)


def fmt_uptime(secs):
    secs = int(secs or 0)
    d, h, m = secs // 86400, secs % 86400 // 3600, secs % 3600 // 60
    return f"{d}d {h}h" if d else (f"{h}h {m}m" if h else f"{m}m")


def fmt_time(epoch):
    try:
        return dt.datetime.fromtimestamp(int(epoch)).strftime("%b %d %H:%M")
    except (TypeError, ValueError, OSError):
        return "?"


def yes(v):
    return "✓" if v else "✗"


# --------------------------------------------------------------------------- #
#  Rendering findings and steps (shared by Health and Ask)
# --------------------------------------------------------------------------- #

def strategy_row(s):
    row = vbox(3)
    top = hbox(8)
    name, kind = TIERS.get(s.get("tier"), (s.get("tier_badge") or "?", ""))
    top.pack_start(add_cls(lbl(name), "badge", kind), False, False, 0)
    top.pack_start(lbl(s.get("title", ""), wrap=True), True, True, 0)
    row.pack_start(top, False, False, 0)
    if s.get("rationale"):
        row.pack_start(lbl(s["rationale"], ("dim", "small"), wrap=True), False, False, 0)
    cmd = s.get("display_cmd")
    if cmd:
        line = hbox(6)
        line.pack_start(lbl(cmd, "mono", wrap=True, selectable=True), True, True, 0)
        b = Gtk.Button(label="Copy")
        b.set_relief(Gtk.ReliefStyle.NONE)
        b.connect("clicked", lambda _b, c=cmd: copy_text(c))
        line.pack_end(b, False, False, 0)
        row.pack_start(line, False, False, 0)
    if s.get("revert"):
        row.pack_start(lbl(f"Undo with: {s['revert']}", ("dim", "small", "mono"), wrap=True, selectable=True),
                       False, False, 0)
    return row


def finding_card(f):
    card = add_cls(vbox(6), "card")
    sev = f.get("severity", "info")
    head = hbox(8)
    head.pack_start(add_cls(lbl("●"), sev), False, False, 0)
    head.pack_start(lbl(f"<b>{GLib.markup_escape_text(f.get('title', ''))}</b>", wrap=True, markup=True),
                    True, True, 0)
    head.pack_end(lbl(DOMAINS.get(f.get("domain"), f.get("domain", "")), ("dim", "small")), False, False, 0)
    card.pack_start(head, False, False, 0)
    if f.get("culprit"):
        card.pack_start(lbl(f"Likely cause: {f['culprit']}", "small", wrap=True), False, False, 0)
    if f.get("evidence"):
        exp = Gtk.Expander(label="Why it thinks so")
        ev = vbox(2)
        for e in f["evidence"]:
            ev.pack_start(lbl(e, "mono", wrap=True, selectable=True), False, False, 0)
        exp.add(ev)
        card.pack_start(exp, False, False, 0)
    strats = f.get("strategies") or []
    if strats:
        card.pack_start(lbl("WHAT TO DO, IN ORDER", "caption"), False, False, 4)
        for s in strats:
            card.pack_start(strategy_row(s), False, False, 2)
    return card


def sorted_findings(findings, boost=()):
    boost = list(boost or [])
    def key(f):
        b = boost.index(f["id"]) if f.get("id") in boost else len(boost)
        return (b, -SEV_RANK.get(f.get("severity"), 0))
    return sorted(findings or [], key=key)


# --------------------------------------------------------------------------- #
#  Main window
# --------------------------------------------------------------------------- #

class DoctorWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title="IRONCLAD Doctor")
        self.set_default_size(1040, 720)
        self.set_icon_name("ironclad-doctor")
        self.busy = 0

        hb = Gtk.HeaderBar(show_close_button=True, title="IRONCLAD Doctor")
        self.set_titlebar(hb)
        self.spinner = Gtk.Spinner()
        self.scan_btn = Gtk.Button(label="Scan again")
        self.scan_btn.connect("clicked", lambda _b: self.scan())
        hb.pack_end(self.scan_btn)
        hb.pack_end(self.spinner)

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        switcher = Gtk.StackSwitcher(stack=self.stack)
        hb.set_custom_title(switcher)

        self.stack.add_titled(self.build_health(), "health", "Health")
        self.stack.add_titled(self.build_ask(), "ask", "Ask")
        self.stack.add_titled(self.build_tune(), "tune", "Tune-ups")
        self.stack.add_titled(self.build_history(), "history", "History")
        self.stack.add_titled(self.build_baseline(), "baseline", "Baseline")
        self.stack.connect("notify::visible-child-name", self.on_page)
        self.add(self.stack)

        self.loaded = set()
        self.scan()

    # ---- busy indicator ----
    def start_busy(self):
        self.busy += 1
        self.spinner.start()
        self.scan_btn.set_sensitive(False)

    def end_busy(self):
        self.busy = max(0, self.busy - 1)
        if not self.busy:
            self.spinner.stop()
            self.scan_btn.set_sensitive(True)

    def task(self, work, done):
        self.start_busy()

        def finish(res):
            self.end_busy()
            done(res)
        in_background(work, finish)

    def on_page(self, *_a):
        name = self.stack.get_visible_child_name()
        if name not in self.loaded:
            {"tune": self.load_tune, "history": self.load_history,
             "baseline": lambda: None, "ask": lambda: None, "health": lambda: None}[name]()

    def error_dialog(self, title, text):
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.ERROR,
                              buttons=Gtk.ButtonsType.CLOSE, text=title)
        d.format_secondary_text(text[:2000])
        d.run()
        d.destroy()

    def confirm(self, title, text):
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                              buttons=Gtk.ButtonsType.OK_CANCEL, text=title)
        d.format_secondary_text(text)
        ok = d.run() == Gtk.ResponseType.OK
        d.destroy()
        return ok

    def output_dialog(self, title, text):
        d = Gtk.Dialog(title=title, transient_for=self, modal=True)
        d.add_button("Close", Gtk.ResponseType.CLOSE)
        d.set_default_size(760, 480)
        tv = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        tv.get_buffer().set_text(text.strip() or "(no output)")
        sw = Gtk.ScrolledWindow()
        sw.add(tv)
        d.get_content_area().pack_start(sw, True, True, 0)
        d.show_all()
        d.run()
        d.destroy()

    # ================================================================= Health
    def build_health(self):
        page = page_box()
        top = hbox(12)
        self.status_lbl = lbl("Checking your laptop…", "status")
        top.pack_start(self.status_lbl, False, False, 0)
        page.pack_start(top, False, False, 0)
        self.context_lbl = lbl("", ("dim", "small"), wrap=True)
        page.pack_start(self.context_lbl, False, False, 0)

        self.tiles = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, max_children_per_line=3,
                                 min_children_per_line=3, column_spacing=10, row_spacing=10,
                                 homogeneous=True)
        self.fix_bar = hbox(8)
        b1 = Gtk.Button(label="Fix safe steps for me")
        b1.set_tooltip_text("Runs only steps marked Safe. Stops before anything that needs a password or a choice.")
        b1.connect("clicked", lambda _b: self.auto_fix())
        b2 = Gtk.Button(label="Walk me through fixes…")
        b2.set_tooltip_text("Opens a terminal and asks you yes/no before every step.")
        b2.connect("clicked", lambda _b: open_terminal(["fix"], "IRONCLAD Doctor: fixes", self.scan))
        b3 = Gtk.Button(label="Preview fixes")
        b3.set_tooltip_text("Shows what would run, changes nothing.")
        b3.connect("clicked", lambda _b: self.preview_fix())
        for b in (b1, b2, b3):
            self.fix_bar.pack_start(b, False, False, 0)

        self.findings_box = vbox(10)
        body = vbox(12)
        body.pack_start(self.tiles, False, False, 0)
        body.pack_start(self.fix_bar, False, False, 0)
        body.pack_start(self.findings_box, False, False, 0)
        page.pack_start(scrolled(body), True, True, 0)
        return page

    def scan(self):
        self.status_lbl.set_text("Checking your laptop…")
        self.task(lambda: run_json(["scan"]), self.show_scan)

    def show_scan(self, res):
        if isinstance(res, Exception) or res[0] is None:
            msg = str(res) if isinstance(res, Exception) else res[1]
            self.status_lbl.set_text("Scan failed")
            add_cls(self.status_lbl, "error")
            self.context_lbl.set_text(msg)
            return
        rep = res[0]
        findings = rep.get("findings") or []
        problems = [f for f in findings if SEV_RANK.get(f.get("severity"), 0) >= 2]
        ctx = self.status_lbl.get_style_context()
        for c in ("ok", "warning", "error"):
            ctx.remove_class(c)
        if not problems:
            self.status_lbl.set_text("✓  All clear")
            ctx.add_class("ok")
        else:
            n = len(problems)
            self.status_lbl.set_text(f"{n} problem{'s' if n != 1 else ''} need{'s' if n == 1 else ''} attention")
            ctx.add_class("error" if any(SEV_RANK.get(f["severity"], 0) >= 3 for f in problems) else "warning")
        snap = rep.get("snapshot") or {}
        reasons = "; ".join(rep.get("situation_reasons") or [])
        self.context_lbl.set_text(
            f"Situation: {rep.get('situation_label', '?')}" + (f" ({reasons})" if reasons else "")
            + f"   ·   checked at {dt.datetime.now().strftime('%H:%M:%S')} in {rep.get('elapsed_ms', '?')} ms")

        worst = {}
        for f in findings:
            d = f.get("domain")
            worst[d] = max(worst.get(d, 0), SEV_RANK.get(f.get("severity"), 0))
        clear(self.tiles)
        for dom, value, sub in self.tile_texts(snap):
            r = worst.get(dom, 0)
            state = "critical" if r >= 4 else "error" if r >= 3 else "warning" if r >= 2 else "ok"
            t = add_cls(vbox(2), "tile", state)
            t.pack_start(lbl(DOMAINS[dom].upper(), "caption"), False, False, 0)
            t.pack_start(lbl(value, "tile-value"), False, False, 0)
            t.pack_start(lbl(sub, ("dim", "small"), wrap=True), False, False, 0)
            self.tiles.add(t)

        clear(self.findings_box)
        self.fix_bar.set_visible(bool(findings))
        self.fix_bar.set_no_show_all(not findings)
        if findings:
            self.findings_box.pack_start(lbl("PROBLEMS FOUND", "caption"), False, False, 0)
            for f in sorted_findings(findings):
                self.findings_box.pack_start(finding_card(f), False, False, 0)
        else:
            self.findings_box.pack_start(
                lbl("Nothing needs fixing. Everything it checked looks healthy.", "dim"), False, False, 0)
        sup = rep.get("suppressed_findings") or []
        if sup:
            self.findings_box.pack_start(lbl(
                f"{len(sup)} related symptom(s) hidden because they're caused by the problems above.",
                ("dim", "small")), False, False, 0)
        errs = snap.get("probe_errors") or []
        if errs:
            exp = Gtk.Expander(label=f"{len(errs)} check(s) couldn't finish")
            box = vbox(2)
            for e in errs:
                box.pack_start(lbl(e, "mono", wrap=True), False, False, 0)
            exp.add(box)
            self.findings_box.pack_start(exp, False, False, 0)
        self.show_all()

    @staticmethod
    def tile_texts(s):
        n, st, sy = s.get("net") or {}, s.get("storage") or {}, s.get("system") or {}
        hw, se, of = s.get("hardware") or {}, s.get("serial") or {}, s.get("offline") or {}

        online = "Online" if n.get("internet_ok") else ("No internet" if n.get("nm_state") else "Unknown")
        bits = [n.get("iface") or "no interface"]
        if n.get("iface_type") == "wifi" and n.get("wifi_signal_dbm") is not None:
            bits.append(f"{n['wifi_signal_dbm']} dBm")
        if n.get("gateway_latency_ms") is not None:
            bits.append(f"router {n['gateway_latency_ms']:.0f} ms")
        if n.get("vpn_active"):
            bits.append(f"VPN {n.get('vpn_name') or 'on'}")
        elif n.get("tailscale_connected"):
            bits.append("Tailscale on")

        root = st.get("root_used_pct")
        smb = "AI-Shared " + ("OK" if st.get("smb_mounted") and st.get("smb_responsive")
                               else "not responding" if st.get("smb_mounted") else "not mounted")
        mem = sy.get("mem_used_pct")
        temp = hw.get("cpu_temp_c")
        if hw.get("battery_present"):
            power = f"battery {hw.get('battery_pct', '?')}% {str(hw.get('battery_status', '')).lower()}"
        else:
            power = "on AC power"
        locks = hw.get("thermal_locks") or []
        ndev = len(se.get("devices") or [])
        return [
            ("net", online, " · ".join(bits)),
            ("storage", f"{root:.0f}% full" if root is not None else "?",
             f"{smb} · swap {st.get('swap_used_pct', 0):.0f}% used"),
            ("system", f"{mem:.0f}% memory used" if mem is not None else "?",
             f"load {sy.get('load_avg_1m', 0):.1f} on {sy.get('cpu_cores', '?')} cores · "
             f"up {fmt_uptime(sy.get('uptime_secs'))}"
             + (f" · {len(sy['failed_units'])} failed services" if sy.get("failed_units") else "")),
            ("hardware", f"{temp:.0f} °C" if temp is not None else "?",
             f"{power} · {hw.get('cpu_governor', '?')}" + (f" · {len(locks)} thermal locks" if locks else "")),
            ("serial", f"{ndev} device{'s' if ndev != 1 else ''}",
             f"dialout {yes(se.get('in_dialout'))} · plugdev {yes(se.get('in_plugdev'))}"),
            ("offline", f"Ollama {yes(of.get('ollama_responsive'))}  Kiwix {yes(of.get('kiwix_running'))}",
             f"{of.get('kiwix_zim_count', 0)} offline libraries · Tailscale {yes(of.get('tailscaled_active'))}"),
        ]

    def auto_fix(self):
        if not self.confirm("Run the safe fixes?",
                            "Only steps marked Safe will run. Anything that needs a password, "
                            "can't be undone, or needs a choice is skipped. You'll see a report afterwards."):
            return
        self.task(lambda: run_cli(["fix", "--auto-safe", "--plain"], timeout=300), self.after_fix)

    def preview_fix(self):
        self.task(lambda: run_cli(["fix", "--dry-run", "--plain"]),
                  lambda r: self.output_dialog("Preview: nothing was changed",
                                               str(r) if isinstance(r, Exception) else (r[1] + r[2])))

    def after_fix(self, r):
        text = str(r) if isinstance(r, Exception) else (r[1] + r[2])
        self.output_dialog("Safe fixes: report", text)
        self.loaded.discard("history")
        self.scan()

    # ================================================================== Ask
    def build_ask(self):
        page = page_box()
        page.pack_start(lbl("Describe what's wrong in plain English", "caption"), False, False, 0)
        row = hbox(8)
        self.ask_entry = Gtk.Entry(placeholder_text="e.g. my wifi keeps dropping")
        self.ask_entry.connect("activate", lambda _e: self.ask())
        b = Gtk.Button(label="Check")
        b.connect("clicked", lambda _b: self.ask())
        row.pack_start(self.ask_entry, True, True, 0)
        row.pack_start(b, False, False, 0)
        page.pack_start(row, False, False, 0)

        ex = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, max_children_per_line=6)
        for q in EXAMPLES:
            eb = Gtk.Button(label=q)
            eb.set_relief(Gtk.ReliefStyle.NONE)
            eb.connect("clicked", lambda _b, q=q: (self.ask_entry.set_text(q), self.ask()))
            ex.add(eb)
        page.pack_start(ex, False, False, 0)

        self.ask_route = lbl("", ("dim", "small"), wrap=True)
        page.pack_start(self.ask_route, False, False, 0)
        self.ask_warn = lbl("", "warning", wrap=True)
        self.ask_warn.set_no_show_all(True)
        page.pack_start(self.ask_warn, False, False, 0)
        self.ask_fix = Gtk.Button(label="Walk me through fixing this…")
        self.ask_fix.set_no_show_all(True)
        self.ask_fix.connect("clicked", lambda _b: open_terminal(
            ["solve", self.ask_entry.get_text().strip(), "--fix"], "IRONCLAD Doctor: fix", self.scan))
        page.pack_start(self.ask_fix, False, False, 0)
        self.ask_box = vbox(10)
        page.pack_start(scrolled(self.ask_box), True, True, 0)
        return page

    def ask(self):
        q = self.ask_entry.get_text().strip()
        if not q:
            return
        self.ask_route.set_text("Checking…")
        self.ask_warn.hide()
        clear(self.ask_box)
        self.task(lambda: run_json(["solve", q]), self.show_ask)

    def show_ask(self, res):
        if isinstance(res, Exception) or res[0] is None:
            self.ask_route.set_text(f"Couldn't check: {res if isinstance(res, Exception) else res[1]}")
            return
        route, rep = res[0].get("route") or {}, res[0].get("report") or {}
        doms = ", ".join(DOMAINS.get(d, d) for d in route.get("domains") or []) or "everything"
        if route.get("understood", True):
            self.ask_route.set_text(f"Looked at: {doms} (match confidence {route.get('confidence', '?')}%)")
        else:
            self.ask_route.set_text("Ran a general scan of everything it can check.")
        warn = route.get("coverage_warning")
        if warn:
            self.ask_warn.set_text("⚠  " + warn)
            self.ask_warn.show()
        findings = sorted_findings(rep.get("findings"), route.get("boosted_finding_ids"))
        clear(self.ask_box)
        if findings:
            for f in findings:
                self.ask_box.pack_start(finding_card(f), False, False, 0)
            self.ask_fix.show()
        else:
            msg = ("No problems found in what it can check." if warn
                   else "No problems found for that. Everything it checked looks healthy.")
            self.ask_box.pack_start(lbl(msg, "dim"), False, False, 0)
            self.ask_fix.hide()
        self.ask_box.show_all()

    # ============================================================= Tune-ups
    def build_tune(self):
        page = page_box()
        row = hbox(8)
        row.pack_start(lbl("Tune for:", "dim"), False, False, 0)
        self.sit_combo = Gtk.ComboBoxText()
        for s in SITUATIONS:
            self.sit_combo.append(s, "Detect automatically" if s == "auto" else s.capitalize())
        self.sit_combo.set_active_id("auto")
        self.sit_combo.connect("changed", lambda _c: self.load_tune())
        row.pack_start(self.sit_combo, False, False, 0)
        page.pack_start(row, False, False, 0)
        self.tune_info = lbl("", ("dim", "small"), wrap=True)
        page.pack_start(self.tune_info, False, False, 0)
        self.tune_box = vbox(10)
        page.pack_start(scrolled(self.tune_box), True, True, 0)
        return page

    def load_tune(self):
        self.loaded.add("tune")
        sit = self.sit_combo.get_active_id() or "auto"
        self.tune_info.set_text("Looking for tune-ups…")
        self.task(lambda: run_json(["optimize", "--situation", sit]), self.show_tune)

    def show_tune(self, res):
        clear(self.tune_box)
        if isinstance(res, Exception) or res[0] is None:
            self.tune_info.set_text(f"Couldn't load: {res if isinstance(res, Exception) else res[1]}")
            return
        d = res[0]
        self.tune_info.set_text(f"Situation: {d.get('situation_label', '?')}. "
                                "Suggestions only; nothing here runs by itself.")
        opts = d.get("optimizations") or []
        if not opts:
            self.tune_box.pack_start(lbl("Nothing to tune for this situation.", "dim"), False, False, 0)
        for o in opts:
            card = add_cls(vbox(6), "card")
            card.pack_start(lbl(f"<b>{GLib.markup_escape_text(o.get('title', ''))}</b>", wrap=True, markup=True),
                            False, False, 0)
            if o.get("impact"):
                card.pack_start(lbl(f"Benefit: {o['impact']}", "small", wrap=True), False, False, 0)
            if o.get("rationale"):
                card.pack_start(lbl(o["rationale"], ("dim", "small"), wrap=True), False, False, 0)
            if o.get("strategy"):
                card.pack_start(strategy_row(o["strategy"]), False, False, 4)
            self.tune_box.pack_start(card, False, False, 0)
        self.tune_box.show_all()

    # ============================================================== History
    def build_history(self):
        page = page_box()
        self.hist_summary = lbl("", "status")
        page.pack_start(self.hist_summary, False, False, 0)
        self.hist_box = vbox(8)
        page.pack_start(scrolled(self.hist_box), True, True, 0)
        return page

    def load_history(self):
        self.loaded.add("history")
        self.task(lambda: run_json(["history"]), self.show_history)

    def show_history(self, res):
        clear(self.hist_box)
        if isinstance(res, Exception) or res[0] is None:
            self.hist_summary.set_text("Couldn't load history")
            self.hist_box.pack_start(lbl(str(res if isinstance(res, Exception) else res[1]), "dim", wrap=True),
                                     False, False, 0)
            self.hist_box.show_all()
            return
        h = res[0]
        self.hist_summary.set_text(f"{h.get('successful_fixes', 0)} fixed  ·  "
                                   f"{h.get('unsuccessful_fixes', 0)} didn't help  ·  "
                                   f"{h.get('rollbacks', 0)} undone")
        if not h.get("total_entries"):
            self.hist_box.pack_start(lbl("No fixes recorded yet. Fixes you run show up here.", "dim"),
                                     False, False, 0)
        faults = h.get("fault_counts") or []
        if faults:
            self.hist_box.pack_start(lbl("MOST COMMON PROBLEMS", "caption"), False, False, 4)
            for fc in faults[:8]:
                self.hist_box.pack_start(lbl(f"{fc.get('count')}×  {fc.get('finding_id')}", "small"),
                                         False, False, 0)
        wins = h.get("strategy_wins") or []
        if wins:
            self.hist_box.pack_start(lbl("FIXES THAT WORKED", "caption"), False, False, 4)
            for w in wins[:8]:
                self.hist_box.pack_start(lbl(
                    f"{w.get('count')}×  {w.get('strategy_id')}  for {w.get('finding_id')}"
                    f"  (last {fmt_time(w.get('last_epoch'))})", "small"), False, False, 0)
        recent = h.get("recent_entries") or []
        if recent:
            self.hist_box.pack_start(lbl("RECENT", "caption"), False, False, 4)
            grid = Gtk.Grid(column_spacing=16, row_spacing=4)
            for i, e in enumerate(recent):
                cells = [fmt_time(e.get("timestamp_epoch")), e.get("action", ""),
                         e.get("finding_id") or "", e.get("outcome", "") + (" (undone)" if e.get("reverted") else ""),
                         e.get("note", "")]
                for j, c in enumerate(cells):
                    grid.attach(lbl(str(c), "small" if j < 4 else ("dim", "small"), wrap=j == 4), j, i, 1, 1)
            self.hist_box.pack_start(grid, False, False, 0)
        for w in h.get("warnings") or []:
            self.hist_box.pack_start(lbl(w, ("dim", "small"), wrap=True), False, False, 0)
        self.hist_box.show_all()

    # ============================================================= Baseline
    def build_baseline(self):
        page = page_box()
        page.pack_start(lbl(
            "A baseline is a snapshot of your laptop while everything works. Later you can compare "
            "against it to see exactly what changed.", "dim", wrap=True), False, False, 0)
        row = hbox(8)
        save = Gtk.Button(label="Save baseline now")
        save.connect("clicked", lambda _b: self.save_baseline())
        cmp_ = Gtk.Button(label="What changed since the baseline?")
        cmp_.connect("clicked", lambda _b: self.load_drift())
        row.pack_start(save, False, False, 0)
        row.pack_start(cmp_, False, False, 0)
        page.pack_start(row, False, False, 0)
        self.drift_info = lbl("", ("dim", "small"), wrap=True)
        page.pack_start(self.drift_info, False, False, 0)
        self.drift_box = vbox(6)
        page.pack_start(scrolled(self.drift_box), True, True, 0)
        return page

    def save_baseline(self):
        if not self.confirm("Save a new baseline?",
                            "Only do this while everything is working. It replaces any earlier baseline."):
            return
        self.drift_info.set_text("Saving…")
        self.task(lambda: run_cli(["baseline", "save", "--plain"]),
                  lambda r: self.drift_info.set_text(
                      str(r) if isinstance(r, Exception) else
                      ("Baseline saved." if r[0] == 0 else f"Save failed: {(r[2] or r[1]).strip()}")))

    def load_drift(self):
        self.drift_info.set_text("Comparing…")
        clear(self.drift_box)
        self.task(lambda: run_json(["baseline", "drift"]), self.show_drift)

    def show_drift(self, res):
        clear(self.drift_box)
        if isinstance(res, Exception) or res[0] is None:
            self.drift_info.set_text(f"Couldn't compare: {res if isinstance(res, Exception) else res[1]}")
            return
        d = res[0]
        if not d.get("baseline_present"):
            self.drift_info.set_text("No baseline saved yet. Save one while everything works.")
            return
        items = d.get("drift") or []
        self.drift_info.set_text("Nothing has changed since the baseline." if not items
                                 else f"{len(items)} change(s) since the baseline:")
        for it in sorted(items, key=lambda i: -SEV_RANK.get(i.get("severity"), 0)):
            card = add_cls(vbox(3), "card")
            head = hbox(8)
            head.pack_start(add_cls(lbl("●"), it.get("severity", "info")), False, False, 0)
            head.pack_start(lbl(f"{DOMAINS.get(it.get('domain'), it.get('domain'))}: {it.get('field')}"),
                            False, False, 0)
            card.pack_start(head, False, False, 0)
            card.pack_start(lbl(f"{it.get('baseline_value')}  →  {it.get('current_value')}", "mono", wrap=True),
                            False, False, 0)
            if it.get("detail"):
                card.pack_start(lbl(it["detail"], ("dim", "small"), wrap=True), False, False, 0)
            self.drift_box.pack_start(card, False, False, 0)
        self.drift_box.show_all()


def main():
    prov = Gtk.CssProvider()
    prov.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), prov,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    settings = Gtk.Settings.get_default()
    if settings:
        settings.set_property("gtk-application-prefer-dark-theme", True)
    win = DoctorWindow()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()


if __name__ == "__main__":
    main()
