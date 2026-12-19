"""
ipakit.gui — Lightweight Desktop Tkinter Multitool
==================================================
Windows-10-style tabbed (``ttk``) dialog for:
1. `.ipa` bundles (bundle metadata, profile, nested signatures)
2. `.mobileprovision` profiles (expiry, App ID, devices, entitlements)
3. Mach-O binaries (signature verify + ad-hoc sign)
"""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import sys

from . import __version__
from .codesig import adhoc_sign_macho64, verify_macho64_signature
from .inspector import inspect_ipa, inspect_profile
from .provision import parse_mobileprovision


def launch_gui() -> None:
    """Launch the Tkinter desktop GUI for IPAKit."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "Tkinter is not available in this Python installation; use the CLI commands instead."
        ) from exc

    root = tk.Tk()
    root.title(f"IPAKit {__version__} — iOS .ipa / .mobileprovision / Mach-O tool")
    root.geometry("940x660")
    root.minsize(800, 560)

    style = ttk.Style(root)
    for theme in ("vista", "xpnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break

    status_var = tk.StringVar(value="Ready")
    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=(10, 4))

    def make_log(parent, height=14):
        frame = ttk.Frame(parent)
        box = tk.Text(frame, height=height, wrap="word", state="disabled", font=("Consolas", 9))
        vsb = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=vsb.set)
        box.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return frame, box

    def log(box, text):
        box.configure(state="normal")
        box.insert("end", text + "\n")
        box.see("end")
        box.configure(state="disabled")

    def clear(box):
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.configure(state="disabled")

    # ------------------------------------------------------------------ #
    # Tab 1: IPA
    # ------------------------------------------------------------------ #
    tab_ipa = ttk.Frame(notebook, padding=10)
    notebook.add(tab_ipa, text="IPA")
    ipa_var = tk.StringVar()
    row = ttk.Frame(tab_ipa)
    row.pack(fill="x", pady=(0, 8))
    ttk.Label(row, text="IPA:").pack(side="left", padx=(0, 6))
    ttk.Entry(row, textvariable=ipa_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
    ipa_log_frame, ipa_log = make_log(tab_ipa)
    ipa_log_frame.pack(fill="both", expand=True, pady=(0, 8))

    def _show_ipa(path=None):
        if path == "":
            return
        target = (ipa_var.get() if path is None else path).strip()
        if not target:
            return
        ipa_var.set(target)
        try:
            info = inspect_ipa(target)
        except Exception as exc:  # noqa: BLE001 - GUI boundary
            status_var.set("IPA inspection failed")
            messagebox.showerror("IPA Error", str(exc), parent=root)
            return
        clear(ipa_log)
        log(ipa_log, f"App: {info.get('app_name')} ({info.get('bundle_id')})")
        log(ipa_log, f"Version: {info.get('version')} ({info.get('build')}), min iOS {info.get('minimum_os')}")
        log(ipa_log, f"Files: {info.get('file_count')}, size {info.get('size'):,} B")
        signature = info.get("signature")
        if signature:
            log(ipa_log, f"Signature: {signature.get('identifier')} | {signature.get('hash')} | "
                         f"cdhash {signature.get('cdhash')} | ad-hoc {signature.get('adhoc')}")
        profile = info.get("profile")
        if profile:
            log(ipa_log, f"Profile: {profile.get('name')} | app ID {profile.get('application_identifier')} | "
                         f"expires {profile.get('expires')} ({profile.get('days_remaining')} days)")
        for item in info.get("nested") or []:
            log(ipa_log, f"  [{'signed' if item.get('signed') else 'NOT SIGNED'}] "
                         f"{item.get('kind')} {item.get('path')}")
        for issue in info.get("issues") or []:
            log(ipa_log, f"ERROR: {issue}")
        for warning in info.get("warnings") or []:
            log(ipa_log, f"warning: {warning}")
        status_var.set(f"Inspected {os.path.basename(target)}")

    ipa_buttons = ttk.Frame(tab_ipa)
    ipa_buttons.pack(fill="x")
    ttk.Button(
        ipa_buttons,
        text="Open IPA...",
        command=lambda: _show_ipa(
            filedialog.askopenfilename(parent=root, title="Select IPA", filetypes=[("IPA", "*.ipa"), ("All files", "*.*")])
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(ipa_buttons, text="Inspect", command=_show_ipa).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 2: Profile
    # ------------------------------------------------------------------ #
    tab_prof = ttk.Frame(notebook, padding=10)
    notebook.add(tab_prof, text="Profile")
    prof_var = tk.StringVar()
    prow = ttk.Frame(tab_prof)
    prow.pack(fill="x", pady=(0, 8))
    ttk.Label(prow, text="Profile:").pack(side="left", padx=(0, 6))
    ttk.Entry(prow, textvariable=prof_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
    prof_log_frame, prof_log = make_log(tab_prof)
    prof_log_frame.pack(fill="both", expand=True, pady=(0, 8))

    def _show_profile(path=None):
        if path == "":
            return
        target = (prof_var.get() if path is None else path).strip()
        if not target:
            return
        prof_var.set(target)
        try:
            info = inspect_profile(target)
        except Exception as exc:  # noqa: BLE001 - GUI boundary
            status_var.set("Profile inspection failed")
            messagebox.showerror("Profile Error", str(exc), parent=root)
            return
        clear(prof_log)
        log(prof_log, f"Name: {info.get('name')} | UUID: {info.get('uuid')}")
        log(prof_log, f"App ID: {info.get('application_identifier')}")
        log(prof_log, f"Team: {', '.join(info.get('team_identifiers') or [])}")
        log(prof_log, f"Expires: {info.get('expires')} ({info.get('days_remaining')} days)"
                      f"{' [EXPIRED]' if info.get('expired') else ''}")
        log(prof_log, f"Devices: {info.get('device_count')} | get-task-allow: {info.get('get_task_allow')}")
        log(prof_log, f"Entitlements: {', '.join(info.get('entitlements') or [])}")
        for issue in info.get("issues") or []:
            log(prof_log, f"ERROR: {issue}")
        for warning in info.get("warnings") or []:
            log(prof_log, f"warning: {warning}")
        status_var.set(f"Parsed {os.path.basename(target)}")

    prof_buttons = ttk.Frame(tab_prof)
    prof_buttons.pack(fill="x")
    ttk.Button(
        prof_buttons,
        text="Open Profile...",
        command=lambda: _show_profile(
            filedialog.askopenfilename(
                parent=root,
                title="Select mobileprovision",
                filetypes=[("mobileprovision", "*.mobileprovision"), ("All files", "*.*")],
            )
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(prof_buttons, text="Inspect", command=_show_profile).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 3: Mach-O
    # ------------------------------------------------------------------ #
    tab_macho = ttk.Frame(notebook, padding=10)
    notebook.add(tab_macho, text="Mach-O")
    macho_var = tk.StringVar()
    mrow = ttk.Frame(tab_macho)
    mrow.pack(fill="x", pady=(0, 8))
    ttk.Label(mrow, text="Binary:").pack(side="left", padx=(0, 6))
    ttk.Entry(mrow, textvariable=macho_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
    macho_log_frame, macho_log = make_log(tab_macho, height=10)
    macho_log_frame.pack(fill="both", expand=True, pady=(0, 8))

    ident_var = tk.StringVar(value="com.example.app")
    ent_var = tk.StringVar()
    opt = ttk.Frame(tab_macho)
    opt.pack(fill="x", pady=(0, 8))
    ttk.Label(opt, text="Identifier:").pack(side="left", padx=(0, 6))
    ttk.Entry(opt, textvariable=ident_var, width=32).pack(side="left", padx=(0, 12))
    ttk.Label(opt, text="Entitlements:").pack(side="left", padx=(0, 6))
    ttk.Entry(opt, textvariable=ent_var, width=28).pack(side="left", padx=(0, 6))
    ttk.Button(opt, text="...", width=3, command=lambda: ent_var.set(
        filedialog.askopenfilename(parent=root, title="Entitlements plist", filetypes=[("plist", "*.plist"), ("All files", "*.*")]) or ent_var.get()
    )).pack(side="left")

    def _pick_macho(path=None):
        if path == "":
            return
        target = (macho_var.get() if path is None else path).strip()
        if target:
            macho_var.set(target)

    def _verify():
        target = macho_var.get().strip()
        if not target:
            return
        try:
            with open(target, "rb") as fh:
                info = verify_macho64_signature(fh.read())
        except Exception as exc:  # noqa: BLE001 - GUI boundary
            clear(macho_log)
            log(macho_log, f"INVALID: {exc}")
            status_var.set("Signature invalid")
            messagebox.showerror("Signature Invalid", str(exc), parent=root)
            return
        clear(macho_log)
        if info.get("fat"):
            log(macho_log, f"Universal Mach-O: {len(info['slices'])} slice(s)")
            for item in info["slices"]:
                log(macho_log, f"  {item['cpu']}: {item.get('identifier')} | "
                               f"cdhash {item.get('cdhash')} | ad-hoc {item.get('adhoc')}")
        else:
            log(macho_log, f"{info.get('identifier')} | {info.get('hash')} | cdhash {info.get('cdhash')}")
            log(macho_log, f"ad-hoc: {info.get('adhoc')} | code slots: {info.get('code_slots_verified')} | "
                           f"special slots: {info.get('special_slots_verified')}")
            ents = info.get("entitlements")
            if isinstance(ents, dict):
                log(macho_log, f"Entitlements: {', '.join(sorted(ents))}")
        status_var.set("Signature OK")

    def _sign():
        target = macho_var.get().strip()
        if not target:
            messagebox.showwarning("Missing Binary", "Choose a Mach-O binary first.", parent=root)
            return
        out = filedialog.asksaveasfilename(parent=root, title="Save ad-hoc signed binary", initialfile="signed")
        if not out:
            return
        try:
            with open(target, "rb") as fh:
                raw = fh.read()
            entitlements = None
            ent_path = ent_var.get().strip()
            if ent_path:
                with open(ent_path, "rb") as fh:
                    entitlements = plistlib.loads(fh.read())
                if not isinstance(entitlements, dict):
                    raise ValueError("Entitlements plist must contain a dictionary")
            signed = adhoc_sign_macho64(raw, identifier=ident_var.get().strip(), entitlements=entitlements)
            info = verify_macho64_signature(signed)
            in_place = os.path.abspath(out) == os.path.abspath(target)
            if in_place:
                shutil.copy2(target, target + ".bak")
            with open(out, "wb") as fh:
                fh.write(signed)
            note = f" (backup: {target}.bak)" if in_place else ""
            log(macho_log, f"Ad-hoc signed -> {out}{note} (cdhash {info.get('cdhash')})")
            status_var.set("Binary signed")
        except Exception as exc:  # noqa: BLE001 - GUI boundary
            status_var.set("Sign failed")
            messagebox.showerror("Sign Failed", str(exc), parent=root)

    def _dump_json():
        target = macho_var.get().strip()
        if not target:
            return
        try:
            with open(target, "rb") as fh:
                info = verify_macho64_signature(fh.read())
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Signature Error", str(exc), parent=root)
            return
        clear(macho_log)
        log(macho_log, json.dumps(info, indent=2, default=str))

    macho_buttons = ttk.Frame(tab_macho)
    macho_buttons.pack(fill="x")
    ttk.Button(
        macho_buttons,
        text="Open Binary...",
        command=lambda: _pick_macho(
            filedialog.askopenfilename(parent=root, title="Select Mach-O", filetypes=[("All files", "*.*")])
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(macho_buttons, text="Verify Signature", command=_verify).pack(side="left", padx=(0, 6))
    ttk.Button(macho_buttons, text="Ad-hoc Sign As...", command=_sign).pack(side="left", padx=(0, 6))
    ttk.Button(macho_buttons, text="Show JSON", command=_dump_json).pack(side="left")

    ttk.Label(
        root,
        textvariable=status_var,
        relief="sunken",
        anchor="w",
        padding=(8, 3),
    ).pack(fill="x", side="bottom")

    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    try:
        launch_gui()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
