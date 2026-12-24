"""Windows Junk File Cleaner.  Requires: pip install customtkinter"""

import ctypes
import os
import queue
import sys
import threading
import time
from tkinter import messagebox

import customtkinter as ctk

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")
REPARSE_POINT = 0x400          # Windows attribute for junctions and symlinks
MIN_AGE_SECONDS = 24 * 3600    # "recent file" protection window

# (name, path, ticked by default)
CATEGORIES = [
    ("User Temp", os.environ.get("TEMP"), True),
    ("Windows Temp", os.path.join(WINDIR, "Temp"), True),
    ("Prefetch", os.path.join(WINDIR, "Prefetch"), False),
    ("Windows Update Cache",
     os.path.join(WINDIR, "SoftwareDistribution", "Download"), False),
]


# ---------------------------- File operations ----------------------------

def normalise(path):
    """Resolve links and case so that paths can be compared reliably."""
    return os.path.normcase(os.path.realpath(path))


def is_link(st, path):
    """True for symlinks and junctions, which must never be followed."""
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & REPARSE_POINT) or os.path.islink(path)


def is_safe_root(name, path):
    """Refuse a missing, linked or suspicious target folder."""
    if not path or not os.path.isabs(path) or not os.path.isdir(path):
        return False
    try:
        if is_link(os.lstat(path), path):
            return False
    except OSError:
        return False
    # A broken TEMP variable (e.g. C:\) must not wipe a whole drive.
    if name == "User Temp":
        parts = normalise(path).lower().replace("\\", "/").split("/")
        return "temp" in parts or "tmp" in parts
    return True


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def scan_folder(root, skip_recent):
    """Return (files, folders, total_bytes, errors). Deletes nothing."""
    files, folders, total, errors = [], [], 0, 0
    cutoff = time.time() - MIN_AGE_SECONDS
    # A PyInstaller --onefile app unpacks itself into TEMP: never touch that.
    own = {normalise(p) for p in (getattr(sys, "_MEIPASS", None), __file__) if p}
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if is_link(st, entry.path) or normalise(entry.path) in own:
                            continue
                        recent = skip_recent and max(st.st_mtime, st.st_ctime) > cutoff
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            if not recent:
                                folders.append(entry.path)
                        elif not recent:
                            files.append((entry.path, st.st_size))
                            total += st.st_size
                    except OSError:
                        errors += 1
        except OSError:          # includes PermissionError
            errors += 1
    return files, folders, total, errors


def inside(path, real_root):
    """Re-check just before deleting, in case a folder was swapped for a link."""
    parent = normalise(os.path.dirname(path))
    return parent == real_root or parent.startswith(real_root + os.sep)


def format_size(size):
    if size >= 1024 ** 3:
        return f"{size / 1024 ** 3:.2f} GB"
    return f"{size / 1024 ** 2:.2f} MB"


# ----------------------------------- GUI ---------------------------------

class CleanerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Junk File Cleaner")
        self.geometry("660x600")
        self.minsize(600, 560)

        self.results = {}              # name -> (root, files, folders)
        self.messages = queue.Queue()  # worker threads -> UI thread
        self.busy = False

        ctk.CTkLabel(self, text="🧹 Junk File Cleaner",
                     font=("Segoe UI", 24, "bold")).pack(pady=(18, 4))

        admin = is_admin()
        note = ("✔ Running as Administrator" if admin else
                "⚠ Run as Administrator to fully clean Windows Temp and Prefetch")
        ctk.CTkLabel(self, text=note,
                     text_color="#4ade80" if admin else "#fbbf24").pack()

        box = ctk.CTkFrame(self)
        box.pack(fill="x", padx=20, pady=12)
        box.grid_columnconfigure(0, weight=1)
        self.checks, self.labels = {}, {}
        for row, (name, path, default) in enumerate(CATEGORIES):
            var = ctk.BooleanVar(value=default)
            check = ctk.CTkCheckBox(box, text=name, variable=var)
            check.grid(row=row, column=0, sticky="w", padx=14, pady=7)
            label = ctk.CTkLabel(box, text="Not scanned", text_color="gray")
            label.grid(row=row, column=1, sticky="e", padx=14)
            self.checks[name] = (var, check)
            self.labels[name] = label

        self.recent_var = ctk.BooleanVar(value=True)
        self.recent_switch = ctk.CTkSwitch(
            self, text="Keep files changed in the last 24 hours (recommended)",
            variable=self.recent_var, command=self.reset_results)
        self.recent_switch.pack(pady=(0, 10))

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.pack()
        self.scan_btn = ctk.CTkButton(buttons, text="Scan", command=self.start_scan)
        self.scan_btn.pack(side="left", padx=8)
        self.clean_btn = ctk.CTkButton(
            buttons, text="Clean", command=self.start_clean, state="disabled",
            fg_color="#b91c1c", hover_color="#991b1b")
        self.clean_btn.pack(side="left", padx=8)

        self.progress = ctk.CTkProgressBar(self)
        self.progress.pack(fill="x", padx=20, pady=12)
        self.progress.set(0)

        self.log_box = ctk.CTkTextbox(self, state="disabled", font=("Consolas", 12))
        self.log_box.pack(fill="both", expand=True, padx=20, pady=(0, 18))
        self.log("Ready. Tick the categories and press Scan.")

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self.poll_messages)

    # ----- UI helpers (main thread only) -----
    def log(self, text):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{time.strftime('%H:%M:%S')}] {text}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for _, check in self.checks.values():
            check.configure(state=state)
        self.recent_switch.configure(state=state)
        self.scan_btn.configure(state=state)
        self.clean_btn.configure(
            state="normal" if not busy and self.results else "disabled")

    def reset_results(self):
        """Old scan results are invalid once the age setting changes."""
        self.results.clear()
        for label in self.labels.values():
            label.configure(text="Not scanned")
        self.clean_btn.configure(state="disabled")

    def on_close(self):
        if not self.busy or messagebox.askyesno(
                "Quit", "A task is still running. Quit anyway?"):
            self.destroy()

    def poll_messages(self):
        """Tkinter is not thread-safe, so only this method applies updates."""
        try:
            for _ in range(200):
                kind, *data = self.messages.get_nowait()
                if kind == "log":
                    self.log(data[0])
                elif kind == "label":
                    self.labels[data[0]].configure(text=data[1])
                elif kind == "progress":
                    self.progress.set(data[0])
                elif kind == "done":
                    self.progress.stop()
                    self.progress.configure(mode="determinate")
                    self.progress.set(1)
                    self.set_busy(False)
        except queue.Empty:
            pass
        self.after(100, self.poll_messages)

    # ----- Scan -----
    def start_scan(self):
        selected = [(n, p) for n, p, _ in CATEGORIES if self.checks[n][0].get()]
        if not selected:
            self.log("Select at least one category.")
            return
        self.reset_results()
        self.set_busy(True)
        self.progress.configure(mode="indeterminate")
        self.progress.start()
        threading.Thread(target=self.scan_worker,
                         args=(selected, self.recent_var.get()), daemon=True).start()

    def scan_worker(self, selected, skip_recent):
        total_size = total_files = 0
        try:
            for name, path in selected:
                self.messages.put(("label", name, "Scanning..."))
                if not is_safe_root(name, path):
                    self.messages.put(("label", name, "Unavailable"))
                    self.messages.put(("log", f"{name}: folder missing or unsafe, skipped."))
                    continue
                files, folders, size, errors = scan_folder(path, skip_recent)
                self.results[name] = (path, files, folders)
                total_size += size
                total_files += len(files)
                self.messages.put(
                    ("label", name, f"{len(files):,} files  |  {format_size(size)}"))
                if errors:
                    self.messages.put(
                        ("log", f"{name}: {errors} item(s) not readable (try Administrator)."))
            self.messages.put(
                ("log", f"Scan complete: {total_files:,} files, {format_size(total_size)}."))
        except Exception as exc:
            self.messages.put(("log", f"Scan failed: {exc}"))
        finally:
            self.messages.put(("done",))

    # ----- Clean -----
    def start_clean(self):
        selected = {n: r for n, r in self.results.items() if self.checks[n][0].get()}
        count = sum(len(r[1]) for r in selected.values())
        if not selected:
            self.log("Nothing scanned is selected. Press Scan first.")
            return
        if not messagebox.askyesno(
                "Confirm", f"Permanently delete {count:,} files from:\n\n"
                + "\n".join(selected) + "\n\nThis skips the Recycle Bin."):
            return
        self.set_busy(True)
        self.progress.set(0)
        threading.Thread(target=self.clean_worker,
                         args=(selected, count), daemon=True).start()

    def clean_worker(self, selected, count):
        freed = deleted = skipped = done = 0
        try:
            for name, (root, files, folders) in selected.items():
                self.messages.put(("log", f"Cleaning {name}..."))
                real_root = normalise(root)
                for path, size in files:
                    try:
                        if not inside(path, real_root):
                            raise PermissionError("path left the target folder")
                        os.remove(path)
                        freed += size
                        deleted += 1
                    except FileNotFoundError:
                        pass             # already removed by something else
                    except (PermissionError, OSError):
                        skipped += 1     # in use, locked or access denied
                    done += 1
                    if done % 50 == 0:
                        self.messages.put(("progress", done / count))
                # Deepest first. os.rmdir only removes EMPTY folders.
                for folder in sorted(folders, key=len, reverse=True):
                    try:
                        if inside(folder, real_root):
                            os.rmdir(folder)
                    except (PermissionError, OSError):
                        pass
                self.results.pop(name, None)
                self.messages.put(("label", name, "Cleaned (scan again)"))
            self.messages.put(
                ("log", f"Done. Freed {format_size(freed)}: "
                        f"{deleted:,} deleted, {skipped:,} skipped."))
        except Exception as exc:
            self.messages.put(("log", f"Cleaning stopped: {exc}"))
        finally:
            self.messages.put(("done",))


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This application only runs on Windows.")
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")
    CleanerApp().mainloop()
