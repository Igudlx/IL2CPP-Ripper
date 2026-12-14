import os
import sys
import json
import queue
import shutil
import zipfile
import tempfile
import threading
import subprocess
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    HAS_DND = True
except Exception:
    HAS_DND = False

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DUMPER_DIR = os.path.join(APP_DIR, "tools", "Il2CppDumper")
DUMPER_EXE = os.path.join(DUMPER_DIR, "Il2CppDumper.exe")
ABI_ORDER = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]
META_MAGIC = b"\xaf\x1b\xb1\xfa"
AUTO = "Auto (best available)"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Scan:
    def __init__(self):
        self.libs = []
        self.metas = []
        self.opened = []
        self.mono = False
        self.tmp = tempfile.mkdtemp(prefix="il2cpp_scan_")

    def add_zip(self, path, label, depth=0):
        zf = zipfile.ZipFile(path)
        self.opened.append(zf)
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            base = name.lower().rsplit("/", 1)[-1]
            if base == "libil2cpp.so":
                parts = name.split("/")
                abi = parts[-2] if len(parts) > 1 else "unknown"
                self.libs.append((abi, zf, info, label + " > " + name))
            elif base == "global-metadata.dat":
                self.metas.append((zf, info, label + " > " + name))
            elif base == "assembly-csharp.dll":
                self.mono = True
            elif depth < 2 and base.endswith(".apk"):
                nested = os.path.join(self.tmp, "nested%d.apk" % len(self.opened))
                with zf.open(info) as src, open(nested, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
                try:
                    self.add_zip(nested, label + " > " + name, depth + 1)
                except zipfile.BadZipFile:
                    pass

    def abis(self):
        found = {lib[0] for lib in self.libs}
        return sorted(found, key=lambda a: ABI_ORDER.index(a) if a in ABI_ORDER else 99)

    def pick_lib(self, choice):
        order = ABI_ORDER if choice == AUTO else [choice]
        for abi in order:
            for lib in self.libs:
                if lib[0] == abi:
                    return lib
        if choice == AUTO and self.libs:
            return self.libs[0]
        return None

    def pick_meta(self):
        for meta in self.metas:
            if "/metadata/" in meta[1].filename.lower():
                return meta
        return self.metas[0] if self.metas else None

    def close(self):
        for zf in self.opened:
            try:
                zf.close()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)


def extract(zf, info, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with zf.open(info) as src, open(dest, "wb") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)


def patch_config():
    path = os.path.join(DUMPER_DIR, "config.json")
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
        if cfg.get("RequireAnyKey", True):
            cfg["RequireAnyKey"] = False
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
    except Exception:
        pass


def decompile(apk, out_dir, abi_choice, lib_override, meta_override, log):
    patch_config()
    os.makedirs(out_dir, exist_ok=True)
    scan = None
    try:
        lib_path = lib_override or None
        meta_path = meta_override or None
        extracted = os.path.join(out_dir, "extracted")

        if not (lib_path and meta_path):
            log("Scanning " + apk)
            scan = Scan()
            scan.add_zip(apk, os.path.basename(apk))

            if not lib_path:
                if scan.libs:
                    log("Architectures found: " + ", ".join(scan.abis()))
                lib = scan.pick_lib(abi_choice)
                if lib is None:
                    if scan.mono:
                        log("This looks like a Mono build (Assembly-CSharp.dll found), not IL2CPP. Use a .NET decompiler such as ILSpy or dnSpy instead.")
                    else:
                        log("No libil2cpp.so found in this file. If the game was built with IL2CPP, the library may be in a split APK or a different file.")
                    return False
                log("Using libil2cpp.so [%s]" % lib[0])
                lib_path = os.path.join(extracted, lib[0], "libil2cpp.so")
                extract(lib[1], lib[2], lib_path)

            if not meta_path:
                meta = scan.pick_meta()
                if meta is None:
                    log("No global-metadata.dat found in this file.")
                    return False
                log("Using metadata from " + meta[2])
                meta_path = os.path.join(extracted, "global-metadata.dat")
                extract(meta[0], meta[1], meta_path)

        with open(meta_path, "rb") as f:
            head = f.read(4)
        if head != META_MAGIC:
            log("global-metadata.dat does not have the standard header, so it is encrypted or modified.")
            log("Supply a decrypted copy in the 'global-metadata.dat (optional)' field and run again.")
            return False

        log("Running Il2CppDumper...")
        proc = subprocess.Popen(
            [DUMPER_EXE, lib_path, meta_path, out_dir],
            cwd=DUMPER_DIR,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=NO_WINDOW,
        )
        seen = []
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip()
            if line:
                seen.append(line.lower())
                log(line)
        proc.wait()

        dump = os.path.join(out_dir, "dump.cs")
        if proc.returncode != 0 or not os.path.exists(dump):
            text = "\n".join(seen)
            if "protected" in text or "auto mode" in text:
                log("The binary looks packed or protected, so the dumper could not locate the IL2CPP registration data. Try supplying an unpacked libil2cpp.so in the override field.")
            log("Decompile failed.")
            return False

        log("")
        log("Finished. Output folder: " + out_dir)
        for name in ("dump.cs", "DummyDll", "il2cpp.h", "script.json", "stringliteral.json"):
            p = os.path.join(out_dir, name)
            if os.path.exists(p):
                log("  " + name)
        return True
    except zipfile.BadZipFile:
        log("That file is not a valid APK or zip archive.")
        return False
    except Exception as e:
        log("Error: %s" % e)
        return False
    finally:
        if scan is not None:
            scan.close()


class App:
    def __init__(self, root):
        self.root = root
        root.title("IL2CPP Decompiler")
        root.geometry("780x680")
        root.minsize(660, 560)
        self.q = queue.Queue()
        self.apk = tk.StringVar()
        self.out = tk.StringVar()
        self.lib = tk.StringVar()
        self.meta = tk.StringVar()
        self.abi = tk.StringVar(value=AUTO)
        self.busy = False
        self.build()
        self.poll()

    def build(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill="both", expand=True)
        main.columnconfigure(1, weight=1)

        text = "Drop an APK here\nor click to browse" if HAS_DND else "Click to choose an APK"
        self.drop = tk.Label(main, text=text, relief="groove", bd=2, height=5, cursor="hand2", font=("Segoe UI", 12))
        self.drop.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 12))
        self.drop.bind("<Button-1>", lambda e: self.pick_apk())
        if HAS_DND:
            self.drop.drop_target_register(DND_FILES)
            self.drop.dnd_bind("<<Drop>>", self.on_drop_apk)

        self.row(1, "APK / XAPK", self.apk, self.pick_apk, self.set_apk)
        self.row(2, "Output folder", self.out, self.pick_out, self.out.set, folder=True)

        ttk.Label(main, text="Architecture").grid(row=3, column=0, sticky="w", pady=4)
        self.abi_box = ttk.Combobox(main, textvariable=self.abi, values=[AUTO] + ABI_ORDER, state="readonly", width=24)
        self.abi_box.grid(row=3, column=1, sticky="w", padx=8, pady=4)

        ttk.Separator(main).grid(row=4, column=0, columnspan=3, sticky="ew", pady=8)
        ttk.Label(main, text="Optional overrides (for unpacked or decrypted files)").grid(row=5, column=0, columnspan=3, sticky="w")
        self.row(6, "libil2cpp.so", self.lib, lambda: self.pick_file(self.lib, [("Shared library", "*.so"), ("All files", "*.*")]), self.lib.set)
        self.row(7, "global-metadata.dat", self.meta, lambda: self.pick_file(self.meta, [("Metadata", "*.dat"), ("All files", "*.*")]), self.meta.set)

        bar = ttk.Frame(main)
        bar.grid(row=8, column=0, columnspan=3, sticky="ew", pady=(12, 6))
        self.start_btn = ttk.Button(bar, text="Decompile", command=self.start)
        self.start_btn.pack(side="left")
        self.open_btn = ttk.Button(bar, text="Open output folder", command=self.open_out)
        self.open_btn.pack(side="left", padx=8)
        self.progress = ttk.Progressbar(bar, mode="indeterminate")
        self.progress.pack(side="left", fill="x", expand=True, padx=(8, 0))

        logframe = ttk.Frame(main)
        logframe.grid(row=9, column=0, columnspan=3, sticky="nsew")
        main.rowconfigure(9, weight=1)
        self.logbox = tk.Text(logframe, height=12, state="disabled", wrap="word", font=("Consolas", 9))
        sb = ttk.Scrollbar(logframe, command=self.logbox.yview)
        self.logbox.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.logbox.pack(side="left", fill="both", expand=True)

    def row(self, r, label, var, browse, drop_setter, folder=False):
        parent = self.drop.master
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="w", pady=4)
        entry = ttk.Entry(parent, textvariable=var)
        entry.grid(row=r, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(parent, text="Browse", command=browse).grid(row=r, column=2, pady=4)
        if HAS_DND:
            entry.drop_target_register(DND_FILES)

            def handler(event, setter=drop_setter):
                paths = self.root.tk.splitlist(event.data)
                if paths:
                    setter(paths[0])

            entry.dnd_bind("<<Drop>>", handler)
        return entry

    def pick_apk(self):
        path = filedialog.askopenfilename(
            title="Select APK",
            filetypes=[("Android packages", "*.apk *.xapk *.apks *.zip"), ("All files", "*.*")],
        )
        if path:
            self.set_apk(path)

    def set_apk(self, path):
        path = os.path.normpath(path)
        self.apk.set(path)
        self.drop.configure(text=os.path.basename(path))
        if not self.out.get():
            base = os.path.splitext(os.path.basename(path))[0]
            self.out.set(os.path.join(os.path.dirname(path), base + "_il2cpp"))

    def on_drop_apk(self, event):
        paths = self.root.tk.splitlist(event.data)
        if paths:
            self.set_apk(paths[0])

    def pick_out(self):
        path = filedialog.askdirectory(title="Select output folder")
        if path:
            self.out.set(os.path.normpath(path))

    def pick_file(self, var, types):
        path = filedialog.askopenfilename(filetypes=types)
        if path:
            var.set(os.path.normpath(path))

    def log(self, text):
        self.q.put(("log", text))

    def append(self, text):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", text + "\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def start(self):
        if self.busy:
            return
        if sys.platform != "win32":
            messagebox.showerror("Unsupported", "The bundled Il2CppDumper.exe only runs on Windows.")
            return
        if not os.path.exists(DUMPER_EXE):
            messagebox.showerror("Missing tool", "tools/Il2CppDumper/Il2CppDumper.exe was not found.")
            return
        apk = self.apk.get().strip()
        out = self.out.get().strip()
        lib = self.lib.get().strip()
        meta = self.meta.get().strip()
        if not out:
            messagebox.showwarning("Missing output", "Choose an output folder.")
            return
        if not (lib and meta) and not os.path.isfile(apk):
            messagebox.showwarning("Missing APK", "Choose an APK first.")
            return
        self.busy = True
        self.start_btn.state(["disabled"])
        self.progress.start(12)
        self.append("-" * 40)
        abi = self.abi.get()
        threading.Thread(target=self.work, args=(apk, out, abi, lib, meta), daemon=True).start()

    def work(self, apk, out, abi, lib, meta):
        ok = decompile(apk, out, abi, lib, meta, self.log)
        self.q.put(("done", ok))

    def poll(self):
        try:
            while True:
                kind, val = self.q.get_nowait()
                if kind == "log":
                    self.append(val)
                else:
                    self.busy = False
                    self.progress.stop()
                    self.start_btn.state(["!disabled"])
                    if val:
                        messagebox.showinfo("Done", "Decompile finished.")
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def open_out(self):
        path = self.out.get().strip()
        if not path or not os.path.isdir(path):
            return
        if sys.platform == "win32":
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", path])


def main():
    root = TkinterDnD.Tk() if HAS_DND else tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
