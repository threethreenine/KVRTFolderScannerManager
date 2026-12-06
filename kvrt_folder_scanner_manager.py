# -*- coding: utf-8 -*-
"""KVRT Folder Scanner Manager

Windows 10/11 GUI wrapper for Kaspersky Virus Removal Tool (KVRT.exe).
Uses only Python's standard library.

Features:
- Multiple JSON scan profiles; select one profile for each scan.
- Selectable profile directory and scan-log directory.
- Edit, create, rename, and delete scan profiles in the GUI.
- Scans folders and all file types contained in them.
- Silent mode (-silent) and silent auto-disinfection (-adinsilent) are off by default;
  each applies only when its checkbox is ticked.
- Never passes -processlevel.
"""

from __future__ import annotations

import ctypes
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import (
    BOTH,
    BooleanVar,
    END,
    LEFT,
    RIGHT,
    VERTICAL,
    W,
    X,
    Y,
    StringVar,
    Tk,
    filedialog,
    messagebox,
    simpledialog,
)
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText

APP_NAME = "KVRT Folder Scanner Manager"
RETENTION_DAYS = 30
MAX_RETAINED_JOBS = 20
MAX_GUI_LOG_LINES = 5000
MAX_OUTPUT_LINE_CHARS = 8192


def verify_kvrt_executable(path: Path) -> None:
    """Require a valid Authenticode signature issued to Kaspersky."""
    if not is_windows():
        raise RuntimeError("KVRT 签名校验只能在 Windows 上执行。")
    path = path.expanduser().resolve(strict=True)
    if not path.is_file() or path.suffix.casefold() != ".exe":
        raise ValueError("所选 KVRT 必须是有效的 .exe 文件。")
    if path.name.casefold() != "kvrt.exe":
        raise ValueError("为避免误执行其他程序，文件名必须是 KVRT.exe。")
    escaped = str(path).replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$s=Get-AuthenticodeSignature -LiteralPath '{escaped}'; "
        "[pscustomobject]@{Status=[string]$s.Status;"
        "Subject=[string]$s.SignerCertificate.Subject;"
        "Issuer=[string]$s.SignerCertificate.Issuer} | ConvertTo-Json -Compress"
    )
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not powershell.is_file():
        raise RuntimeError("找不到 Windows PowerShell，无法验证 KVRT 数字签名。")
    try:
        result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("KVRT 数字签名校验超时，已拒绝执行。") from exc
    except OSError as exc:
        raise RuntimeError("无法启动 PowerShell 进行 KVRT 数字签名校验。") from exc
    if result.returncode != 0:
        raise RuntimeError("KVRT 数字签名校验失败：" + (result.stderr.strip() or result.stdout.strip()))
    try:
        signature = json.loads(result.stdout.strip())
    except (ValueError, TypeError) as exc:
        raise RuntimeError("无法解析 KVRT 数字签名校验结果。") from exc
    status = str(signature.get("Status", "")).casefold()
    subject = str(signature.get("Subject", "")).casefold()
    if status != "valid" or "kaspersky" not in subject:
        raise RuntimeError(
            "KVRT 未通过可信发布者校验，已拒绝执行。"
            f"签名状态：{signature.get('Status', '未知')}；"
            f"签名者：{signature.get('Subject', '未知')}"
        )
# OFFICIAL_KVRT_PAGE = "https://www.kaspersky.com/downloads/free-virus-removal-tool"
OFFICIAL_KVRT_PAGE = "https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe"


def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def app_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    path = Path(base) / "KVRTFolderScannerManager"
    path.mkdir(parents=True, exist_ok=True)
    return path


def default_folders() -> list[str]:
    candidates = [
        Path.home() / "Downloads",
        Path.home() / "Desktop",
        Path.home() / "Documents",
        Path(os.environ.get("TEMP", str(Path.home() / "AppData" / "Local" / "Temp"))),
        Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "Temp",
    ]
    result: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        try:
            if item.exists() and item.is_dir():
                canonical = str(item.resolve())
                key = os.path.normcase(canonical)
                if key not in seen:
                    result.append(canonical)
                    seen.add(key)
        except OSError:
            continue
    return result


class ConfigStore:
    """Stores app-wide path preferences and individual JSON scan profiles."""

    def __init__(self) -> None:
        self.base_dir = app_data_dir()
        self.settings_path = self.base_dir / "settings.json"
        self.legacy_config_path = self.base_dir / "config.json"
        self.data_dir = self.base_dir / "KVRT_Data"
        self.jobs_dir = self.base_dir / "jobs"

        self.config_dir = self.base_dir / "configs"
        self.logs_dir = self.base_dir / "logs"
        self._load_settings()

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

        self._migrate_legacy_config()
        self.ensure_default_profile()

    def _load_settings(self) -> None:
        if not self.settings_path.exists():
            return
        try:
            with self.settings_path.open("r", encoding="utf-8") as file:
                settings = json.load(file)
            if not isinstance(settings, dict):
                raise ValueError("设置文件顶层必须是 JSON 对象")
            config_value = settings.get("config_dir")
            logs_value = settings.get("logs_dir")
            if config_value:
                self.config_dir = Path(str(config_value)).expanduser()
            if logs_value:
                self.logs_dir = Path(str(logs_value)).expanduser()
        except Exception:
            broken = self.settings_path.with_name(
                f"settings.broken-{int(time.time())}.json"
            )
            try:
                self.settings_path.replace(broken)
            except OSError:
                pass

    def save_settings(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "config_dir": str(self.config_dir),
            "logs_dir": str(self.logs_dir),
        }
        temp_path = self.settings_path.with_suffix(".json.tmp")
        with temp_path.open("w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)
        temp_path.replace(self.settings_path)

    @staticmethod
    def default_profile() -> dict:
        return {
            "kvrt_path": str(Path.home() / "Downloads" / "KVRT.exe"),
            "scan_folders": default_folders(),
            "silent_mode": False,
            "adinsilent": False,
        }

    @staticmethod
    def _clean_profile_data(data: dict) -> dict:
        defaults = ConfigStore.default_profile()
        folders = data.get("scan_folders", defaults["scan_folders"])
        if not isinstance(folders, list):
            folders = defaults["scan_folders"]
        clean_folders: list[str] = []
        seen: set[str] = set()
        for folder in folders:
            value = str(folder).strip()
            if not value:
                continue
            key = os.path.normcase(os.path.normpath(value))
            if key not in seen:
                clean_folders.append(value)
                seen.add(key)
        return {
            "kvrt_path": str(data.get("kvrt_path", defaults["kvrt_path"])).strip(),
            "scan_folders": clean_folders,
            "silent_mode": data.get("silent_mode") is True,
            "adinsilent": data.get("adinsilent") is True,
        }

    def _migrate_legacy_config(self) -> None:
        """Import the previous single config.json once, without deleting it."""
        if self.list_profiles() or not self.legacy_config_path.is_file():
            return
        try:
            with self.legacy_config_path.open("r", encoding="utf-8") as file:
                legacy = json.load(file)
            if isinstance(legacy, dict):
                profile = self._clean_profile_data(legacy)
                self.save_profile(self.config_dir / "default.json", profile)
        except Exception:
            # Keep the original file untouched; a fresh profile will be created.
            return

    def ensure_default_profile(self) -> None:
        if not self.list_profiles():
            self.save_profile(self.config_dir / "default.json", self.default_profile())

    def list_profiles(self) -> list[Path]:
        try:
            return sorted(
                (item for item in self.config_dir.glob("*.json") if item.is_file()),
                key=lambda item: item.name.casefold(),
            )
        except OSError:
            return []

    def load_profile(self, path: Path) -> dict:
        with path.open("r", encoding="utf-8") as file:
            loaded = json.load(file)
        if not isinstance(loaded, dict):
            raise ValueError("配置文件顶层必须是 JSON 对象")
        return self._clean_profile_data(loaded)

    def save_profile(self, path: Path, data: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        cleaned = self._clean_profile_data(data)
        temp_path = path.with_name(path.name + ".tmp")
        with temp_path.open("w", encoding="utf-8") as file:
            json.dump(cleaned, file, ensure_ascii=False, indent=2)
        temp_path.replace(path)

    @staticmethod
    def profile_path_for_name(directory: Path, name: str) -> Path:
        cleaned = re.sub(r'[<>:"/\\|?*]+', "_", name).strip(" .\t")
        if not cleaned:
            raise ValueError("配置名称不能为空或只包含非法字符。")
        if cleaned.casefold().endswith(".json"):
            cleaned = cleaned[:-5].strip(" .\t")
        if not cleaned:
            raise ValueError("配置名称无效。")
        return directory / f"{cleaned}.json"

    def create_profile(self, name: str, data: dict) -> Path:
        path = self.profile_path_for_name(self.config_dir, name)
        if path.exists():
            raise FileExistsError(f"配置文件已存在：{path.name}")
        self.save_profile(path, data)
        return path

    def rename_profile(self, old_path: Path, new_name: str) -> Path:
        new_path = self.profile_path_for_name(self.config_dir, new_name)
        if new_path == old_path:
            return old_path
        if new_path.exists():
            raise FileExistsError(f"目标配置名称已存在：{new_path.name}")
        old_path.replace(new_path)
        return new_path

    def delete_profile(self, path: Path) -> None:
        path.unlink()
        self.ensure_default_profile()

    def set_directories(self, config_dir: Path, logs_dir: Path) -> None:
        config_dir.mkdir(parents=True, exist_ok=True)
        logs_dir.mkdir(parents=True, exist_ok=True)
        if not config_dir.is_dir() or not logs_dir.is_dir():
            raise NotADirectoryError("配置目录和日志目录都必须是有效文件夹。")
        self.config_dir = config_dir.resolve()
        self.logs_dir = logs_dir.resolve()
        self.ensure_default_profile()
        self.save_settings()


    def cleanup_old_jobs(self) -> None:
        """Bound application-owned logs, scope files and per-job report folders."""
        cutoff = time.time() - RETENTION_DAYS * 86400
        job_pattern = re.compile(r"^\d{8}_\d{6}_[0-9a-f]{8}$", re.IGNORECASE)
        collections = [
            (self.jobs_dir, lambda p: p.is_file() and bool(re.fullmatch(
                r"\d{8}_\d{6}_[0-9a-f]{8}_scan_scope\.txt", p.name, re.IGNORECASE
            ))),
            # logs_dir is user-selectable: touch only files created by this app.
            (self.logs_dir, lambda p: p.is_file() and bool(re.fullmatch(
                r"\d{8}_\d{6}_[0-9a-f]{8}\.log", p.name, re.IGNORECASE
            ))),
            (self.data_dir, lambda p: p.is_dir() and bool(job_pattern.fullmatch(p.name))),
        ]
        for directory, predicate in collections:
            try:
                items = [p for p in directory.iterdir() if predicate(p)]
                items.sort(key=lambda p: p.stat().st_mtime, reverse=True)
                for index, item in enumerate(items):
                    try:
                        if item.stat().st_mtime < cutoff or index >= MAX_RETAINED_JOBS:
                            if item.is_dir():
                                import shutil
                                shutil.rmtree(item, ignore_errors=True)
                            else:
                                item.unlink(missing_ok=True)
                    except OSError:
                        continue
            except OSError:
                continue


class KVRTScanner:
    def __init__(self, store: ConfigStore, event_queue: queue.Queue):
        self.store = store
        self.event_queue = event_queue
        self._process: subprocess.Popen | None = None
        self._process_lock = threading.Lock()
        self._stop_requested = threading.Event()

    def _emit(self, kind: str, payload) -> None:
        try:
            self.event_queue.put_nowait((kind, payload))
        except queue.Full:
            if kind != "log":
                try:
                    self.event_queue.get_nowait()
                    self.event_queue.put_nowait((kind, payload))
                except (queue.Empty, queue.Full):
                    pass

    def _terminate_process(self, process: subprocess.Popen, force: bool = False) -> None:
        if process.poll() is not None:
            return
        if is_windows():
            try:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=8, check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                process.wait(timeout=5)
                return
            except (OSError, subprocess.TimeoutExpired):
                pass
        try:
            if force:
                process.kill()
            else:
                process.terminate()
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            try:
                process.kill()
                process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def stop(self) -> None:
        self._stop_requested.set()
        with self._process_lock:
            process = self._process
        if process and process.poll() is None:
            self._terminate_process(process)

    def scan(self, kvrt_path: Path, folders: list[Path],
             silent: bool = False, auto_disinfect: bool = False) -> None:
        if not is_windows():
            raise RuntimeError("此脚本只能在 Windows 上运行。")
        verify_kvrt_executable(kvrt_path)
        if not folders:
            raise ValueError("扫描目录列表为空。")

        valid_folders: list[Path] = []
        seen: set[str] = set()
        for folder in folders:
            if not folder.exists() or not folder.is_dir():
                self._emit("log", f"[跳过] 目录不存在或不是文件夹：{folder}")
                continue
            canonical = folder.resolve()
            key = os.path.normcase(str(canonical))
            if key not in seen:
                valid_folders.append(canonical)
                seen.add(key)
        if not valid_folders:
            raise ValueError("没有可扫描的有效文件夹。")

        self._stop_requested.clear()
        job_id = datetime.now().strftime("%Y%m%d_%H%M%S_") + uuid.uuid4().hex[:8]
        self.store.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.store.logs_dir.mkdir(parents=True, exist_ok=True)
        self.store.data_dir.mkdir(parents=True, exist_ok=True)
        self.store.cleanup_old_jobs()

        scope_file = self.store.jobs_dir / f"{job_id}_scan_scope.txt"
        report_dir = self.store.data_dir / job_id
        report_dir.mkdir(parents=True, exist_ok=False)
        scope_file.write_text("\r\n".join(str(path) for path in valid_folders), encoding="utf-8-sig")

        use_adinsilent = silent and auto_disinfect
        args = [str(kvrt_path.resolve())]
        if silent:
            args += ["-accepteula", "-silent"]
            if use_adinsilent:
                args.append("-adinsilent")
        args += ["-dontencrypt", "-details", "-customlist", str(scope_file), "-d", str(report_dir)]
        command_display = subprocess.list2cmdline(args)
        log_path = self.store.logs_dir / f"{job_id}.log"
        self._emit("log", "=" * 72)
        self._emit("log", f"扫描任务：{job_id}")
        self._emit("log", "扫描目录：")
        for folder in valid_folders:
            self._emit("log", f"  • {folder}")
        self._emit("log", f"启动命令：{command_display}")
        notice = (
            "提示：已启用静默模式自动杀毒（-adinsilent），检测到的威胁将由 KVRT 自动处理。"
            if use_adinsilent else
            "提示：已启用静默模式但未启用自动杀毒，KVRT 仅检测并记录，不自动清除/删除。"
            if silent else
            "提示：未启用静默模式，KVRT 以普通窗口方式运行，许可协议等由你在其界面中确认。"
        )
        self._emit("log", notice)
        self._emit("status", "KVRT 正在扫描……")

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        start_time = time.time()
        process = None
        return_code = -1
        try:
            with log_path.open("ab", buffering=0) as log_file:
                log_file.write((f"[{datetime.now().isoformat()}] {command_display}\r\n").encode("utf-8", "replace"))
                with log_path.open("rb", buffering=0) as reader:
                    reader.seek(0, os.SEEK_END)
                    process = subprocess.Popen(
                        args, stdout=log_file, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, creationflags=creationflags, close_fds=True,
                    )
                    with self._process_lock:
                        self._process = process
                    pending = b""
                    exited_at = None
                    while True:
                        if self._stop_requested.is_set() and process.poll() is None:
                            self._terminate_process(process)
                        if process.poll() is not None and exited_at is None:
                            exited_at = time.monotonic()
                        chunk = reader.read(65536)
                        if chunk:
                            pending += chunk
                            while b"\n" in pending:
                                raw, pending = pending.split(b"\n", 1)
                                self._emit("log", raw[:MAX_OUTPUT_LINE_CHARS].decode("utf-8", "replace").rstrip("\r"))
                            if len(pending) > MAX_OUTPUT_LINE_CHARS:
                                self._emit("log", pending[:MAX_OUTPUT_LINE_CHARS].decode("utf-8", "replace") + " …[超长输出已截断]")
                                pending = b""
                        else:
                            if exited_at is not None and time.monotonic() - exited_at >= 2.0:
                                break
                            time.sleep(0.15)
                    if pending:
                        self._emit("log", pending[:MAX_OUTPUT_LINE_CHARS].decode("utf-8", "replace").rstrip("\r"))
                return_code = process.wait(timeout=5)
        finally:
            if process is not None and process.poll() is None:
                self._terminate_process(process, force=True)
            with self._process_lock:
                self._process = None
            try:
                scope_file.unlink(missing_ok=True)
            except (OSError, UnboundLocalError):
                pass

        elapsed = int(time.time() - start_time)
        self._emit("log", f"KVRT 进程结束，退出代码：{return_code}，耗时：{elapsed} 秒")
        self._emit("log", f"KVRT 数据/报告目录：{report_dir}")
        self._emit("log", f"本工具日志：{log_path}")
        self._emit("scan_done", (return_code, log_path, report_dir))


class ScannerApp:
    def __init__(self, root: Tk):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry("1020x820")
        self.root.minsize(880, 680)

        self.store = ConfigStore()
        self.events: queue.Queue = queue.Queue(maxsize=5000)
        self.scanner = KVRTScanner(self.store, self.events)
        self.scan_active = False
        self._loading_profile = False
        self.profile_dirty = False
        self.current_profile_path: Path | None = None
        self.profile_paths: dict[str, Path] = {}

        self.profile_var = StringVar()
        self.kvrt_var = StringVar()
        self.config_dir_var = StringVar(value=str(self.store.config_dir))
        self.logs_dir_var = StringVar(value=str(self.store.logs_dir))
        self.status_var = StringVar(value="就绪")
        self.profile_status_var = StringVar(value="")
        self.silent_mode_var = BooleanVar(value=False)
        self.adinsilent_var = BooleanVar(value=False)

        self._build_ui()
        self.kvrt_var.trace_add("write", self._on_profile_edited)
        self.silent_mode_var.trace_add("write", self._on_profile_edited)
        self.adinsilent_var.trace_add("write", self._on_profile_edited)
        self._refresh_profiles()
        self._poll_events()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_ui(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 15, "bold"))
        style.configure("Hint.TLabel", foreground="#555555")

        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill=BOTH, expand=True)

        ttk.Label(outer, text="KVRT 文件夹扫描管理器", style="Title.TLabel").pack(anchor=W)
        ttk.Label(
            outer,
            text="通过多个 JSON 扫描配置管理扫描目录；可分别选择配置文件目录和扫描日志目录。",
            style="Hint.TLabel",
            wraplength=950,
        ).pack(anchor=W, pady=(4, 10))

        storage_frame = ttk.LabelFrame(outer, text="1. 存储位置", padding=8)
        storage_frame.pack(fill=X, pady=(0, 8))

        config_row = ttk.Frame(storage_frame)
        config_row.pack(fill=X, pady=2)
        ttk.Label(config_row, text="配置文件目录", width=13).pack(side=LEFT)
        ttk.Entry(config_row, textvariable=self.config_dir_var).pack(
            side=LEFT, fill=X, expand=True, padx=(0, 6)
        )
        ttk.Button(config_row, text="浏览…", command=self._choose_config_dir).pack(side=LEFT)

        logs_row = ttk.Frame(storage_frame)
        logs_row.pack(fill=X, pady=2)
        ttk.Label(logs_row, text="日志文件目录", width=13).pack(side=LEFT)
        ttk.Entry(logs_row, textvariable=self.logs_dir_var).pack(
            side=LEFT, fill=X, expand=True, padx=(0, 6)
        )
        ttk.Button(logs_row, text="浏览…", command=self._choose_logs_dir).pack(side=LEFT)
        ttk.Button(
            storage_frame, text="应用目录设置", command=self._apply_storage_dirs
        ).pack(anchor="e", pady=(5, 0))

        profile_frame = ttk.LabelFrame(outer, text="2. 扫描配置文件", padding=8)
        profile_frame.pack(fill=X, pady=(0, 8))
        profile_row = ttk.Frame(profile_frame)
        profile_row.pack(fill=X)
        ttk.Label(profile_row, text="当前配置", width=13).pack(side=LEFT)
        self.profile_combo = ttk.Combobox(
            profile_row, textvariable=self.profile_var, state="readonly"
        )
        self.profile_combo.pack(side=LEFT, fill=X, expand=True, padx=(0, 6))
        self.profile_combo.bind("<<ComboboxSelected>>", self._on_profile_selected)
        ttk.Button(profile_row, text="新建", command=self._create_profile).pack(side=LEFT, padx=2)
        ttk.Button(profile_row, text="重命名", command=self._rename_profile).pack(side=LEFT, padx=2)
        ttk.Button(profile_row, text="删除", command=self._delete_profile).pack(side=LEFT, padx=2)
        ttk.Button(profile_row, text="保存修改", command=self._save_current_profile).pack(
            side=LEFT, padx=(2, 0)
        )
        ttk.Label(
            profile_frame,
            textvariable=self.profile_status_var,
            style="Hint.TLabel",
        ).pack(anchor=W, pady=(5, 0))

        exe_frame = ttk.LabelFrame(outer, text="3. KVRT 程序", padding=8)
        exe_frame.pack(fill=X, pady=(0, 8))
        ttk.Entry(exe_frame, textvariable=self.kvrt_var).pack(
            side=LEFT, fill=X, expand=True, padx=(0, 6)
        )
        ttk.Button(exe_frame, text="选择 KVRT.exe", command=self._choose_kvrt).pack(
            side=LEFT, padx=3
        )
        ttk.Button(
            exe_frame,
            text="官方下载页",
            command=lambda: webbrowser.open(OFFICIAL_KVRT_PAGE),
        ).pack(side=LEFT)

        options_frame = ttk.LabelFrame(outer, text="4. 扫描选项", padding=8)
        options_frame.pack(fill=X, pady=(0, 8))
        ttk.Checkbutton(
            options_frame,
            text="静默模式（-silent）：勾选后 KVRT 以静默方式运行并自动接受许可协议",
            variable=self.silent_mode_var,
            command=self._sync_silent_options,
        ).pack(anchor=W)
        self.adinsilent_check = ttk.Checkbutton(
            options_frame,
            text="静默模式自动杀毒（-adinsilent）：仅在静默模式下生效，检测到威胁后自动杀毒",
            variable=self.adinsilent_var,
            state="disabled",
        )
        self.adinsilent_check.pack(anchor=W, pady=(4, 0))
        ttk.Label(
            options_frame,
            text="两项默认均不勾选。未勾选静默模式时，KVRT 以普通窗口运行；请谨慎开启自动杀毒。",
            style="Hint.TLabel",
        ).pack(anchor=W, pady=(5, 0))

        folders_frame = ttk.LabelFrame(outer, text="5. 当前配置的扫描目录", padding=8)
        folders_frame.pack(fill=BOTH, expand=False, pady=(0, 8))
        list_frame = ttk.Frame(folders_frame)
        list_frame.pack(fill=X, expand=True)
        self.folder_list = ttk.Treeview(
            list_frame, columns=("path",), show="headings", height=6, selectmode="extended"
        )
        self.folder_list.heading("path", text="扫描文件夹")
        self.folder_list.column("path", anchor=W, width=900)
        scrollbar = ttk.Scrollbar(list_frame, orient=VERTICAL, command=self.folder_list.yview)
        self.folder_list.configure(yscrollcommand=scrollbar.set)
        self.folder_list.pack(side=LEFT, fill=X, expand=True)
        scrollbar.pack(side=RIGHT, fill=Y)

        folder_buttons = ttk.Frame(folders_frame)
        folder_buttons.pack(fill=X, pady=(6, 0))
        ttk.Button(folder_buttons, text="添加文件夹…", command=self._add_folder).pack(
            side=LEFT, padx=(0, 6)
        )
        ttk.Button(folder_buttons, text="删除选中", command=self._remove_folders).pack(
            side=LEFT, padx=6
        )
        ttk.Label(
            folder_buttons,
            text="目录扫描会检查目录中的所有文件类型。",
            style="Hint.TLabel",
        ).pack(side=RIGHT)

        actions = ttk.Frame(outer)
        actions.pack(fill=X, pady=(0, 8))
        self.start_button = ttk.Button(
            actions, text="扫描当前配置", command=self._start_default_scan
        )
        self.start_button.pack(side=LEFT, padx=(0, 6))
        self.temp_button = ttk.Button(
            actions, text="临时扫描文件夹…", command=self._start_temp_scan
        )
        self.temp_button.pack(side=LEFT, padx=6)
        self.stop_button = ttk.Button(
            actions, text="停止扫描", command=self._stop_scan, state="disabled"
        )
        self.stop_button.pack(side=LEFT, padx=6)
        ttk.Button(
            actions, text="打开 KVRT 报告目录", command=self._open_report_dir
        ).pack(side=RIGHT)
        ttk.Button(actions, text="打开日志目录", command=self._open_log_dir).pack(
            side=RIGHT, padx=6
        )

        log_frame = ttk.LabelFrame(outer, text="6. 扫描日志（实时输出）", padding=8)
        log_frame.pack(fill=BOTH, expand=True)
        self.log_view = ScrolledText(
            log_frame, height=12, wrap="word", font=("Consolas", 9), state="disabled"
        )
        self.log_view.pack(fill=BOTH, expand=True)

        status = ttk.Frame(outer)
        status.pack(fill=X, pady=(8, 0))
        ttk.Label(status, textvariable=self.status_var).pack(side=LEFT)
        admin_text = (
            "管理员权限：已启用"
            if is_admin()
            else "管理员权限：未启用（部分系统区域可能无法完整扫描）"
        )
        ttk.Label(status, text=admin_text, style="Hint.TLabel").pack(side=RIGHT)

        self.path_hint = ttk.Label(
            outer,
            text="",
            style="Hint.TLabel",
            wraplength=950,
        )
        self.path_hint.pack(anchor=W, pady=(5, 0))

    def _sync_silent_options(self) -> None:
        """Auto-disinfection only applies in silent mode, so gate its checkbox on it."""
        if self.silent_mode_var.get():
            self.adinsilent_check.configure(state="normal")
        else:
            self.adinsilent_var.set(False)
            self.adinsilent_check.configure(state="disabled")

    def _update_path_hint(self) -> None:
        profile_path = str(self.current_profile_path) if self.current_profile_path else "未选择"
        self.path_hint.configure(
            text=(
                f"当前配置文件：{profile_path}\n"
                f"KVRT 数据/报告目录：{self.store.data_dir}"
            )
        )

    def _refresh_profiles(self, preferred: Path | None = None) -> None:
        self.store.ensure_default_profile()
        paths = self.store.list_profiles()
        self.profile_paths = {path.stem: path for path in paths}
        names = list(self.profile_paths)
        self.profile_combo.configure(values=names)
        if not names:
            raise RuntimeError("配置目录中没有可用的 JSON 配置文件。")

        selected_name = None
        if preferred:
            for name, path in self.profile_paths.items():
                if path == preferred:
                    selected_name = name
                    break
        if selected_name is None and self.current_profile_path:
            for name, path in self.profile_paths.items():
                if path == self.current_profile_path:
                    selected_name = name
                    break
        if selected_name is None:
            selected_name = names[0]

        self.profile_var.set(selected_name)
        self._load_profile(self.profile_paths[selected_name])

    def _load_profile(self, path: Path) -> None:
        try:
            data = self.store.load_profile(path)
        except Exception as exc:
            messagebox.showerror(
                "配置读取失败",
                f"无法读取配置文件：\n{path}\n\n原因：{exc}",
            )
            return

        self._loading_profile = True
        try:
            self.kvrt_var.set(data.get("kvrt_path", ""))
            for item in self.folder_list.get_children():
                self.folder_list.delete(item)
            for folder in data.get("scan_folders", []):
                self.folder_list.insert("", END, values=(folder,))
            self.silent_mode_var.set(data.get("silent_mode", False))
            self.adinsilent_var.set(data.get("adinsilent", False))
            self._sync_silent_options()
            self.current_profile_path = path
            self.profile_dirty = False
            self.profile_status_var.set("配置已加载")
        finally:
            self._loading_profile = False
        self._update_path_hint()

    def _on_profile_edited(self, *_args) -> None:
        if self._loading_profile:
            return
        self.profile_dirty = True
        self.profile_status_var.set("有未保存的修改")

    def _mark_profile_dirty(self) -> None:
        self.profile_dirty = True
        self.profile_status_var.set("有未保存的修改")

    def _save_current_profile(self, silent: bool = False) -> bool:
        if self.current_profile_path is None:
            if not silent:
                messagebox.showwarning("没有配置", "请先创建或选择一个扫描配置。")
            return False
        try:
            data = {
                "kvrt_path": self.kvrt_var.get().strip(),
                "scan_folders": self._folder_values(),
                "silent_mode": self.silent_mode_var.get(),
                "adinsilent": self.adinsilent_var.get(),
            }
            self.store.save_profile(self.current_profile_path, data)
            self.profile_dirty = False
            self.profile_status_var.set("配置已保存")
            self._update_path_hint()
            if not silent:
                messagebox.showinfo(
                    "保存成功", f"当前扫描配置已保存：\n{self.current_profile_path}"
                )
            self._log(f"[配置] 已保存：{self.current_profile_path}")
            return True
        except Exception as exc:
            messagebox.showerror("保存失败", str(exc))
            return False

    def _confirm_pending_changes(self) -> bool:
        if not self.profile_dirty:
            return True
        answer = messagebox.askyesnocancel(
            "配置尚未保存",
            "当前配置有未保存的修改。\n\n选择“是”保存修改；选择“否”放弃修改；选择“取消”返回。",
        )
        if answer is None:
            return False
        if answer:
            return self._save_current_profile(silent=True)
        return True

    def _on_profile_selected(self, _event=None) -> None:
        name = self.profile_var.get()
        path = self.profile_paths.get(name)
        if path is None or path == self.current_profile_path:
            return
        old_path = self.current_profile_path
        if not self._confirm_pending_changes():
            if old_path:
                self.profile_var.set(old_path.stem)
            return
        self._load_profile(path)

    def _create_profile(self) -> None:
        if not self._confirm_pending_changes():
            return
        name = simpledialog.askstring("新建扫描配置", "请输入新配置名称：", parent=self.root)
        if name is None:
            return
        try:
            path = self.store.create_profile(
                name,
                {
                    "kvrt_path": self.kvrt_var.get().strip(),
                    "scan_folders": default_folders(),
                },
            )
            self._refresh_profiles(preferred=path)
            self._log(f"[配置] 已新建：{path}")
        except Exception as exc:
            messagebox.showerror("新建配置失败", str(exc))

    def _rename_profile(self) -> None:
        if self.current_profile_path is None:
            return
        if not self._confirm_pending_changes():
            return
        old_path = self.current_profile_path
        name = simpledialog.askstring(
            "重命名扫描配置",
            "请输入新的配置名称：",
            initialvalue=old_path.stem,
            parent=self.root,
        )
        if name is None:
            return
        try:
            new_path = self.store.rename_profile(old_path, name)
            self._refresh_profiles(preferred=new_path)
            self._log(f"[配置] 已重命名：{old_path.name} -> {new_path.name}")
        except Exception as exc:
            messagebox.showerror("重命名失败", str(exc))

    def _delete_profile(self) -> None:
        if self.current_profile_path is None:
            return
        path = self.current_profile_path
        warning = f"确定删除配置文件吗？\n\n{path}\n\n此操作不可撤销。"
        if self.profile_dirty:
            warning += "\n当前未保存的修改也会一并丢弃。"
        if not messagebox.askyesno("删除扫描配置", warning):
            return
        try:
            self.store.delete_profile(path)
            self.current_profile_path = None
            self.profile_dirty = False
            self._refresh_profiles()
            self._log(f"[配置] 已删除：{path}")
        except Exception as exc:
            messagebox.showerror("删除失败", str(exc))

    def _choose_config_dir(self) -> None:
        selected = filedialog.askdirectory(
            title="选择扫描配置文件目录",
            initialdir=self.config_dir_var.get() or str(self.store.config_dir),
            mustexist=False,
        )
        if selected:
            self.config_dir_var.set(selected)

    def _choose_logs_dir(self) -> None:
        selected = filedialog.askdirectory(
            title="选择扫描日志目录",
            initialdir=self.logs_dir_var.get() or str(self.store.logs_dir),
            mustexist=False,
        )
        if selected:
            self.logs_dir_var.set(selected)

    def _apply_storage_dirs(self) -> None:
        if self.scan_active:
            messagebox.showwarning("扫描进行中", "扫描期间不能修改存储目录。")
            return
        config_text = self.config_dir_var.get().strip()
        logs_text = self.logs_dir_var.get().strip()
        if not config_text or not logs_text:
            messagebox.showwarning("目录不能为空", "请填写配置文件目录和日志文件目录。")
            return
        if not self._confirm_pending_changes():
            return
        try:
            new_config_dir = Path(config_text).expanduser().resolve()
            new_logs_dir = Path(logs_text).expanduser().resolve()
            config_changed = new_config_dir != self.store.config_dir.resolve()
            self.store.set_directories(new_config_dir, new_logs_dir)
            self.config_dir_var.set(str(self.store.config_dir))
            self.logs_dir_var.set(str(self.store.logs_dir))
            if config_changed:
                self.current_profile_path = None
                self._refresh_profiles()
            self._log(
                f"[目录] 配置文件目录：{self.store.config_dir}；日志目录：{self.store.logs_dir}"
            )
            messagebox.showinfo("目录设置已应用", "配置文件目录和日志文件目录已更新。")
        except Exception as exc:
            messagebox.showerror("目录设置失败", str(exc))

    def _choose_kvrt(self) -> None:
        selected = filedialog.askopenfilename(
            title="选择 Kaspersky Virus Removal Tool",
            filetypes=[("KVRT executable", "KVRT.exe"), ("Executable", "*.exe"), ("All files", "*.*")],
        )
        if selected:
            self.kvrt_var.set(selected)

    def _add_folder(self) -> None:
        selected = filedialog.askdirectory(title="选择需要扫描的文件夹", mustexist=True)
        if not selected:
            return
        canonical = str(Path(selected).resolve())
        existing = {os.path.normcase(x) for x in self._folder_values()}
        if os.path.normcase(canonical) not in existing:
            self.folder_list.insert("", END, values=(canonical,))
            self._mark_profile_dirty()

    def _remove_folders(self) -> None:
        selected = self.folder_list.selection()
        if not selected:
            return
        for item in selected:
            self.folder_list.delete(item)
        self._mark_profile_dirty()

    def _folder_values(self) -> list[str]:
        return [
            str(self.folder_list.item(item, "values")[0])
            for item in self.folder_list.get_children()
        ]

    def _validate_and_start(self, folders: list[str], label: str) -> None:
        if self.scan_active:
            messagebox.showwarning(
                "扫描进行中", "当前已有扫描任务，请等待完成或先停止当前任务。"
            )
            return
        kvrt_text = self.kvrt_var.get().strip()
        if not kvrt_text:
            messagebox.showwarning("缺少 KVRT.exe", "请先选择从卡巴斯基官方下载的 KVRT.exe。")
            return
        kvrt_path = Path(kvrt_text).expanduser()
        if not kvrt_path.is_file():
            messagebox.showerror(
                "找不到 KVRT.exe", f"文件不存在：\n{kvrt_path}\n\n请检查路径或重新选择。"
            )
            return
        valid = [Path(value).expanduser() for value in folders if Path(value).expanduser().is_dir()]
        if not valid:
            messagebox.showwarning("没有有效目录", "请至少添加一个存在的扫描文件夹。")
            return

        silent = self.silent_mode_var.get()
        auto_disinfect = silent and self.adinsilent_var.get()

        # Silent mode passes -accepteula, so the user must confirm EULA/Privacy/KSN first.
        if silent:
            notice_lines = [
                "KVRT 静默扫描会通过 -accepteula 自动接受卡巴斯基的最终用户许可协议、隐私政策和 KSN 声明。",
                "继续表示你已阅读并同意 KVRT 首次运行时适用的相关条款。",
                (
                    "已勾选“静默模式自动杀毒”（-adinsilent）：检测到的威胁将由 KVRT 自动杀毒。"
                    if auto_disinfect
                    else "未勾选“静默模式自动杀毒”：检测到威胁后只生成报告，不自动清除。"
                ),
            ]
        else:
            notice_lines = [
                "未勾选静默模式：KVRT 将以普通窗口方式启动，许可协议等由你在 KVRT 界面中确认。",
            ]
        accepted = messagebox.askyesno(
            "KVRT 扫描确认",
            "\n\n".join(notice_lines) + f"\n\n即将执行：{label}\n\n是否继续？",
        )
        if not accepted:
            return

        # Persist the selected profile before launching the scan.
        if self.current_profile_path is not None and not self._save_current_profile(silent=True):
            return
        self.scan_active = True
        self.start_button.configure(state="disabled")
        self.temp_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_var.set("正在启动 KVRT……")
        self._log(f"[开始] {label}")

        thread = threading.Thread(
            target=self._scan_worker,
            args=(kvrt_path, valid, silent, auto_disinfect),
            daemon=True,
        )
        thread.start()

    def _scan_worker(
        self, kvrt_path: Path, folders: list[Path], silent: bool, auto_disinfect: bool
    ) -> None:
        try:
            self.scanner.scan(
                kvrt_path, folders, silent=silent, auto_disinfect=auto_disinfect
            )
        except Exception as exc:
            self.events.put(("error", str(exc)))

    def _start_default_scan(self) -> None:
        profile_name = self.current_profile_path.stem if self.current_profile_path else "当前配置"
        self._validate_and_start(self._folder_values(), f"配置“{profile_name}”扫描")

    def _start_temp_scan(self) -> None:
        selected = filedialog.askdirectory(title="选择本次临时扫描的文件夹", mustexist=True)
        if selected:
            self._validate_and_start([selected], f"临时扫描：{selected}")

    def _stop_scan(self) -> None:
        if self.scan_active:
            self.status_var.set("正在请求停止扫描……")
            self.scanner.stop()
            self._log("[操作] 已向 KVRT 发送停止请求。")

    def _open_report_dir(self) -> None:
        try:
            os.startfile(str(self.store.data_dir))
        except Exception as exc:
            messagebox.showerror("无法打开目录", str(exc))

    def _open_log_dir(self) -> None:
        try:
            os.startfile(str(self.store.logs_dir))
        except Exception as exc:
            messagebox.showerror("无法打开目录", str(exc))

    def _log(self, message: str) -> None:
        self.log_view.configure(state="normal")
        self.log_view.insert(END, message[:MAX_OUTPUT_LINE_CHARS] + "\n")
        line_count = int(self.log_view.index("end-1c").split(".")[0])
        if line_count > MAX_GUI_LOG_LINES:
            self.log_view.delete("1.0", f"{line_count - MAX_GUI_LOG_LINES}.0")
        self.log_view.see(END)
        self.log_view.configure(state="disabled")

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "log":
                    self._log(str(payload))
                elif kind == "status":
                    self.status_var.set(str(payload))
                elif kind == "error":
                    self.scan_active = False
                    self.start_button.configure(state="normal")
                    self.temp_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")
                    self.status_var.set("扫描启动失败或异常退出")
                    self._log(f"[错误] {payload}")
                    messagebox.showerror("扫描失败", str(payload))
                elif kind == "scan_done":
                    return_code, log_path, data_dir = payload
                    self.scan_active = False
                    self.start_button.configure(state="normal")
                    self.temp_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")
                    self.status_var.set(f"扫描结束，KVRT 退出代码：{return_code}")
                    if return_code == 0:
                        self._log("[完成] KVRT 扫描进程正常结束。请查看报告确认检测结果。")
                    else:
                        self._log(
                            "[提示] KVRT 返回非零退出代码；请检查报告目录和日志，"
                            "不能仅凭退出代码判断是否发现病毒。"
                        )
                    self._log(f"[报告目录] {data_dir}")
                    self._log(f"[本工具日志] {log_path}")
        except queue.Empty:
            pass
        self.root.after(150, self._poll_events)

    def _on_close(self) -> None:
        if self.scan_active:
            if not messagebox.askyesno(
                "退出确认", "扫描仍在运行。退出将尝试停止 KVRT，是否继续？"
            ):
                return
            self.scanner.stop()
        if self.profile_dirty:
            answer = messagebox.askyesnocancel(
                "退出前保存",
                "当前配置有未保存的修改。\n\n是否保存后退出？",
            )
            if answer is None:
                return
            if answer and not self._save_current_profile(silent=True):
                return
        self.root.destroy()


def main() -> int:
    if not is_windows():
        print("KVRT Folder Scanner Manager只能在 Windows 10/11 上运行。", file=sys.stderr)
        return 2
    root = Tk()
    ScannerApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
