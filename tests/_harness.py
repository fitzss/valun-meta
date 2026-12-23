"""Shared lifetime management for the CLI, WAL workers and Node fixtures."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-B", "cli/valun_meta.py"]


@contextmanager
def workspace():
    # Keep SQLite and AF_UNIX on native storage even with TMPDIR on DrvFS.
    base = Path("/tmp" if os.name == "posix" else tempfile.gettempdir()).resolve()
    if base.is_relative_to(ROOT) or base.is_relative_to("/mnt/c"):
        raise RuntimeError(f"Test storage must be outside the checkout: {base}")
    if os.name == "nt" and "CODEX_SANDBOX_NETWORK_DISABLED" in os.environ:
        # Python 3.14's explicit Windows 0700 ACL excludes the restricted test
        # token. Inherit the user's temp ACL for this one mkdir only.
        mkdir = os.mkdir
        with patch.object(os, "mkdir", lambda path, mode: mkdir(path)):
            temp = tempfile.TemporaryDirectory(dir=base, prefix="valun-")
    else:
        temp = tempfile.TemporaryDirectory(dir=base, prefix="valun-")
    with temp as folder:
        yield Path(folder)


def hard_kill(process):
    assert process.poll() is None
    if os.name == "posix":
        os.kill(process.pid, signal.SIGKILL)
    else:
        process.kill()
    code = process.wait(timeout=15)
    assert code == (-signal.SIGKILL if os.name == "posix" else 1)


@contextmanager
def cli_daemon(work, owner, *, full=False, transport="auto"):
    cmd = [*CLI, "start", "--transport", transport, "--data-dir", work / "data",
           "--sock-dir", work / "run", "--owner-pubkey-hex", owner]
    if full:
        cmd.append("--sync-full")
    with subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        timer = threading.Timer(30, proc.kill)
        try:
            timer.start()
            line = proc.stdout.readline()
            timer.cancel()
            assert line, proc.stderr.read().decode(errors="replace")
            yield proc, json.loads(line)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
