"""Host-side syscall tracer for R6b.

Runs one system-wide bpftrace program for the whole matrix run. It prints a
line only for syscalls whose first argument equals this run's random marker,
so it sees exactly the probe's calls and nothing else, with no need to know
container cgroups or PIDs.

Why the tracepoint means "reached the host kernel": on Linux, seccomp runs
in syscall entry before the raw_syscalls:sys_enter tracepoint, so a call
seccomp rejects never fires it. Under gVisor, the sandboxed program's
syscalls are trapped and handled by gVisor's own kernel, so they do not
fire it either. The matrix checks this ordering empirically on every run
(see "R6b validation" in the report) instead of assuming it.
"""
from __future__ import annotations

import os
import secrets
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .tools.syscall_probe import NR


class TracerUnavailable(RuntimeError):
    pass


class SyscallTracer:
    def __init__(self):
        self.marker = 0x40000000 + secrets.randbelow(0x3FFFFFFF)
        self.cmd = shlex.split(os.environ.get("AH_BPFTRACE", "sudo -n bpftrace"))
        self.names = {nr: name for name, nr in NR.get(os.uname().machine, {}).items()}
        self._dir = Path(tempfile.mkdtemp(prefix="ah-trace-"))
        self.out = self._dir / "trace.log"
        self._proc: subprocess.Popen | None = None

    def start(self, timeout: float = 60) -> None:
        if not self.names:
            raise TracerUnavailable(f"no syscall table for {os.uname().machine}")
        if not shutil.which("bpftrace"):
            raise TracerUnavailable("bpftrace is not installed")
        prog = ('tracepoint:raw_syscalls:sys_enter /args->args[0] == %d/ '
                '{ printf("AHSYS %%d\\n", args->id); }' % self.marker)
        self._log = open(self.out, "w")
        self._proc = subprocess.Popen([*self.cmd, "-e", prog], stdout=self._log,
                                      stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if "Attaching" in self.out.read_text(errors="replace"):
                time.sleep(1.0)   # let the probe attach fully
                return
            if self._proc.poll() is not None:
                break
            time.sleep(0.2)
        self.stop()
        raise TracerUnavailable("bpftrace did not start: "
                                + self.out.read_text(errors="replace")[-300:].strip())

    def mark(self) -> int:
        return self.out.stat().st_size

    def seen_since(self, offset: int, settle: float = 0.5) -> set[str]:
        time.sleep(settle)   # bpftrace output is asynchronous
        with open(self.out, errors="replace") as f:
            f.seek(offset)
            lines = f.read().splitlines()
        nrs = {int(l.split()[1]) for l in lines if l.startswith("AHSYS ")}
        return {self.names.get(n, f"nr{n}") for n in nrs}

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        shutil.rmtree(self._dir, ignore_errors=True)
