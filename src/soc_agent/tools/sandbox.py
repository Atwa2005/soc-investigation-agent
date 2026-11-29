"""Fail-closed Bubblewrap runner for explicitly allowlisted read-only utilities."""
from __future__ import annotations

import shutil
import os
import selectors
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from soc_agent.case.paths import confined_path


class SandboxUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str


class SandboxRunner:
    def __init__(self, allowed_executables: set[str], *, timeout: int = 15, max_output_bytes: int = 1_000_000):
        self.allowed = {str(Path(item).resolve()) for item in allowed_executables}
        if not 1 <= timeout <= 60 or not 1_024 <= max_output_bytes <= 4_000_000:
            raise ValueError("sandbox limits are outside supported bounds")
        self.timeout, self.max_output_bytes = timeout, max_output_bytes

    def run(self, executable: str, args: list[str], *, case_root: str | Path, readable_paths: list[str | Path] | None = None) -> SandboxResult:
        binary = str(Path(executable).resolve())
        if binary not in self.allowed or not Path(binary).is_file():
            raise PermissionError("executable is not allowlisted")
        if not isinstance(args, list) or not all(isinstance(arg, str) and "\x00" not in arg for arg in args):
            raise ValueError("sandbox arguments must be a list of strings without NUL characters")
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise SandboxUnavailable("Bubblewrap is required; command was not executed")
        root = Path(case_root).resolve()
        command = [bwrap, "--unshare-all", "--die-with-parent", "--tmpfs", "/", "--dir", "/dev", "--dev", "/dev", "--dir", "/proc", "--proc", "/proc", "--dir", "/tmp", "--tmpfs", "/tmp", "--dir", "/work", "--chdir", "/work"]
        created_dirs = {"/", "/dev", "/proc", "/tmp", "/work"}

        def ensure_target_parent(path: str) -> None:
            for parent in reversed(Path(path).parents):
                name = str(parent)
                if name != "." and name not in created_dirs:
                    command.extend(["--dir", name])
                    created_dirs.add(name)

        system_roots: list[Path] = []
        for host_dir in ("/usr", "/bin", "/sbin", "/lib", "/lib64"):
            source = Path(host_dir)
            if not source.exists():
                continue
            ensure_target_parent(host_dir)
            command.extend(["--dir", host_dir])
            command.extend(["--ro-bind", str(source.resolve()), host_dir])
            created_dirs.add(host_dir)
            system_roots.append(source.resolve())

        binary_path = Path(binary)
        if not any(binary_path == base or base in binary_path.parents for base in system_roots):
            ensure_target_parent(binary)
            command.extend(["--ro-bind", binary, binary])

        for item in readable_paths or []:
            candidate = Path(item)
            try:
                relative = candidate.relative_to(root) if candidate.is_absolute() else candidate
            except ValueError as exc:
                raise ValueError("sandbox inputs must be under the case root") from exc
            path = confined_path(root, relative)
            if not path.exists() or not path.is_file():
                raise ValueError("sandbox inputs must be existing files under the case root")
            ensure_target_parent(str(path))
            command.extend(["--ro-bind", str(path), str(path)])
        command.extend(["--", binary, *args])

        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        with subprocess.Popen(command, shell=False, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as process:
            selector = selectors.DefaultSelector()
            try:
                assert process.stdout is not None and process.stderr is not None
                selector.register(process.stdout, selectors.EVENT_READ, "stdout")
                selector.register(process.stderr, selectors.EVENT_READ, "stderr")
                deadline = time.monotonic() + self.timeout
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(f"sandbox command exceeded {self.timeout} seconds")
                    for key, _ in selector.select(min(remaining, 0.25)):
                        name = key.data
                        chunk = os.read(key.fileobj.fileno(), min(65_536, self.max_output_bytes + 1 - len(buffers[name])))
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        buffers[name].extend(chunk)
                        if len(buffers[name]) > self.max_output_bytes:
                            raise RuntimeError("sandbox output exceeds configured limit")
                return_code = process.wait()
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                selector.close()
        return SandboxResult(return_code, buffers["stdout"].decode("utf-8", errors="replace"), buffers["stderr"].decode("utf-8", errors="replace"))
