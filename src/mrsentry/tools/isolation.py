"""OS-level isolation (bubblewrap) for commands that run repo-controlled code on the LLM's behalf.

The goal is to limit what a build/test command started by the repair agent can reach, whatever the model was
talked into running: no network unless asked for, no access to the runner's home directory (cloud/SSH/registry
credentials live there), no container sockets, and write access only to the checkout.

Linux only (needs bubblewrap and unprivileged user namespaces). Where it is unavailable the caller decides whether
to fall back or to refuse; `available()` is a real probe, not just a `which`.
"""

from __future__ import annotations

import functools
import logging
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

# Dependency caches builds usually need. Mounted read-only: a build run by the agent must not be able to poison
# the caches that later, trusted steps use. Tools that insist on writing there need `sandbox_rw_binds`.
DEFAULT_RO_BINDS: tuple[str, ...] = ("~/.m2", "~/.gradle", "~/.npm", "~/.yarn", "~/.cache", "~/.local/share/pnpm")


@functools.lru_cache(maxsize=4)
def available(bwrap: str = "bwrap") -> bool:
    """True when bubblewrap exists and can actually create a sandbox here (containers often forbid it)."""
    exe = shutil.which(bwrap)
    if not exe:
        return False
    probe = [exe, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "true"]
    try:
        return subprocess.run(probe, capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _existing(paths: tuple[str, ...] | list[str]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        q = Path(p).expanduser()
        if q.exists() and q not in out:
            out.append(q)
    return out


@dataclass(frozen=True)
class Isolation:
    root: Path                              # the checkout: the only read-write mount
    network: bool = False                   # False: no network at all inside the sandbox
    ro_binds: tuple[str, ...] = DEFAULT_RO_BINDS
    rw_binds: tuple[str, ...] = ()
    bwrap: str = "bwrap"

    def argv(self, cmd: list[str], cwd: Path) -> list[str]:
        """The command line that runs `cmd` in `cwd` inside the sandbox."""
        home = Path.home()
        a = [self.bwrap, "--die-with-parent", "--new-session", "--unshare-all"]
        if self.network:
            a.append("--share-net")
        # Order matters: later mounts are layered over earlier ones, so the tmpfs mounts come first and the
        # checkout and caches are bound back in afterwards (the checkout often lives under $HOME or /tmp).
        a += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
              "--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", str(home)]
        for p in _existing(self.ro_binds):
            a += ["--ro-bind", str(p), str(p)]
        for p in _existing(self.rw_binds):
            a += ["--bind", str(p), str(p)]
        root = self.root.resolve()
        a += ["--bind", str(root), str(root), "--chdir", str(cwd), "--", *cmd]
        return a
