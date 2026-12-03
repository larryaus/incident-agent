"""Read-only access to a target's source checkout: recent commits, code search and file reads."""

from __future__ import annotations

import re
import subprocess
from datetime import datetime
from fnmatch import fnmatch
from pathlib import Path

from .redaction import redact

_REF = re.compile(r"^[A-Za-z0-9][\w./~^-]{0,99}$")
# Files that hold credentials are never read, even when they are tracked.
_SECRET_FILES = (".env", ".env.*", "*.pem", "*.key", "*.p12", "*.jks", "id_rsa*", "*.tfstate", "credentials*")


class RepoError(RuntimeError):
    pass


class Repo:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        if not (self.root / ".git").exists():
            raise RepoError(f"{self.root} is not a git checkout")

    def _git(self, *args: str, timeout: float = 20.0) -> str:
        try:
            done = subprocess.run(
                ["git", "-c", f"safe.directory={self.root}", *args],
                cwd=self.root,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise RepoError(f"git {args[0]} timed out") from error
        # git grep exits 1 when nothing matches.
        if done.returncode not in (0, 1):
            raise RepoError(redact(done.stderr.strip())[:500] or f"git {args[0]} failed")
        return done.stdout

    def head(self) -> str:
        return self._git("log", "-1", "--format=%h %cI %s").strip()

    def recent_changes(self, since: datetime, until: datetime, limit: int = 30) -> str:
        out = self._git(
            "log",
            f"--since={since.isoformat()}",
            f"--until={until.isoformat()}",
            f"--max-count={limit}",
            "--name-status",
            "--format=%n%h %cI %an%n  %s",
        )
        return out.strip() or "no commits in that window"

    def show_commit(self, ref: str) -> str:
        if not _REF.match(ref):
            raise RepoError(f"not a commit reference: {ref!r}")
        commit = self._git("rev-parse", "--verify", f"{ref}^{{commit}}").strip()
        exclusions = [f":(exclude,glob)**/{pattern}" for pattern in _SECRET_FILES]
        # Pathspec filtering can turn a rename out of a protected file into an apparently new public file.
        # Inspect only path metadata first and exclude both ends of those changes before requesting a patch.
        names = self._git("show", "--format=", "--name-status", "-z", "--find-renames", commit, "--")
        entries = iter(names.rstrip("\0").split("\0"))
        for status in entries:
            if not status:
                continue
            old = next(entries)
            if status.startswith(("R", "C")):
                new = next(entries)
                if _is_secret(old) or _is_secret(new):
                    exclusions.extend([f":(exclude,literal){old}", f":(exclude,literal){new}"])
        return self._git("show", "--stat", "--patch", "--format=%H%n%an %cI%n%n%B", commit, "--", *exclusions)

    def search(self, pattern: str, path_glob: str | None = None, max_matches: int = 60) -> str:
        args = ["grep", "-n", "-I", "-E", "--max-count=10", "-e", pattern, "--"]
        if path_glob:
            args.append(path_glob)
        lines = [line for line in self._git(*args).splitlines() if not _is_secret(line.split(":", 1)[0])]
        if not lines:
            return "no matches"
        more = f"\n… {len(lines) - max_matches} more matches" if len(lines) > max_matches else ""
        return "\n".join(lines[:max_matches]) + more

    def read(self, path: str, start: int = 1, end: int | None = None, max_lines: int = 400) -> str:
        file = (self.root / path).resolve()
        if not file.is_relative_to(self.root) or ".git" in file.relative_to(self.root).parts:
            raise RepoError(f"{path} is outside the repository")
        if _is_secret(file.name):
            raise RepoError(f"{path} may hold credentials and is not read")
        if not file.is_file():
            raise RepoError(f"no file {path}")
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(start, 1)
        end = min(end or start + max_lines - 1, start + max_lines - 1, len(lines))
        body = "\n".join(f"{n:>5}  {lines[n - 1]}" for n in range(start, end + 1))
        return f"{path} lines {start}-{end} of {len(lines)}\n{body}"


def _is_secret(name: str) -> bool:
    base = Path(name).name
    return any(fnmatch(base, pattern) for pattern in _SECRET_FILES)
