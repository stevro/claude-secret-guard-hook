"""Shared definitions for secret-guard (hook) and envctl (helper).

Edit PROTECTED / ALLOWED to change which files are guarded.
Patterns are matched against the file's basename with fnmatch.

Policy: files committed to git never contain real secrets. A protected file that is
tracked AND identical to HEAD is therefore readable; any local change (staged or not)
makes it protected again.
"""
import fnmatch
import functools
import os
import re
import subprocess

# Files whose values must never reach the agent.
PROTECTED = [
    ".env",
    ".env.*",            # .env.local, .env.prod, .env.local.php (Symfony dump-env) ...
    "*.env",             # docker env_file style: prod.env, db.env
    "parameters.yml",
    "parameters.yaml",
    "parameters_*.yml",
    "parameters_*.yaml",
    "*.decrypt.private.php",  # Symfony secrets vault decryption key
    # Symfony compiled container: holds every parameter value in plain text
    "*ProjectContainer.php",  # SF 2.x/3.x  app/cache/<env>/appDevDebugProjectContainer.php
    "*ProjectContainer.xml",  # SF 2.x/3.x  debug container dump
    "*Kernel*Container.php",  # SF 4+       var/cache/<env>/App_KernelDevDebugContainer.php
    "*Kernel*Container.xml",
]

# Templates without real values: always readable/editable.
ALLOWED = [
    "*.dist",
    "*.example",
    "*.sample",
    "*.template",
    "*.tpl",
]

# Absolute path patterns (fnmatch on the full path).
PROTECTED_PATHS = [
    "/proc/*/environ",
]

# Names used to test whether a shell glob could expand to a protected file.
CANONICAL_NAMES = [
    ".env", ".env.local", ".env.prod", ".env.dev", ".env.test",
    ".env.staging", ".env.production", ".env.local.php", "prod.env",
    "parameters.yml", "parameters.yaml", "parameters_prod.yml",
    "appDevDebugProjectContainer.php", "appProdProjectContainer.php",
    "appDevDebugProjectContainer.xml", "App_KernelDevDebugContainer.php",
]

# Directories skipped when scanning a tree.
SKIP_DIRS = {".git", "node_modules", "vendor", "var", "cache", ".idea",
             ".cache", "__pycache__", ".venv", "venv", "dist", "build"}


def is_protected(path: str) -> bool:
    """Matches a protected pattern (regardless of git state)."""
    if not path:
        return False
    path = os.path.expanduser(path)
    full = os.path.abspath(path)
    for pat in PROTECTED_PATHS:
        if fnmatch.fnmatch(full, pat):
            return True
    base = os.path.basename(path.rstrip("/"))
    if any(fnmatch.fnmatch(base, p) for p in ALLOWED):
        return False
    return any(fnmatch.fnmatch(base, p) for p in PROTECTED)


def _git(args, cwd):
    return subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=3)


@functools.lru_cache(maxsize=256)
def tracked_clean(path: str) -> bool:
    """True if path is committed to git and has no staged/unstaged changes vs HEAD."""
    full = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(full):
        return False
    d, name = os.path.split(full)
    try:
        if _git(["ls-files", "--error-unmatch", "--", name], d).returncode != 0:
            return False
        return _git(["diff", "--quiet", "HEAD", "--", name], d).returncode == 0
    except Exception:
        return False


def is_secret(path: str) -> bool:
    """Protected pattern AND not a clean committed file."""
    return is_protected(path) and not tracked_clean(path)


def dirty_tracked_protected(cwd: str):
    """Committed protected files that currently have local changes (shown by git diff/grep)."""
    try:
        out = _git(["status", "--porcelain", "-z", "--untracked-files=no"], cwd).stdout
    except Exception:
        return []
    return [e[3:] for e in out.split("\0") if len(e) > 3 and is_protected(e[3:])]


def is_yaml(path: str) -> bool:
    return path.endswith((".yml", ".yaml"))


def find_protected(root: str, max_depth: int = 6, max_entries: int = 50000):
    """Yield protected files under root (shallow, skipping heavy dirs)."""
    root = os.path.abspath(os.path.expanduser(root))
    if os.path.isfile(root):
        if is_protected(root):
            yield root
        return
    base_depth = root.rstrip("/").count("/")
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.count("/") - base_depth
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and depth < max_depth]
        for f in filenames:
            seen += 1
            if seen > max_entries:
                return
            p = os.path.join(dirpath, f)
            if is_protected(p):
                yield p


# Regex finding protected file names inside free text (shell commands).
# The name must start at a boundary so "os.environ" / "process.env" / ".venv" don't match.
_B = r"(?:^|(?<=[\s/=:<>(|;&,@]))"
NAME_RE = re.compile(
    _B + r"(?:"
    r"\.env(?:\.[\w.-]+)?"
    r"|[\w-]+\.env"
    r"|parameters(?:_[\w-]+)?\.ya?ml(?:\.[\w-]+)?"
    r"|[\w-]+\.decrypt\.private\.php"
    r"|\w*ProjectContainer\.(?:php|xml)"
    r"|\w*Kernel\w*Container\.(?:php|xml)"
    r")(?![\w.-])"
)


def mentioned_protected(text: str):
    """Protected file names mentioned in text (allowlisted templates excluded)."""
    out = []
    for m in NAME_RE.finditer(text):
        name = m.group(0)
        if is_protected(name):
            out.append(name)
    return out
