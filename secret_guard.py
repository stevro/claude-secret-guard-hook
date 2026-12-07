#!/usr/bin/env python3
"""secret-guard: PreToolUse hook that keeps .env / parameters.yml values away from the agent.

Allows: checking/setting variables through `envctl` (never prints values).
Denies: reading, grepping, editing or dumping protected files and environment dumps.
Exception: protected files committed to git and unchanged vs HEAD (committed files never
hold real secrets by policy) - see common.tracked_clean.

Output protocol: deny -> JSON hookSpecificOutput.permissionDecision="deny".
Allow -> no output, exit 0 (normal permission rules still apply; we never auto-approve).

Threat model: accidental exposure by a cooperative agent (cat .env while debugging,
debug:container --parameters, docker inspect ...). A determined adversary can evade
string matching; use OS-level sandboxing / not having secrets on disk for that.
"""
import fnmatch
import json
import os
import re
import shlex
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
from common import (CANONICAL_NAMES, dirty_tracked_protected,  # noqa: E402
                    find_protected, is_protected, is_secret, mentioned_protected,
                    tracked_clean)

HELP = ("Use `envctl` instead: envctl ls | keys FILE | has FILE KEY | "
        "set FILE KEY VALUE|--generate|--stdin|--from-env VAR | copy SRC KEY DST | unset FILE KEY. "
        "Values are never shown, by design - do not try to work around this.")

GUARD_DIR = HERE
USER_SETTINGS = os.path.expanduser("~/.claude/settings")
DAH = "disable" "AllHooks"


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": f"[secret-guard] {reason}",
    }}))
    sys.exit(0)


def allow():
    sys.exit(0)


def is_guard_file(path):
    full = os.path.realpath(os.path.expanduser(path))
    return full.startswith(GUARD_DIR + os.sep) or full.startswith(USER_SETTINGS)


# ------------------------------------------------------------------ file tools

def check_file_tool(tool, ti, cwd):
    path = ti.get("file_path") or ti.get("notebook_path") or ""
    if path and not os.path.isabs(path):
        path = os.path.join(cwd, path)
    if is_secret(path) and not (tool == "Write" and not os.path.lexists(path)):
        # Creating a protected file that doesn't exist yet reveals nothing: allowed.
        # Overwriting an existing one (or Read/Edit) stays denied.
        verb = "read" if tool == "Read" else "modify"
        deny(f"{os.path.basename(path)} is a protected secrets file; you may not {verb} it directly. {HELP}")
    if tool != "Read":
        if is_guard_file(path):
            deny("secret-guard files and user settings are off-limits to the agent. Ask the user to change them.")
        if DAH in json.dumps(ti):
            deny("writing the hook kill-switch is not allowed. Ask the user.")
    allow()


# ------------------------------------------------------------------ Grep tool

def _expand_braces(g):
    m = re.search(r"\{([^{}]*)\}", g)
    if not m:
        return [g]
    out = []
    for alt in m.group(1).split(","):
        out += _expand_braces(g[:m.start()] + alt + g[m.end():])
    return out


def check_grep(ti, cwd):
    path = ti.get("path") or cwd
    if not os.path.isabs(path):
        path = os.path.join(cwd, path)
    if is_secret(path):
        deny(f"{os.path.basename(path)} is a protected secrets file; searching it would reveal values. {HELP}")
    if not os.path.isdir(path):
        allow()
    gtype = (ti.get("type") or "").lower()
    if gtype and gtype not in ("yaml", "yml"):
        allow()  # protected files never belong to other rg types
    candidates = list(find_protected(path))
    if gtype:
        candidates = [c for c in candidates if c.endswith((".yml", ".yaml"))]
    glob = ti.get("glob")
    if glob:
        globs = [g for raw in glob.split(",") for g in _expand_braces(raw.strip())]

        def match(p):
            rel = os.path.relpath(p, path)
            return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(p), g.split("/")[-1])
                       for g in globs if not g.startswith("!"))
        candidates = [c for c in candidates if match(c)]
    candidates = [c for c in candidates if not tracked_clean(c)]
    if not candidates:
        allow()
    flags = re.IGNORECASE if ti.get("-i") else 0
    if ti.get("multiline"):
        flags |= re.DOTALL
    try:
        rx = re.compile(ti.get("pattern", ""), flags)
    except re.error:
        rx = None
    hits = []
    for c in candidates:
        try:
            with open(c, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if rx is None or rx.search(text):
            hits.append(os.path.relpath(c, path))
    if hits:
        deny("this search would include protected secrets files (" + ", ".join(hits[:5]) +
             "). Narrow it with `glob` (e.g. \"*.php\"), `type`, or a more specific `path`. "
             "To check whether a variable exists use `envctl has FILE KEY`.")
    allow()


# ------------------------------------------------------------------ Bash

SECRETISH = r"\w*(?:PASS|PWD|SECRET|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|DSN|DATABASE_URL|AUTH)\w*"

BASH_RULES = [
    (r"/proc/[^\s/]+/environ", "process environment is protected"),
    (r"(?i)(?:\becho|\bprintf)\b[^|;&]*\$\{?(?!(?:OLD)?PWD\b)" + SECRETISH, "printing secret-looking variables is not allowed"),
    (r"(?:\bphp\s+(?:-\S+\s+)*-i\b|\bphpinfo\b)", "phpinfo prints environment variables"),
    (r"\bgetenv\s*\(|\$_ENV\b|\$_SERVER\b|\bos\.environ\b|\bprocess\.env\b|\bSystem\.getenv\b|\bENV\[",
     "reading environment variables in inline code is not allowed"),
    # docker / compose
    (r"\bdocker(?:\s+(?:container|image))?\s+inspect\b", "docker inspect shows container env (secrets from env_file)"),
    (r"\bdocker[-\s]compose\b[^;&|]*\bconfig\b", "compose config prints resolved env values"),
    (r"\bmake\s+(?:\S+=\S+\s+)*config\b", "`make config` prints the resolved compose config incl. env values"),
    (r"\bmake\s+dc\b[^;&|]*\bconfig\b", "compose config prints resolved env values"),
    # symfony console
    (r"\b(?:debug:container|container:debug)\b[^;&|]*--(?:parameters?|env-vars?|show-arguments)\b",
     "this prints container parameters / env values"),
    (r"\b(?:debug:config|config:debug)\b", "debug:config prints resolved configuration incl. credentials"),
    (r"\bdebug:dotenv\b", "debug:dotenv prints .env values"),
    (r"\bsecrets:(?:reveal|decrypt-to-local)\b|\bsecrets:list\b[^;&|]*--reveal", "revealing vault secrets is not allowed"),
    # guard tampering
    (re.escape(DAH), "disabling hooks is not allowed"),
]
BASH_RULES = [(re.compile(p), r) for p, r in BASH_RULES]

NAME_ONLY = {"ls", "find", "stat", "du", "tree", "test", "[", "[[", "file", "realpath", "basename", "dirname",
             "rm", "rmdir", "touch", "mkdir", "chmod", "chown"}  # never print contents
PREFIXES = {"sudo", "command", "nice", "time", "nohup", "builtin", "exec"}
OPS = {"|", "||", "&&", ";", "&", "\n", "|&", ";;", "(", ")"}
SHELLS = {"sh", "bash", "zsh", "dash", "ash"}
EXECERS = {"docker", "docker-compose", "podman", "kubectl", "ssh"}
WRITE_HINTS = re.compile(
    r"(?:>|\bsed\s+-i|(?:^|[\s;&|(])(?:cp|mv|rm|ln|tee|chmod|chown|truncate|install|perl|jq|python\d?(?:\.\d+)?)(?=\s|$))")
# When present, relative paths in the command may not refer to the host's cwd.
NONLOCAL = re.compile(r"(?:^|[\s;&|(])(?:cd|pushd|docker|docker-compose|podman|kubectl|ssh|scp|rsync|sh|bash|zsh|xargs)(?=\s|$)|\bgit\s+-C\b")


def normalize(cmd):
    """Remove quoting tricks: .e'n'v, .en\\v, ".env" -> .env"""
    return re.sub(r"""['"\\]""", "", cmd)


def tokenize(cmd):
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


def segments(tokens):
    seg = []
    for t in tokens:
        if t in OPS or (t and set(t) <= set(";&|()")):
            if seg:
                yield seg
            seg = []
        else:
            seg.append(t)
    if seg:
        yield seg


def program_of(seg):
    i = 0
    while i < len(seg) and (seg[i] in PREFIXES or re.match(r"^\w+=", seg[i])):
        i += 1
    return os.path.basename(seg[i]) if i < len(seg) else "", i


def _env_without_command(args):
    return not [a for a in args if not a.startswith("-") and not re.match(r"^\w+=", a)]


def env_dump(seg, depth=0):
    """True if this command segment prints the environment (incl. nested sh -c / docker exec)."""
    if depth > 3:
        return False
    prog, i = program_of(seg)
    args = seg[i + 1:]
    if prog == "printenv":
        return True
    if prog == "env" and _env_without_command(args):
        return True
    if prog == "set" and not args:
        return True
    if prog == "export" and (not args or args == ["-p"]):
        return True
    if prog in ("declare", "typeset") and args and all(a.startswith("-") for a in args) \
            and any(re.match(r"^-[a-zA-Z]*[px]", a) for a in args):
        return True
    if prog == "compgen" and any(a in ("-e", "-v") for a in args):
        return True
    if prog in EXECERS:
        if "printenv" in args:
            return True
        if "env" in args:
            k = len(args) - 1 - args[::-1].index("env")
            if _env_without_command(args[k + 1:]):
                return True
    # nested command strings: sh -c '...', docker exec c sh -c '...'
    for a in args:
        if " " in a or prog in SHELLS:
            try:
                inner = list(segments(tokenize(a)))
            except ValueError:
                continue
            if any(env_dump(s, depth + 1) for s in inner if s != seg):
                return True
    return False


def glob_hits_protected(token):
    if not re.search(r"[*?\[]", token):
        return False
    base = token.rstrip("/").split("/")[-1]
    return any(fnmatch.fnmatch(n, base) for n in CANONICAL_NAMES)


def is_envctl_call(tokens, raw):
    """The whole command is a single plain envctl invocation."""
    if not tokens:
        return False
    prog, idx = program_of(tokens)
    if prog != "envctl" or idx != 0:
        return False
    if any(t in OPS or t in ("<", ">", ">>", "<<", "<<<") or set(t) <= set(";&|()<>") for t in tokens):
        return False
    return "$(" not in raw and "`" not in raw


def is_stdin_pipe_to_envctl(segs, raw):
    """`<producer> | envctl set FILE KEY --stdin` where the producer doesn't touch protected files."""
    if len(segs) != 2 or "$(" in raw or "`" in raw:
        return False
    prod, last = segs
    prog, idx = program_of(last)
    return (prog == "envctl" and idx == 0 and "--stdin" in last
            and not mentioned_protected(" ".join(prod)) and raw.count("|") == 1
            and not re.search(r"[;&<>]", raw))


def word_is_secret(word, prog, cwd, local):
    """A token mentioning a protected name: is it a secret file (vs a clean committed one)?"""
    w = normalize(word).lstrip("<>")
    if prog == "git" and re.match(r"^[^:\s]+:[^\s]", w):
        return False  # git show REV:path -> committed content (policy: no real secrets)
    if not local or " " in w:
        return True
    if w.startswith("-") and "=" in w:
        w = w.split("=", 1)[1]
    return not tracked_clean(os.path.join(cwd, os.path.expanduser(w)))


CREATE_PROGS = {"cp", "install"}  # last argument is the destination


def creates_new_file(word, seg, k, prog, cwd, local):
    """seg[k] is a write target (`> F`, `>> F`, `cp SRC F`) and F doesn't exist yet.
    Creating a protected file reveals nothing; reading it later in the same command is still
    denied because that occurrence is not a write target."""
    if not local:
        return False
    is_redirect = k > 0 and seg[k - 1].startswith(">") and seg[k - 1] != ">&"
    is_dest = prog in CREATE_PROGS and k == len(seg) - 1 and k > 1
    if not (is_redirect or is_dest):
        return False
    w = normalize(word)
    if " " in w or re.search(r"[*?\[$`]", w):
        return False
    return not os.path.lexists(os.path.join(cwd, os.path.expanduser(w)))


GIT_WORKTREE = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?(?:diff|grep|stash\s+show)\b")
GIT_SAFE = re.compile(r"--(?:stat|name-only|name-status|shortstat|numstat|summary)\b")


def check_bash(ti, cwd):
    raw = ti.get("command", "") or ""
    cmd = normalize(raw)

    for rx, reason in BASH_RULES:
        if rx.search(cmd):
            deny(f"{reason}. {HELP}")

    try:
        tokens = tokenize(raw)
    except ValueError:
        tokens = None

    if tokens is None:
        # Unparseable: be conservative
        if mentioned_protected(cmd):
            deny(f"command touches a protected secrets file. {HELP}")
        allow()

    segs = list(segments(tokens))
    if is_envctl_call(tokens, raw) or is_stdin_pipe_to_envctl(segs, raw):
        allow()
    # guard tampering via shell
    if ("hooks/secret-guard" in cmd or ".claude/settings" in cmd) and WRITE_HINTS.search(cmd):
        deny("secret-guard files and user settings are off-limits to the agent. Ask the user to change them.")

    local = not NONLOCAL.search(cmd)
    for seg in segs:
        if env_dump(seg):
            deny(f"this prints environment variables (which hold secrets from .env / env_file). {HELP}")
        prog, idx = program_of(seg)
        has_redirect_in = any(t.startswith("<") for t in seg)
        name_only = prog in NAME_ONLY and not has_redirect_in and not (
            prog == "find" and any(t in ("-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls") for t in seg))
        # drop git exclude pathspecs (:!.env  :(exclude)**/.env*) and --exclude=... flags: they name files to SKIP
        words = [t for t in seg if not re.match(r"^(?::(?:!|\^|\(exclude)|--exclude(?:-dir)?=)", t)]
        redirect_targets = [seg[k + 1] for k, t in enumerate(seg[:-1]) if t.startswith(">") and t != ">&"]
        if name_only and not any(is_secret(os.path.join(cwd, t)) for t in redirect_targets):
            continue
        new_targets = {k for k, t in enumerate(seg) if mentioned_protected(normalize(t))
                       and creates_new_file(t, seg, k, prog, cwd, local)}
        words = [t for k, t in enumerate(seg) if k not in new_targets and t in words]
        secret_words = [w for w in words if mentioned_protected(normalize(w)) and word_is_secret(w, prog, cwd, local)]
        if secret_words:
            names = sorted({n for w in secret_words for n in mentioned_protected(normalize(w))})
            deny(f"command touches protected secrets file(s): {', '.join(names)}. {HELP}")
        globbed = [t for t in words if glob_hits_protected(t)]
        if globbed:
            deny(f"the glob {globbed[0]!r} could expand to a protected secrets file (e.g. .env, parameters.yml). "
                 f"Use a narrower pattern or exclude them. {HELP}")
        if prog in ("grep", "egrep", "fgrep") and any(re.match(r"^-[a-zA-Z]*[rR]", t) or t in ("--recursive", "--dereference-recursive") for t in seg):
            if not any(t.startswith("--exclude") for t in seg):
                deny("recursive grep would include .env / parameters.yml. Use the Grep tool, or add "
                     "--exclude='.env*' --exclude='parameters*.yml'.")
        if prog in ("rg", "ag", "ack") and any(t in ("--hidden", "-uu", "-uuu", "--no-ignore", "-u", "-.") for t in seg):
            deny("this search includes hidden/ignored files such as .env. Use the Grep tool.")

    # git diff / git grep / stash show read the WORKING TREE: only a problem when a committed
    # protected file has local changes. git show / log -p only show committed content.
    if GIT_WORKTREE.search(cmd) and not GIT_SAFE.search(cmd):
        dirty = dirty_tracked_protected(cwd)
        if dirty and not re.search(r":(?:!|\^|\(exclude[^)]*\))", raw):
            deny(f"committed secrets file(s) with local changes: {', '.join(dirty[:5])}; this output could "
                 "reveal them. Append exclusions, e.g.: -- . ':!**/.env*' ':!**/parameters*.yml' "
                 "(or use --stat / --name-only).")
    allow()


# ------------------------------------------------------------------ main

def main():
    raw_in = sys.stdin.read()
    try:
        data = json.loads(raw_in)
        tool = data.get("tool_name", "")
        ti = data.get("tool_input", {}) or {}
        cwd = data.get("cwd") or os.getcwd()
        if tool == "Bash":
            check_bash(ti, cwd)
        elif tool in ("Read", "Edit", "MultiEdit", "Write", "NotebookEdit"):
            check_file_tool(tool, ti, cwd)
        elif tool == "Grep":
            check_grep(ti, cwd)
        allow()
    except SystemExit:
        raise
    except Exception as e:
        # Fail closed only when the call looks secret-related; otherwise don't brick the session.
        if re.search(r"\.env|parameters|environ|secret", raw_in, re.I):
            deny(f"internal error ({type(e).__name__}); refusing a secret-related call to be safe.")
        allow()


if __name__ == "__main__":
    main()
