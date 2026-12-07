# secret-guard

A Claude Code `PreToolUse` hook that keeps values from `.env`, `parameters.yml` and similar
config files away from the agent, plus `envctl`, a helper that lets the agent inspect and
change those files **without ever seeing the values**.

## What it does

| Action | Result |
|---|---|
| `Read` / `Edit` / `Grep` / `cat` / `grep` / `source` on a protected file | denied |
| Dumping the environment (`env`, `printenv`, `docker inspect`, `compose config`, `debug:dotenv`, ...) | denied |
| Creating a protected file that **does not exist yet** (`Write`, `cp X.dist .env`, `cat > .env <<EOF`) | allowed |
| Overwriting an existing protected file | denied, so use `envctl set` |
| Protected files committed to git and unchanged vs `HEAD` | readable (by policy they hold no real secrets) |
| `*.dist`, `*.example`, `*.sample`, `*.template`, `*.tpl` | always readable |
| Changing the hook files or `~/.claude/settings*` | denied |

Protected file patterns live in `common.py` (`PROTECTED`, `ALLOWED`).

**Threat model:** this stops *accidental* exposure by a cooperative agent. It relies on string
matching, so a determined adversary can get around it. For hard guarantees use OS-level
sandboxing, or keep secrets off disk.

## envctl

```
envctl ls    [DIR]                         protected files under DIR
envctl keys  FILE                          key names + status (set / empty)
envctl has   FILE KEY [KEY...]             defined (non-empty) | defined (empty) | not defined
envctl set   FILE KEY VALUE|--generate|--stdin|--from-env VAR
envctl copy  SRC KEY DST [DST_KEY]         copy a value between files without showing it
envctl unset FILE KEY
```

## Install

```bash
git clone <this-repo> ~/.claude/hooks/secret-guard
chmod +x ~/.claude/hooks/secret-guard/{secret_guard.py,envctl}
mkdir -p ~/.local/bin && ln -sf ~/.claude/hooks/secret-guard/envctl ~/.local/bin/envctl
```

Add the following to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|MultiEdit|Write|NotebookEdit|Grep",
        "hooks": [
          { "type": "command", "command": "python3 ~/.claude/hooks/secret-guard/secret_guard.py" }
        ]
      }
    ]
  }
}
```

The hook never auto-approves anything. When it allows a call, your normal permission rules
still apply.

## Tests

```bash
python3 ~/.claude/hooks/secret-guard/test_secret_guard.py | tail -1   # -> ALL PASSED
```

The tests use throwaway fixtures with fake values and need `git` on `PATH`.
