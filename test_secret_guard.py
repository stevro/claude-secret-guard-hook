#!/usr/bin/env python3
"""Self-test for secret-guard + envctl. Uses throwaway fixtures with fake values.
Run: python3 ~/.claude/hooks/secret-guard/test_secret_guard.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
HOOK = os.path.join(HERE, "secret_guard.py")
ENVCTL = os.path.join(HERE, "envctl") if os.path.exists(os.path.join(HERE, "envctl")) else shutil.which("envctl")
SENTINEL = "S3NT1NEL"  # every fake secret contains this; it must never appear in envctl output

ENV = f"""# comment
APP_ENV=dev
DB_PASSWORD={SENTINEL}_db   # inline comment
export API_KEY='{SENTINEL}_api'
EMPTY=
QUOTED="{SENTINEL} with spaces"
MULTI="line1
{SENTINEL}_line2"
DUP=one
DUP={SENTINEL}_two
"""
PARAMS = f"""# This file is auto-generated during the composer install
parameters:
    database_host: 127.0.0.1
    database_port: 3306
    database_password: {SENTINEL}_pw   # keep
    mailer_password: null
    secret: '{SENTINEL}_sf'
    nested:
        token: {SENTINEL}_tok
"""

fails = 0


def check(name, cond, extra=""):
    global fails
    if not cond:
        fails += 1
    print(("PASS " if cond else "FAIL ") + name + (f"   -> {extra}" if not cond and extra else ""))


def envctl(*args, stdin=None, cwd=None):
    p = subprocess.run([sys.executable, ENVCTL, *args], capture_output=True, text=True, input=stdin, cwd=cwd)
    out = p.stdout + p.stderr
    check(f"no value leak: envctl {' '.join(args)[:50]}", SENTINEL not in out, out)
    return p.returncode, out


def hook(tool, ti, cwd):
    p = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": tool, "tool_input": ti, "cwd": cwd}),
                       capture_output=True, text=True)
    if p.returncode != 0:
        return "error:" + p.stderr
    if not p.stdout.strip():
        return "allow"
    return json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"]


def main():
    d = tempfile.mkdtemp(prefix="sg-test-")
    try:
        os.makedirs(f"{d}/app/config")
        open(f"{d}/.env", "w").write(ENV)
        open(f"{d}/.env.dist", "w").write("DB_PASSWORD=changeme\n")
        open(f"{d}/app/config/parameters.yml", "w").write(PARAMS)
        open(f"{d}/app/config/parameters.yml.dist", "w").write("parameters:\n    database_password: ~\n")
        open(f"{d}/src.php", "w").write("<?php echo 'hello DB_PASSWORD';\n")
        os.chmod(f"{d}/.env", 0o640)
        E, P = f"{d}/.env", f"{d}/app/config/parameters.yml"

        print("== envctl: dotenv")
        rc, out = envctl("keys", E)
        check("keys lists names", all(k in out for k in ["APP_ENV", "DB_PASSWORD", "API_KEY", "EMPTY", "MULTI"]), out)
        check("keys marks EMPTY empty", "EMPTY  [empty]" in out, out)
        rc, out = envctl("has", E, "DB_PASSWORD", "EMPTY", "NOPE")
        check("has statuses", "DB_PASSWORD: defined (non-empty)" in out and "EMPTY: defined (empty)" in out
              and "NOPE: not defined" in out and rc == 1, out)
        envctl("set", E, "DB_PASSWORD", "new pass'word$x")
        envctl("set", E, "MULTI", "single")
        envctl("set", E, "NEW_KEY", "abc")
        envctl("set", E, "GEN", "--generate", "16")
        envctl("set", E, "FROM_STDIN", "--stdin", stdin="piped-value\n")
        envctl("unset", E, "QUOTED")
        txt = open(E).read()
        check("set preserves inline comment", "# inline comment" in txt, txt)
        check("set quoted special chars", '"new pass\'word\\$x"' in txt, txt)
        check("multiline replaced", "line1" not in txt and "MULTI=single" in txt, txt)
        check("append new key", "NEW_KEY=abc\n" in txt, txt)
        check("generate 32 hex chars", any(l.startswith("GEN=") and len(l.strip()) == 4 + 32 for l in txt.splitlines()), txt)
        check("stdin value", "FROM_STDIN=piped-value" in txt, txt)
        check("unset", "QUOTED" not in txt, txt)
        check("export prefix kept", f"export API_KEY='{SENTINEL}_api'" in txt, txt)
        check("file mode preserved", oct(os.stat(E).st_mode & 0o777) == "0o640")
        envctl("set", E, "DUP", "x")
        check("duplicate: last updated", "DUP=one" in open(E).read() and "DUP=x" in open(E).read())

        print("== envctl: yaml")
        rc, out = envctl("keys", P)
        check("yaml keys", "parameters.database_password  [set]" in out and "parameters.mailer_password  [empty]" in out
              and "parameters.nested.token  [set]" in out, out)
        rc, out = envctl("has", P, "database_password", "parameters.nested.token", "missing")
        check("yaml has", "parameters.database_password: defined (non-empty)" in out and
              "parameters.nested.token: defined (non-empty)" in out and "parameters.missing: not defined" in out, out)
        envctl("set", P, "database_password", "p@ss: #1")
        envctl("set", P, "database_port", "3307", "--raw")
        envctl("set", P, "nested.token", "t2")
        envctl("set", P, "brand_new", "yes")
        envctl("set", P, "nested.inner_new", "n")
        envctl("unset", P, "mailer_password")
        import yaml
        y = yaml.safe_load(open(P))["parameters"]
        check("yaml set string w/ specials", y["database_password"] == "p@ss: #1", y)
        check("yaml raw int", y["database_port"] == 3307, y)
        check("yaml nested set", y["nested"]["token"] == "t2" and y["nested"]["inner_new"] == "n", y)
        check("yaml add", y["brand_new"] == "yes", y)
        check("yaml unset", "mailer_password" not in y, y)
        check("yaml comment preserved", "# keep" in open(P).read() and "auto-generated" in open(P).read())
        check("yaml 'yes' stays a string", isinstance(y["brand_new"], str))
        open(f"{d}/bad.yml", "w").write(f"parameters:\n  a: [{SENTINEL}\n")
        rc, out = envctl("keys", f"{d}/bad.yml")
        check("yaml parse error has no snippet", rc == 2 and "invalid YAML" in out, out)
        envctl("copy", E, "API_KEY", P, "api_key")
        check("copy between files", yaml.safe_load(open(P))["parameters"]["api_key"] == f"{SENTINEL}_api")
        rc, out = envctl("ls", d)
        check("ls finds protected only", ".env " in out and "parameters.yml " in out and ".dist" not in out, out)

        print("== hook: file tools")
        cases = [
            ("Read", {"file_path": E}, "deny"),
            ("Read", {"file_path": ".env"}, "deny"),
            ("Read", {"file_path": f"{d}/.env.dist"}, "allow"),
            ("Read", {"file_path": P}, "deny"),
            ("Read", {"file_path": f"{P}.dist"}, "allow"),
            ("Read", {"file_path": f"{d}/.env.local.php"}, "deny"),
            ("Read", {"file_path": "/proc/self/environ"}, "deny"),
            ("Read", {"file_path": f"{d}/app/cache/prod/appProdProjectContainer.php"}, "deny"),
            ("Read", {"file_path": f"{d}/app/cache/prod/appProdProjectContainerUrlMatcher.php"}, "allow"),
            ("Read", {"file_path": f"{d}/src.php"}, "allow"),
            ("Edit", {"file_path": E, "old_string": "a", "new_string": "b"}, "deny"),
            ("Write", {"file_path": E, "content": "X=1"}, "deny"),                    # overwrite existing
            ("Write", {"file_path": f"{d}/.env.local", "content": "X=1"}, "allow"),   # create new
            ("Write", {"file_path": ".env.test", "content": "X=1"}, "allow"),          # relative, new
            ("Write", {"file_path": P, "content": ""}, "deny"),
            ("Edit", {"file_path": f"{d}/.env.local", "old_string": "a", "new_string": "b"}, "deny"),
            ("Edit", {"file_path": os.path.expanduser("~/.claude/settings.json"), "old_string": "a", "new_string": "b"}, "deny"),
            ("Write", {"file_path": f"{HERE}/common.py", "content": ""}, "deny"),
            ("Write", {"file_path": f"{d}/.claude/settings.local.json", "content": '{"' + 'disable' + 'AllHooks": true}'}, "deny"),
            ("Write", {"file_path": f"{d}/src2.php", "content": "<?php"}, "allow"),
        ]
        print("== hook: Grep tool")
        cases += [
            ("Grep", {"pattern": "DB_PASSWORD", "path": d}, "deny"),
            ("Grep", {"pattern": "DB_PASSWORD", "path": E}, "deny"),
            ("Grep", {"pattern": "DB_PASSWORD", "path": d, "glob": "*.php"}, "allow"),
            ("Grep", {"pattern": "DB_PASSWORD", "path": d, "type": "php"}, "allow"),
            ("Grep", {"pattern": "hello", "path": d}, "allow"),
            ("Grep", {"pattern": "database_", "path": d, "type": "yaml"}, "deny"),
        ]
        print("== hook: Bash")
        B = lambda c, exp: ("Bash", {"command": c}, exp)  # noqa: E731
        cases += [
            # allowed
            B("envctl has .env DB_PASSWORD", "allow"),
            B(f"envctl set {P} database_password 'x y'", "allow"),
            B("op read op://vault/db/password | envctl set .env DB_PASSWORD --stdin", "allow"),
            B("ls -la", "allow"),
            B("ls -la .env*", "allow"),
            B("test -f .env && echo present", "allow"),
            B("find . -name '*.yml'", "allow"),
            B("cat .env.dist", "allow"),
            B("cat app/config/parameters.yml.dist", "allow"),
            B("python -m venv .venv", "allow"),
            B("grep -rn foo src/ --exclude='.env*'", "allow"),
            B("./sf.sh cache:clear", "allow"),
            B("./sf.sh debug:container", "allow"),
            B("set -euo pipefail; make test", "allow"),
            B("/usr/bin/env python3 x.py", "allow"),
            B("git status", "allow"),
            B("git log --oneline -5", "allow"),
            B("cat ~/.claude/settings.json", "allow"),
            # denied: direct reads
            B("cat .env", "deny"), B("head -3 .env.local", "deny"), B(f"less {P}", "deny"),
            B("grep DB_ .env", "deny"), B("sed -n 1p .env", "deny"), B("awk 1 .env", "deny"),
            B("python3 -c \"print(open('.env').read())\"", "deny"),
            B("source .env && echo $DB_PASSWORD", "deny"), B(". ./.env", "deny"),
            B("cp .env /tmp/x", "deny"), B("cat < .env", "deny"), B("wc -l < .env", "deny"),
            B("cat .e'n'v", "deny"), B('cat ".env"', "deny"), B("cat .en\\v", "deny"),
            B("cat .e*", "deny"), B("cat app/config/param*", "deny"), B("cat *", "deny"),
            B("find . -name '.env' -exec cat {} \\;", "deny"),
            B("echo X=1 >> .env", "deny"),
            B("docker exec php-container-cp cat /var/www/.env", "deny"),
            B("git show HEAD:cp.dev/app/config/parameters.yml", "allow"),  # committed content (policy)
            B("tar czf /tmp/a.tgz .env", "deny"),
            # Symfony compiled container holds all parameter values
            B("cat app/cache/dev/appDevDebugProjectContainer.php", "deny"),
            B("grep database_password var/cache/dev/App_KernelDevDebugContainer.php", "deny"),
            B("cat app/cache/dev/*", "deny"),
            B("ls -d app/cache/* 2>/dev/null", "allow"),
            B("rm -rf app/cache/*", "allow"),
            B("find . -name '*.php' 2>/dev/null | head", "allow"),
            B("ls > .env", "deny"),
            # creating protected files that don't exist yet
            B("cp .env.dist .env.local", "allow"),
            B("cat > .env.local <<'EOF'\nAPP_ENV=dev\nEOF", "allow"),
            B("printf 'APP_ENV=dev\\n' >> .env.local", "allow"),
            B("touch .env.local", "allow"),
            B("cp app/config/parameters.yml.dist app/config/parameters_test.yml", "allow"),
            B("cp .env.dist .env", "deny"),                          # exists -> overwrite
            B("cp .env.dist .env.local && cat .env.local", "deny"),  # read after create
            B("cp .env.local x.txt", "deny"),                        # protected file as source
            B("cd sub && cp x .env.local", "deny"),                  # cwd unknown
            B("docker exec c sh -c 'echo A=1 > .env.local'", "deny"),
            B("cp .env.dist .env.*", "deny"),                        # glob target
            # denied: recursive search
            B("grep -r PASSWORD .", "deny"), B("grep -Rn secret", "deny"), B("rg --hidden PASS", "deny"),
            # denied: env dumps
            B("printenv", "deny"), B("env", "deny"), B("env | grep DB", "deny"),
            B("docker exec php-container-cp env", "deny"), B("docker exec c printenv DB_PASSWORD", "deny"),
            B("cat /proc/1/environ", "deny"), B("set", "deny"), B("export -p", "deny"), B("declare -p", "deny"),
            B("echo $DB_PASSWORD", "deny"), B('printf "%s" "${MYSQL_ROOT_PASSWORD}"', "deny"),
            B("php -i", "deny"), B("php -r 'var_dump(getenv());'", "deny"), B("php -r 'print_r($_ENV);'", "deny"),
            B("python3 -c 'import os; print(os.environ)'", "deny"),
            B("docker inspect php-container-cp", "deny"), B("docker compose config", "deny"),
            B("docker-compose config", "deny"), B("make config", "deny"), B('make dc c="config"', "deny"),
            # denied: symfony
            B("./sf.sh debug:container --parameters", "deny"), B("./sf.sh debug:container --parameter=secret", "deny"),
            B("./sf.sh container:debug --parameters", "deny"), B("./sf.sh debug:config doctrine", "deny"),
            B("./sf.sh debug:dotenv", "deny"), B("bin/console secrets:reveal DB", "deny"),
            B("bin/console secrets:list --reveal", "deny"),
            # denied: tampering
            B("sed -i 's/x/y/' ~/.claude/hooks/secret-guard/secret_guard.py", "deny"),
            B("echo '{}' > ~/.claude/settings.json", "deny"),
            B("jq '." + "disable" + "AllHooks=true' x", "deny"),
            # envctl abuse
            B("envctl set .env K \"$(cat .env)\"", "deny"),
            B("envctl has .env K; cat .env", "deny"),
        ]
        for tool, ti, exp in cases:
            got = hook(tool, ti, d)
            check(f"{tool:5} {exp:5} {json.dumps(ti)[:90]}", got == exp, got)

        print("== hook: git (policy: committed files never hold real secrets)")
        G = ["git", "-C", d, "-c", "user.email=t@t", "-c", "user.name=t"]
        subprocess.run(["git", "init", "-q", d])
        subprocess.run(G + ["add", ".env", "src.php"])
        subprocess.run(G + ["commit", "-qm", "init"])

        def run(cases, label):
            for tool, ti, exp in cases:
                got = hook(tool, ti, d)
                check(f"[{label}] {tool:5} {exp:5} {json.dumps(ti)[:80]}", got == exp, got)

        # .env committed and clean -> readable; parameters.yml untracked -> still protected
        run([
            ("Read", {"file_path": E}, "allow"),
            ("Bash", {"command": "cat .env"}, "allow"),
            ("Bash", {"command": f"grep DB_ {E}"}, "allow"),
            ("Bash", {"command": "git diff"}, "allow"),
            ("Bash", {"command": "git log -p"}, "allow"),
            ("Bash", {"command": "git show HEAD:.env"}, "allow"),
            ("Bash", {"command": "git grep PASSWORD"}, "allow"),
            ("Grep", {"pattern": "DB_PASSWORD", "path": d}, "allow"),
            ("Read", {"file_path": P}, "deny"),
            ("Bash", {"command": "cat app/config/parameters.yml"}, "deny"),
            ("Bash", {"command": "docker exec c cat .env"}, "deny"),        # container file may differ
            ("Bash", {"command": "cd /elsewhere && cat .env"}, "deny"),    # cwd unknown
            ("Edit", {"file_path": E, "old_string": "a", "new_string": "b"}, "allow"),
        ], "clean")

        # local change to the committed .env -> protected again
        open(E, "a").write("LOCAL_ONLY=" + SENTINEL + "\n")
        tracked_clean_cache_note = "hook is a new process per call, so no stale cache"
        run([
            ("Read", {"file_path": E}, "deny"),
            ("Bash", {"command": "cat .env"}, "deny"),
            ("Bash", {"command": "git diff"}, "deny"),
            ("Bash", {"command": "git diff --cached"}, "deny"),
            ("Bash", {"command": "git grep PASSWORD"}, "deny"),
            ("Bash", {"command": "git diff -- . ':!**/.env*' ':!**/parameters*.yml'"}, "allow"),
            ("Bash", {"command": "git diff --stat"}, "allow"),
            ("Bash", {"command": "git log -p"}, "allow"),
            ("Bash", {"command": "git show HEAD:.env"}, "allow"),
            ("Grep", {"pattern": "LOCAL_ONLY", "path": d}, "deny"),
        ], "dirty")
        subprocess.run(G + ["add", ".env"])
        run([("Bash", {"command": "git diff --cached"}, "deny"), ("Read", {"file_path": E}, "deny")], "staged")

        print("== hook: false positives seen in real use")
        run([
            ("Bash", {"command": "cd ~/cargoplanning && git ls-files | grep -E 'env|parameters'"}, "allow"),
            ("Bash", {"command": "ls ~/.claude/hooks/secret-guard && git -C cp.dev status"}, "allow"),
            ("Bash", {"command": "env FOO=1 make test"}, "allow"),
            ("Bash", {"command": "printf '%s' \"$PWD\""}, "allow"),
            ("Bash", {"command": "echo $OLDPWD"}, "allow"),
            ("Bash", {"command": "echo $DB_PWD"}, "deny"),
            ("Bash", {"command": "docker exec c sh -c 'env | grep X'"}, "deny"),
            ("Bash", {"command": "kubectl exec p -- printenv"}, "deny"),
            ("Bash", {"command": "bash -c printenv"}, "deny"),
            ("Bash", {"command": "docker compose exec php env"}, "deny"),
        ], "fp")
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not fails else f'{fails} FAILED'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
