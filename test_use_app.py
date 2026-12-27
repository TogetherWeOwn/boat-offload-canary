"""An agent uses a project's app through use-app while it works, and its change alone decides the checks.

Real here: sudo, unshare, setpriv, two different users, the throwaway layers over /tmp, /var/tmp, /dev/shm and the agent's
home, every process, PostgreSQL, cargo, the relay's main() and, in RealCodex, the Codex program with its own sandbox.
Stand-ins: the model, GitHub's sign-in and the gateway's web address. The firewall is never set up.

The relay mounts over /tmp and ends every process of its user. So the tests move into a mount and process namespace of
their own first, where alone the user codexagent exists. Nothing in there reaches the server.

Run one class at a time with: CHECK_IMPL=<folder> python3 -IB test_use_app.py <class>
"""
import base64
import contextlib
import hashlib
import io
import itertools
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import resource
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

NAMESPACE = r"""
mount -t tmpfs tmpfs /srv
mkdir /srv/home /srv/etc /srv/rust /srv/tmp /srv/tmp.work
# What a test leaves in /tmp goes away with it.
chmod --reference=/tmp /srv/tmp
mount -t overlay overlay -o lowerdir=/tmp,upperdir=/srv/tmp,workdir=/srv/tmp.work /tmp
# GitHub's machine has this user already, and folders that belong to it.
agent=$(id -u codexagent 2> /dev/null || echo 64999)
for file in passwd group shadow; do
    grep -v '^codexagent:' /etc/$file > /srv/etc/$file || :
    chmod --reference=/etc/$file /srv/etc/$file; chown --reference=/etc/$file /srv/etc/$file
done
echo "codexagent:x:$agent:$agent::/srv/home/codexagent:/bin/bash" >> /srv/etc/passwd
echo "codexagent:x:$agent:" >> /srv/etc/group
echo 'codexagent:!:20000::::::' >> /srv/etc/shadow
for file in passwd group shadow; do mount --bind /srv/etc/$file /etc/$file; done
install -d -m 700 -o codexagent -g codexagent /srv/home/codexagent
install -d -o "$1" -g "$2" /srv/test
test -z "$3" || mount --bind "$3" /srv/rust
uid=$1 gid=$2; shift 3
# This shell stays process 1, because something has to clear away processes that lost their parent.
setpriv --reuid="$uid" --regid="$gid" --init-groups -- "$@" || exit $?
exit 0
"""
if __name__ == "__main__" and "TEST_NAMESPACE" not in os.environ:
    cargo = subprocess.run(["rustup", "which", "cargo"], capture_output=True, text=True, cwd="/").stdout.strip() if shutil.which("rustup") else ""
    os.execvp("sudo", ["sudo", "-n", "unshare", "--mount", "--pid", "--fork", "--mount-proc", "--kill-child", "--",
                       "/bin/sh", "-euc", NAMESPACE, "namespace", str(os.getuid()), str(os.getgid()),
                       str(Path(cargo).resolve().parent.parent) if cargo else "", "env", *(f"{k}={v}" for k, v in os.environ.items() if k in ("PATH", "HOME", "CHECK_IMPL")),
                       "TEST_NAMESPACE=1", *sys.orig_argv])

SRC = Path(os.environ.get("CHECK_IMPL", Path(__file__).parent)).resolve()
sys.path.insert(0, str(SRC))
# What the tests make for the relay stays outside the agent's places. The project folders lie where they lie on GitHub's machine.
TOOLS, ROOT = Path("/srv/test"), Path(tempfile.mkdtemp(prefix="test-use-app-", dir="/var/tmp"))
os.environ.update({"GH_CODEX_" + name: str(TOOLS / name.lower()) for name in (
    "GATEWAY_URL", "JOB_SPEC", "BIN", "CARGO_HOME", "CONTROL_DUMMY")})
os.environ.update(GH_CODEX_REPO_DIR=str(ROOT / "repo_dir"), GH_CODEX_BASE_DIR=str(ROOT / "base_dir"),
                  GH_CODEX_AGENT_HOME="/srv/home/codexagent", GH_CODEX_AGENT_USER="codexagent")
import runner_relay as r
handoff = None

PATH = "/usr/local/bin:/usr/bin:/bin"
REPO, USER = r.REPO_DIR, r.AGENT_USER
APP = '''import http.server, json, sys
class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        ok = self.path != "/me" or self.headers["Authorization"] == "Bearer test-login"
        body = json.dumps({"app": sys.argv[2], "path": self.path} if ok else {"error": "sign in"}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), App).serve_forever()
'''
GET = "curl -s --retry 40 --retry-connrefused --retry-delay 0 --retry-max-time 8"


def as_agent(*cmd):
    return ["sudo", "-n", "-u", r.AGENT_USER, "--", "env", "-i", "PATH=" + PATH, "HOME=" + str(r.AGENT_HOME), *cmd]


def layers_off():
    """Back to the machine as set-up left it, where a test can prepare the project."""
    places = subprocess.run(["findmnt", "-nro", "TARGET", "-S", "agent-layer"], capture_output=True, text=True).stdout.split()
    for place in places:
        subprocess.run(["sudo", "-n", "umount", place], check=True)


def start_agent():
    """The machine as the relay gives it to the agent. Older versions had no layers."""
    if hasattr(r, "fresh_layers"):
        r.fresh_layers()


def relay_of(commit):
    """The relay of another version, from a file next to this one or from git."""
    path = Path(__file__).resolve().with_name(f"relay_{commit}.py")
    code = path.read_bytes() if path.exists() else subprocess.run(
        ["git", "-C", str(path.parent), "show", commit + ":runner_relay.py"], check=True, capture_output=True).stdout
    module = types.ModuleType("relay_" + commit.replace("-", "_"))
    exec(compile(code, str(path), "exec"), module.__dict__)
    return module


def setUpModule():
    ROOT.chmod(0o755)
    for folder in (REPO / "sub", TOOLS / "bin"):
        folder.mkdir(parents=True)
    (REPO / "app.py").write_text(APP)
    shutil.copytree(REPO, r.BASE_DIR)
    subprocess.run(["sudo", "-n", "chown", "-R", f"{USER}:{USER}", str(REPO)], check=True)
    # Never write to the server's own /usr/local/bin.
    r.USE_APP = str(TOOLS / "bin/use-app")


def tearDownModule():
    layers_off()
    subprocess.run(["sudo", "-n", "rm", "-rf", "--", str(ROOT)], check=True)


class Case(unittest.TestCase):
    def setUp(self):
        layers_off()
        start_agent()

    def open(self, seconds=60, repo="TogetherWeOwn/game-data-api"):
        apps = r.AppRuns(PATH, ["EXTRA=1"], repo, time.monotonic() + seconds)
        self.enterContext(apps)
        return apps

    def start(self, *args, cwd=REPO):
        return subprocess.Popen(as_agent(r.USE_APP, *args), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def use(self, *args, cwd=REPO):
        run = self.start(*args, cwd=cwd)
        out, err = run.communicate(timeout=40)
        return run.returncode, out, err

    def wait_for(self, ready):
        end = time.monotonic() + 15
        while not ready():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.05)


class HandOver(Case):
    def test_agent_starts_uses_and_stops_an_app_in_one_call(self):
        apps = self.open()
        code, out, err = self.use(f"python3 {REPO}/app.py 8765 shop & {GET} http://127.0.0.1:8765/items")
        self.assertEqual((code, json.loads(out)), (0, {"app": "shop", "path": "/items"}), err)
        self.assertEqual(subprocess.run(["pgrep", "-f", f"{REPO}/app.py"]).returncode, 1, "the app outlived its call")
        self.assertEqual([(row["exit_code"], "app.py 8765 shop" in row["command"]) for row in apps.rows], [(0, True)])

    def test_failure_keeps_its_exit_code_and_both_outputs(self):
        apps = self.open()
        self.assertEqual(self.use("echo seen; echo wrong >&2; exit 7"), (7, "seen\n", "wrong\n"))
        self.assertEqual(self.use("kill -9 $$")[0], 137)
        self.assertEqual(self.use("if")[0], 2)
        self.assertEqual([row["exit_code"] for row in apps.rows], [7, 137, 2])

    def test_command_runs_in_the_callers_folder(self):
        self.open()
        self.assertEqual(self.use("sleep 0 & pwd", cwd=REPO / "sub")[1], f"{REPO}/sub\n")

    def test_wrong_usage_starts_nothing(self):
        apps = self.open()
        for args in ((), ("--help",), ("node", "app.mjs"), ("--database",)):
            code, _, err = self.use(*args)
            self.assertEqual(code, 125)
        self.assertIn("usage: use-app", err)
        self.assertEqual(apps.rows, [])

    def test_long_output_keeps_the_end_and_says_so(self):
        self.open()
        code, out, err = self.use("seq 1 20000; echo short >&2")
        note, rest = out.split("\n", 1)
        self.assertIn("was cut", note)
        self.assertEqual(len(rest), 20000)
        self.assertTrue(rest.endswith("19999\n20000\n"))
        self.assertEqual((code, err), (0, "short\n"))
        exact = "x" * 20000
        self.assertEqual(self.use("printf 'x%.0s' $(seq 20000)")[1], exact)

    def test_endless_output_does_not_fill_the_relays_memory(self):
        self.open()
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        code, out, _ = self.use("yes | head -c 1000000000; echo end")
        self.assertEqual((code, out[-6:]), (0, "y\nend\n"))
        self.assertLess(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before, 50000)

    def test_two_calls_at_once_use_the_same_port_without_a_clash(self):
        apps = self.open()
        # Each side waits until the other one's app has answered, so the two must overlap.
        def side(me, other):
            return (f"python3 app.py 8765 {me} & {GET} http://127.0.0.1:8765/ > {me}.out; "
                    f"for i in $(seq 100); do test -s {other}.out && break; sleep 0.1; done; "
                    f"test -s {other}.out && {GET} http://127.0.0.1:8765/again")
        runs = {me: self.start(side(me, other)) for me, other in (("one", "two"), ("two", "one"))}
        for me, run in runs.items():
            out, err = run.communicate(timeout=30)
            self.assertEqual((run.returncode, json.loads(out)["app"]), (0, me), err)
        self.assertEqual(len(apps.rows), 2)


class Isolation(Case):
    def test_same_user_environment_and_limits_as_an_acceptance_check(self):
        self.open()
        look = ("id; env | grep -vE '^(SHLVL|OLDPWD|_)=' | sort; ulimit -a; ip -o link | wc -l; "
                "grep -E '^(Cap|NoNewPrivs|Seccomp|Groups)' /proc/self/status; ls -d /proc/[0-9]* | wc -l; "
                "for n in net pid mnt ipc uts user; do readlink /proc/self/ns/$n | grep -c .; done")
        code, seen, _ = self.use(look)
        self.assertEqual(code, 0)
        check = r._run_as_agent(f"{{ {look}; }} > /tmp/{ROOT.name}; tail -c +1 /tmp/{ROOT.name} | sha256sum", PATH, ["EXTRA=1"])
        self.addCleanup(subprocess.run, ["sudo", "-n", "rm", "-f", "/tmp/" + ROOT.name])
        expected = subprocess.run(["sudo", "-n", "cat", "/tmp/" + ROOT.name], capture_output=True, text=True).stdout
        self.assertTrue(check["passed"])
        # A check has one shell less, so it can count one process less.
        def plain(text):
            return [line for line in text.splitlines() if not line.isdigit() or int(line) < 2]
        self.assertEqual(plain(seen), plain(expected))
        self.assertIn("CapEff:\t0000000000000000", seen)
        self.assertIn("NoNewPrivs:\t1", seen)

    def test_only_the_layers_and_private_folders_can_be_written(self):
        """GitHub's machine has a million writable files outside them, with every tool that the checks use."""
        open_folder = Path(subprocess.check_output(["sudo", "-n", "mktemp", "-d", "/opt/test-use-app-XXXXXX"], text=True).strip())
        self.addCleanup(subprocess.run, ["sudo", "-n", "rm", "-rf", str(open_folder)])
        subprocess.run(["sudo", "-n", "chmod", "777", str(open_folder)], check=True)
        self.open()
        places = [f"{folder}/{ROOT.name}" for folder in (open_folder, "/run/lock", "/dev/mqueue", "/usr/local/bin", "/tmp", "/dev/shm", r.AGENT_HOME, REPO)]
        touch = "for place in " + " ".join(places) + "; do touch $place 2> /dev/null && echo $place; done; true"
        subprocess.run(as_agent("bash", "-c", f"touch {places[0]} && rm {places[0]}"), check=True)
        expected = [place for place in places if not place.startswith((str(open_folder), "/run/", "/usr/"))]
        self.assertEqual(self.use(touch)[1].split(), expected)
        self.assertEqual(r._run_as_agent(touch + "; true", PATH, [])["output_tail"].split(), expected)
        for place in (*places[1:3], places[0]):
            self.assertFalse(os.path.lexists(place), "it reached the machine")

    def test_relay_and_internet_are_out_of_reach(self):
        os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "relay-only-value"
        self.addCleanup(os.environ.pop, "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        self.open()
        srv, port = r.start_loopback_relay("job-token", "high")
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        knock = "timeout 3 bash -c 'exec 3<>/dev/tcp/{}/{}' && echo open"
        relay = knock.format("127.0.0.1", port)
        self.assertEqual(subprocess.run(as_agent("bash", "-c", relay), capture_output=True, text=True).stdout, "open\n")
        for command in (relay, knock.format("1.1.1.1", 443), "getent hosts github.com", "sudo -n true",
                        f"kill -0 {os.getpid()}", f"tr '\\0' ' ' < /proc/{os.getpid()}/cmdline | grep test_use_app",
                        "env | grep -i relay-only", "grep -aq relay-only-value /proc/[0-9]*/environ"):
            with self.subTest(command):
                code, out, _ = self.use(command)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, "")

    def test_output_and_proof_go_through_sanitize(self):
        apps = self.open()
        token = "ghp_" + "a" * 30
        code, out, err = self.use(f"echo {token}; echo {token} >&2")
        self.assertEqual((code, out, err), (0, "[REDACTED]\n", "[REDACTED]\n"))
        self.assertNotIn(token, json.dumps(apps.rows))


class Untrusted(Case):
    GOOD = {"command": "touch ran", "cwd": str(REPO), "database": False}

    def setUp(self):
        super().setUp()
        self.apps = self.open()

    def answer(self, make, owner=None):
        """Let the agent leave something in the hand-over folder and return the relay's answer to it."""
        name = secrets.token_hex(16)
        subprocess.run([*(owner or as_agent()), "bash", "-ec", make, "make", str(self.apps.requests / name)], check=True, cwd=REPO)
        answer = self.apps.answers / name
        self.wait_for(answer.exists)
        return json.loads(answer.read_text())

    def refused(self, make, owner=None):
        answer = self.answer(make, owner)
        self.assertEqual((answer["exit_code"], answer["stdout"]), (125, ""))
        self.assertIn("use-app: ", answer["stderr"])
        self.assertFalse((REPO / "ran").exists())
        self.assertEqual(self.apps.rows, [])

    def write(self, value):
        text = value if isinstance(value, str) else json.dumps(value)
        return f"cat > \"$1.draft\" <<'REQUEST'\n{text}\nREQUEST\nmv \"$1.draft\" \"$1\""

    def tearDown(self):
        # The same request in the right form still works after every refusal.
        answer = self.answer(self.write(self.GOOD))
        self.assertEqual(answer, {"exit_code": 0, "stdout": "", "stderr": ""})
        self.assertTrue((REPO / "ran").exists())
        subprocess.run(["sudo", "-n", "rm", str(REPO / "ran")], check=True)

    def test_symlink(self):
        good = self.apps.requests / "good"
        self.refused(self.write(self.GOOD).replace('"$1"', f'"{good}"') + f'\nln -s "{good}" "$1"')
        self.refused('ln -s /etc/passwd "$1"')

    def test_wrong_owner(self):
        self.refused(self.write(self.GOOD), owner=["env"])

    def test_not_a_regular_file(self):
        self.refused('mkfifo "$1"')
        self.refused('mkdir "$1"')

    def test_oversized(self):
        self.refused(self.write(self.GOOD | {"command": "touch ran #" + "x" * 20000}))

    def test_unreadable_or_malformed(self):
        self.refused(self.write(self.GOOD).replace("mv ", 'chmod 200 "$1.draft"; mv '))
        for value in ("", "not json", "[" * 9000, [], self.GOOD | {"user": "root"}, {"command": "touch ran"},
                      self.GOOD | {"command": ["touch", "ran"]}, self.GOOD | {"command": " "}, self.GOOD | {"cwd": None},
                      self.GOOD | {"database": "yes"}, self.GOOD | {"command": "touch ran\0"},
                      self.GOOD | {"command": "touch ran \ud800"}):
            with self.subTest(str(value)[:40]):
                self.refused(self.write(value))

    def test_other_names_are_ignored(self):
        for name in ("f" * 31, "F" * 32, "f" * 32 + ".json", " " + "f" * 31):
            subprocess.run(as_agent("bash", "-ec", self.write(self.GOOD), "make", str(self.apps.requests / name)), check=True)
        self.use("true")
        self.assertFalse((REPO / "ran").exists())
        self.assertEqual(len(self.apps.rows), 1)
        self.apps.rows.clear()

    def test_agent_cannot_write_answers_or_replace_the_folders(self):
        for command in (f"touch {self.apps.answers}/x", f"mv {self.apps.requests} {self.apps.folder}/x",
                        f"rm -rf {self.apps.folder}; test ! -e {self.apps.answers}", f"echo x > {r.USE_APP}"):
            self.assertNotEqual(subprocess.run(as_agent("bash", "-c", command), capture_output=True).returncode, 0, command)


class Time(Case):
    def test_a_call_ends_at_its_limit(self):
        with patch.object(r, "APP_SECONDS", 1):
            self.open()
            started = time.monotonic()
            code, out, err = self.use("echo started; python3 app.py 8765 slow")
        self.assertEqual((code, out), (124, "started\n"))
        self.assertIn("stopped after 1 seconds", err)
        self.assertLess(time.monotonic() - started, 6)

    def test_no_call_runs_past_the_agents_deadline(self):
        apps = self.open(seconds=12)
        # It ignores the first signal, so only the final one ends it.
        self.assertEqual(self.use("trap '' TERM; while :; do sleep 0.2; done")[0], 137)
        self.assertLess(time.monotonic(), apps.deadline + 0.5)
        code, _, err = self.use("true")
        self.assertEqual((code, len(apps.rows)), (125, 1))
        self.assertIn("almost over", err)

    def test_everything_ends_with_the_agent(self):
        beat = "import time\nwhile True: open('{}/{}','a').write('x'); time.sleep(0.02)"
        with r.AppRuns(PATH, [], "TogetherWeOwn/game-data-api", time.monotonic() + 60) as apps:
            calls = [self.start(f"setsid python3 -c \"{beat.format(REPO, f'beat{i}')}\" & sleep 50") for i in range(4)]
            self.wait_for(lambda: all((REPO / f"beat{i}").exists() for i in range(4)))
            calls.append(self.start("touch late"))
            self.wait_for(lambda: len(apps.jobs) == 5)
            ended = time.monotonic()
        self.assertLess(time.monotonic() - ended, 3)
        sizes = [(REPO / f"beat{i}").stat().st_size for i in range(4)]
        time.sleep(0.3)
        self.assertEqual([(REPO / f"beat{i}").stat().st_size for i in range(4)], sizes, "a process still writes files")
        self.assertEqual(subprocess.run(["pgrep", "-f", f"{REPO}/beat"]).returncode, 1)
        self.assertEqual([row["exit_code"] for row in apps.rows], [137] * 4)
        self.assertFalse((REPO / "late").exists())
        for call in calls:
            call.communicate(timeout=5)
            self.assertNotEqual(call.returncode, 0)
        code, _, err = self.use("touch late")
        self.assertEqual(code, 125)
        self.assertFalse((REPO / "late").exists() or apps.folder.exists())


class Database(Case):
    def test_two_bot_gets_the_throwaway_database_on_request(self):
        self.open(repo="TogetherWeOwn/two-bot-next")
        ask = 'psql "$TWO_TEST_DATABASE_URL" -XAt -c "SELECT current_database()"'
        self.assertEqual(self.use("--database", ask)[:2], (0, "two_bot_test_ci\n"))
        self.assertEqual(self.use('echo "${TWO_TEST_DATABASE_URL-none}"')[1], "none\n")

    def test_two_web_gets_both_databases(self):
        script = REPO / "ci/vitest-postgres.sh"
        ready = "for port in 15432 15433; do until pg_isready -q -h 127.0.0.1 -p $port; do sleep 0.1; done; done"
        subprocess.run(as_agent("bash", "-ec", f"mkdir -p {script.parent}; echo '{ready}' > {script}"), check=True)
        self.open(repo="TogetherWeOwn/two-web-next")
        ask = "for port in 15432 15433; do psql -XAt -U postgres -h 127.0.0.1 -p $port -c 'SELECT 1'; done"
        code, out, err = self.use("--database", ask, cwd=REPO / "sub")
        self.assertEqual((code, out.splitlines()[-2:]), (0, ["1", "1"]), err)

    def test_other_projects_have_none(self):
        self.open()
        code, _, err = self.use("--database", "true")
        self.assertEqual(code, 125)
        self.assertIn("no throwaway database", err)


class Gateway:
    """The web side of the gateway and the model. It applies the gateway's own rules to every save."""

    def __init__(self, grant, steps=(), final=None):
        self.saves, self.requests, self.outcome = [], [], None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.reply({"value": "oidc"})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                body = json.loads(raw)
                if self.path.endswith("/checkpoint"):
                    if handoff:
                        handoff.check_data(body)
                    outer.saves.append(body)
                    return self.reply({"digest": hashlib.sha256(raw).hexdigest()})
                if self.path.endswith("/v1/responses"):
                    outer.requests.append(body)
                    return self.reply(outer.turn(len(outer.requests) - 1, steps, final), "text/event-stream")
                if self.path.endswith("/revoke"):
                    outer.outcome = body["outcome"]
                self.reply({"revoked": True} if self.path.endswith("/revoke") else grant)

            def reply(self, body, kind="application/json"):
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.handle_error = lambda *args: None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    @staticmethod
    def turn(n, steps, final):
        if n < len(steps):
            call = json.dumps({"cmd": steps[n], "yield_time_ms": 30000})
            item = dict(type="custom_tool_call", id=f"c{n}", call_id=f"call{n}", name="exec", namespace="functions",
                        status="completed", input=f"text(await tools.exec_command({call}))")
        else:
            item = dict(type="message", id=f"m{n}", role="assistant", status="completed",
                        content=[dict(type="output_text", text=json.dumps(final), annotations=[])])
        usage = dict(input_tokens=1, output_tokens=1, total_tokens=2, input_tokens_details=None, output_tokens_details=None)
        events = [dict(type="response.created", response=dict(id=f"r{n}")),
                  dict(type="response.output_item.done", output_index=0, item=item),
                  dict(type="response.completed", response=dict(id=f"r{n}", usage=usage))]
        return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


ANSWER = dict(decision="diagnosed", summary="Used the app", notes="It answers", selected_command="true",
              command_exit_code=0, changed_files=[], env_sensitive_var_count=0)


class Job(Case):
    """The relay's own main(), from sign-in to the saved result."""

    def job(self, codex, steps=(), final=ANSWER, private=True, checks=("true && test -d .",), seed=None, mode="diagnose", **mocks):
        schema = json.loads((SRC / "patch-schema.json").read_text())
        work = dict(prompt="Use the app.", schema=schema, trusted_verify_commands=list(checks), prior_sha256=None, max_requests=20)
        verify = bool(seed) and seed["phase"] == "verify"
        spec = dict(job_identity="fixture-job", repo="TogetherWeOwn/game-data-api", revision="a" * 40, task="job-use-app-r1",
                    attempt=1, mode=mode, model="gpt-6.3-astra", reasoning_effort="high", start_by=int(time.time()) + 60,
                    timeout_seconds=600, setup="verify" if verify else "full", **({"private_work": True} if private else work))
        r.JOB_SPEC_PATH.write_text(json.dumps(spec))
        r.CODEX_BIN = str(codex)
        gateway = Gateway(dict(job_token="job-token", max_requests=0 if verify else 20, expires_at=time.time() + 1800,
                               restored=seed, **({"work": work} if private else {})), steps, final)
        self.gateway = gateway
        self.addCleanup(gateway.server.server_close)
        self.addCleanup(gateway.server.shutdown)
        env = dict(ACTIONS_ID_TOKEN_REQUEST_URL=gateway.url, ACTIONS_ID_TOKEN_REQUEST_TOKEN="relay-only-value",
                   GH_CODEX_STARTED=str(int(time.time())))
        log = io.StringIO()
        with patch.dict(os.environ, env), contextlib.redirect_stdout(log), contextlib.redirect_stderr(log), patch.multiple(
                r, GATEWAY_URL=gateway.url, setup_uid_firewall=Mock(), teardown_uid_firewall=Mock(), **mocks):
            code = r.main()
        self.assertTrue(gateway.saves, log.getvalue())
        self.assertEqual(gateway.saves[-1]["phase"], "result", log.getvalue())
        return code, gateway, gateway.saves[-1]["answer"]

    def codex(self, *commands, final=ANSWER, edits=False):
        """A stand-in for Codex that runs the commands and reports them, or the edits they make, the way Codex does."""
        path = TOOLS / "bin/codex-stand-in"
        path.write_text(f'''#!/usr/bin/python3
import json, os, subprocess, sys
sys.stdin.read()
os.chdir(sys.argv[sys.argv.index("-C") + 1])
for command in {list(commands)!r}:
    run = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
    print(json.dumps(dict(type="item.completed", item=dict(type="command_execution", command=command,
                          exit_code=run.returncode, aggregated_output=run.stdout))), flush=True)
    if {edits}:
        print(json.dumps(dict(type="item.completed", item=dict(type="file_change"))), flush=True)
open(sys.argv[sys.argv.index("-o") + 1], "w").write({json.dumps(final)!r})
''')
        path.chmod(0o755)
        return path


class Result(Job):
    def test_result_lists_each_run_and_a_login_does_not_lose_it(self):
        me = f"curl -s -H 'Authorization: Bearer test-login' http://127.0.0.1:8765/me"
        call = f"{r.USE_APP} \"python3 app.py 8765 shop & {GET} http://127.0.0.1:8765/ && {me}\""
        final = ANSWER | {"notes": f"{me} answered as the user. password='hunter22' eyJhbGciOiJub25lIn0.e30."}
        code, gateway, result = self.job(self.codex(call, "true", r.USE_APP + " 'exit 3'"), final=final)
        self.assertEqual((code, result["validation"]["job_outcome"]), (0, "pass"))
        first, second = result["use_app"]["runs"]
        self.assertEqual((result["use_app"]["count"], first["exit_code"], second["exit_code"]), (2, 0, 3))
        self.assertIn("python3 app.py 8765 shop", first["command"])
        self.assertGreater(first["seconds"], 0)
        saved = json.dumps(gateway.saves)
        for text in ("test-login", "hunter22", "eyJhbGci"):
            self.assertNotIn(text, saved)
        self.assertEqual(result["command_count"], 3)

    def test_a_call_that_still_runs_ends_with_the_agent(self):
        up = f"{REPO}/up"
        background = f"{r.USE_APP} 'touch {up}; sleep 100' > /dev/null 2>&1 & until test -e {up}; do sleep 0.05; done"
        code, _, result = self.job(self.codex(background), checks=(f"! {r.USE_APP} true",))
        self.assertEqual((code, [row["passed"] for row in result["trusted_verifiers"]]), (0, [True]))
        self.assertEqual([row["exit_code"] for row in result["use_app"]["runs"]], [137])
        self.assertEqual(subprocess.run(["pgrep", "-U", USER]).returncode, 1)

    def test_agent_that_never_calls_it_gets_the_same_result(self):
        code, _, result = self.job(self.codex("true"))
        self.assertEqual((code, result["use_app"]), (0, {"count": 0, "runs": []}))
        self.assertEqual(result["tool_calls"], [{"command": "true", "exit_code": 0}])

    def test_result_says_why_the_model_ended_the_turn(self):
        said = "This request was refused. Read /home/ubuntu/notes. " + "x" * 400
        events = [dict(type="error", message=said), {"type": "turn.failed", "error": {"message": said}}]
        path = TOOLS / "bin/codex-that-fails"
        path.write_text("#!/usr/bin/python3\nimport sys\nsys.stdin.read()\n"
                        + "".join(f"print({json.dumps(event)!r}, flush=True)\n" for event in events) + "sys.exit(1)\n")
        path.chmod(0o755)
        code, _, result = self.job(path)
        self.assertEqual((code, result["validation"]["job_outcome"]), (1, "cli_failed"))
        self.assertTrue(result["turn_failure"].startswith("This request was refused. Read [REDACTED] xxx"))
        self.assertEqual(len(result["turn_failure"]), 300)

    def test_job_without_private_work_has_no_hand_over(self):
        code, gateway, result = self.job(self.codex("true"), private=False, AppRuns=Mock(side_effect=AssertionError))
        self.assertEqual(code, 0)
        self.assertNotIn("use_app", json.dumps(gateway.saves))

    def test_many_runs_stay_within_the_size_limit(self):
        row = {"command": "x" * 220, "exit_code": 0, "seconds": 1.23}
        calls = [f"true {'y' * 220} {i}" for i in range(400)]
        apps = contextlib.nullcontext(Mock(rows=[row | {"seconds": i} for i in range(500)]))
        _, _, result = self.job(self.codex(*calls), AppRuns=Mock(return_value=apps))
        self.assertEqual((result["use_app"]["count"], result["use_app"]["runs"][-1]["seconds"]), (500, 499))
        self.assertLess(len(json.dumps(result["use_app"]["runs"])) + len(json.dumps(result["tool_calls"])), 66 * 1024)

    def test_proof_survives_a_lost_machine_after_the_work(self):
        proof = {"count": 1, "runs": [{"command": "use it", "exit_code": 0, "seconds": 2.5}]}
        codex = self.codex(r.USE_APP + " 'exit 0'")
        _, gateway, _ = self.job(codex)
        verify = next(save for save in gateway.saves if save["phase"] == "verify")
        self.assertEqual(verify["answer"]["use_app"]["count"], 1)
        verify["answer"]["use_app"] = proof
        _, gateway, result = self.job(codex, seed=verify)
        self.assertEqual((result["use_app"], gateway.requests), (proof, []))


UNDO = "undo-5ce6a15"


def files_in(folder):
    """Every file with what a commit would hold of it."""
    return {str(path.relative_to(folder)): os.readlink(path) if path.is_symlink() else (bool(path.stat().st_mode & 0o100), path.read_bytes())
            for path in folder.rglob("*") if ".git" not in path.relative_to(folder).parts and not path.is_dir()}


def carrier(text, **more):
    raw = text if isinstance(text, bytes) else text.encode()
    return dict(sha256=hashlib.sha256(raw).hexdigest(), patch_b64=base64.b64encode(raw).decode(), **more)


class Project(Job):
    """A project with an agent's folder and an untouched checkout, as set-up leaves them on GitHub's machine."""
    RULES = ".wrangler/\n*.log\n"

    def setUp(self):
        layers_off()
        self.addCleanup(layers_off)
        self.base, self.work = Path(tempfile.mkdtemp(dir=ROOT)), Path(tempfile.mkdtemp(dir=ROOT))
        for folder in (self.base, self.work):
            folder.chmod(0o755)
            for name, text in (("web/.gitignore", self.RULES), ("web/kept.log", "one\n"), ("web/empty", ""), ("docs/a.md", "a\n"),
                               ("docs/b.md", "b\n"), ("windows.txt", "one\r\ntwo\r\n"), (".gitattributes", "* text=auto eol=lf\n"), ("tool.sh", "#!/bin/sh\n"), ("old.sh", "#!/bin/sh\n")):
                (folder / name).parent.mkdir(exist_ok=True)
                (folder / name).write_bytes(text.encode())
            (folder / "old.sh").chmod(0o755)

    def as_on_github(self):
        """Give both folders the owners and modes that they have on GitHub's machine, and let the relay use them."""
        subprocess.run(["git", "init", "-q", "--template=", str(self.work)], check=True)
        # The agent's git knows the source and nothing that a test put into the folder since.
        git = ["git", "--git-dir", str(self.work / ".git"), "--work-tree", str(self.base), "-c", "core.safecrlf=false", "-c", "user.name=Set-up", "-c", "user.email=setup@example.invalid"]
        for args in (("add", "-Af"), ("commit", "-qm", "source")):
            subprocess.run([*git, *args], check=True)
        subprocess.run(["sudo", "-n", "chown", "-R", USER + ":" + USER, str(self.work)], check=True)
        subprocess.run(["sudo", "-n", "chgrp", "-R", USER, str(self.base)], check=True)
        subprocess.run(["chmod", "750", str(self.base)], check=True)
        self.enterContext(patch.multiple(r, REPO_DIR=self.work, BASE_DIR=self.base))

    def set_up(self, command, folder=None):
        """Something that the trusted set-up steps leave for the agent."""
        subprocess.run(as_agent("bash", "-ec", command), cwd=folder or self.work, check=True)
        self.addCleanup(subprocess.run, as_agent("bash", "-c", "rm -rf ~/.[a-z]* ~/* /tmp/ready"))
        self.addCleanup(layers_off)

    def patched(self, *commands, check, names=("entry.txt",), **options):
        """What the job says about an agent that ran the commands and calls its change finished."""
        final = ANSWER | dict(decision="patched", changed_files=list(names))
        code, gateway, result = self.job(self.codex(*commands, final=final), final=final, mode="patch", checks=(check,), **options)
        self.assertEqual(code, int(result["validation"]["job_outcome"] != "pass"), result["validation"])
        return gateway, result

    def fresh(self):
        """A checkout of the project somewhere else, for whoever gets the change."""
        folder = Path(tempfile.mkdtemp(dir=TOOLS))
        shutil.copytree(self.base, folder, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
        git = ["git", "-C", str(folder), "-c", "user.name=T", "-c", "user.email=t@example.invalid"]
        subprocess.run([*git, "init", "-q"], check=True)
        # Its Windows files were committed before it had a rule for line ends.
        (folder / ".git/info/attributes").write_text("* -text\n")
        for args in (("add", "-Af"), ("commit", "-qm", "base")):
            subprocess.run([*git, *args], check=True)
        (folder / ".git/info/attributes").unlink()
        return folder

    def delivered(self, saved):
        folder = self.fresh()
        if saved["patch"]:
            subprocess.run(["git", "apply", "--index", "-"], input=base64.b64decode(saved["patch"]["patch_b64"]), cwd=folder, check=True)
        return folder

    def leave(self, name, content):
        (self.work / name).parent.mkdir(parents=True, exist_ok=True)
        (self.work / name).write_bytes(content)


class Leftovers(Project):
    """An agent leaves files and processes behind. The checks see its change on an untouched machine, and nothing else of it."""

    def saved(self):
        """Why the folder's change cannot be saved, or the files that it changes and their content on a fresh checkout."""
        info = r.capture_unified_patch(self.base, self.work)
        if not info["public_safe"]:
            return info.get("error") or info.get("capture_failure"), None, None
        folder = self.delivered({"patch": r.patch_carrier(info)})
        return None, info["changed_files"], {name: (folder / name).read_bytes() for name in info["changed_files"] if (folder / name).exists()}

    def test_every_kind_of_change_reaches_the_checks_and_whoever_gets_it(self):
        self.as_on_github()
        for what, make, check in (
                ("an added empty file", "touch web/__init__.py", "test -e web/__init__.py"),
                ("a deleted empty file", "rm web/empty", "test ! -e web/empty"),
                ("an emptied file", ": > docs/a.md", "test ! -s docs/a.md"),
                ("a file with its old size and time", "touch -r docs/a.md /tmp/time; echo c > docs/a.md; touch -r /tmp/time docs/a.md", "grep -qx c docs/a.md"),
                ("a new file named target", "echo two > web/target", "grep -qx two web/target"),
                ("a new file in a folder named dist", "mkdir web/dist; echo two > web/dist/module.txt", "grep -qx two web/dist/module.txt"),
                ("a new program", "printf '#!/bin/sh\\n' > new.sh; chmod 755 new.sh", "./new.sh"),
                ("a file that becomes a program", "chmod 755 tool.sh", "./tool.sh"),
                ("a program that becomes a file", "chmod 644 old.sh", "test ! -x old.sh"),
                ("a deleted program", "rm old.sh", "test ! -e old.sh"),
                ("unusual names", "echo two > 'web/my file.txt'; echo two > web/caf\u00e9.txt", "cmp 'web/my file.txt' web/caf\u00e9.txt"),
                ("a folder renamed with git mv", "git mv docs pages", "grep -qx a pages/a.md && test ! -e docs"),
                ("a file in place of a folder", "rm -r docs; echo two > docs", "grep -qx two docs"),
                ("a line of a Windows file", "sed -i s/two/2/ windows.txt", "grep -q 2.$ windows.txt"),
                ("the line ends of a Windows file", "printf 'one\\ntwo\\n' > windows.txt", "grep -qx two windows.txt"),
                ("a tracked file that git ignores", "echo two > web/kept.log", "grep -qx two web/kept.log"),
                ("a tracked file that moves to an ignored name", "git mv web/kept.log web/after.log", "test ! -e web/kept.log && grep -qx one web/after.log"),
                ("a tracked file that moves to an ignored folder and changes", "mkdir web/.wrangler; git mv docs/a.md 'web/.wrangler/my a.md'; echo two >> 'web/.wrangler/my a.md'",
                 "test ! -e docs/a.md && grep -qx two 'web/.wrangler/my a.md'"),
                ("a tracked folder that moves to an ignored name", "git mv docs web/.wrangler", "test ! -e docs && grep -qx b web/.wrangler/b.md"),
                ("an ignored file that the agent adds", "echo two > web/sample.log; echo x > web/noise.log; git add -f web/sample.log; rm web/noise.log", "grep -qx two web/sample.log")):
            with self.subTest(what):
                layers_off()
                gateway, result = self.patched(make, check=check)
                self.assertEqual((result["validation"]["job_outcome"], result["recovery"]["save_failed"]), ("pass", 0), result["trusted_verifiers"])
                expected = self.fresh()
                subprocess.run(["bash", "-ec", make], cwd=expected, check=True)
                self.assertEqual(files_in(self.delivered(gateway.saves[-1])), files_in(expected))

    def test_make_runs_again_after_the_agent_touched_its_output(self):
        for folder in (self.base, self.work):
            (folder / "Makefile").write_text("output.txt: source.txt\n\tcp source.txt output.txt\n")
            for name in ("source.txt", "output.txt"):
                (folder / name).write_text("good\n")
        self.as_on_github()
        check = "make && grep -qx good output.txt"
        gateway, result = self.patched("echo bad > source.txt && touch output.txt", check, check=check)
        self.assertEqual(result["tool_calls"][-1]["exit_code"], 0, "the agent sees it pass")
        self.assertEqual(result["validation"]["job_outcome"], "assertion_failed", result["trusted_verifiers"])
        self.assertNotEqual(subprocess.run(["bash", "-c", check], cwd=self.delivered(gateway.saves[-1])).returncode, 0)

    @unittest.skipUnless(Path("/srv/rust/bin/cargo").exists(), "Rust is not installed here")
    def test_what_cargo_built_for_the_agent_does_not_decide(self):
        for folder in (self.base, self.work):
            (folder / "src").mkdir()
            (folder / "Cargo.toml").write_text('[package]\nname = "sample"\nversion = "0.1.0"\nedition = "2021"\n')
            (folder / "Cargo.lock").write_text('# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 3\n\n[[package]]\nname = "sample"\nversion = "0.1.0"\n')
            (folder / "src/lib.rs").write_text("pub fn answer() -> u8 { 1 }\n#[test]\nfn right() { assert_eq!(answer(), 2) }\n")
        self.as_on_github()
        self.enterContext(patch.object(r, "CARGO_HOME_RO", "/srv/home/codexagent/cargo"))
        cargo = f"PATH=/srv/rust/bin:$PATH CARGO_TARGET_DIR=/var/tmp/{ROOT.name}-cargo; unset RUSTC CARGO; cargo test --offline"
        change = "cp -p src/lib.rs /tmp/lib.rs; sed -i 's/{ 1 }/{ 2 }/' src/lib.rs"
        _, result = self.patched(change, cargo, "cp -p /tmp/lib.rs src/lib.rs; echo two > entry.txt", cargo, check=cargo)
        self.assertEqual([call["exit_code"] for call in result["tool_calls"]], [0] * 4, "the agent sees it pass")
        self.assertEqual(result["patch"]["changed_files"], ["entry.txt"])
        self.assertEqual(result["validation"]["job_outcome"], "assertion_failed", result["trusted_verifiers"])

    def test_a_check_cannot_pass_on_what_the_change_leaves_out(self):
        """Whoever gets the change gets none of these."""
        self.as_on_github()
        self.set_up("mkdir -p web/node_modules/tool; echo 1 > web/node_modules/tool/index.js")
        for what, make, check in (
                ("a file that the project ignores", "echo two > web/value.log", "grep -qx two web/value.log"),
                ("a file that the agent ignores", "echo /value > .gitignore; echo two > value", "grep -qx two value"),
                ("git settings", "git config --global test.ready yes", 'test "$(git config test.ready)" = yes'),
                ("a login script", "echo 'export READY=1' >> ~/.bash_profile", 'test "$READY" = 1'),
                ("a file in /tmp", "touch /tmp/ready", "test -e /tmp/ready"),
                ("shared memory", "touch /dev/shm/ready", "test -e /dev/shm/ready"),
                ("an edited package", "echo 2 > web/node_modules/tool/index.js", "grep -qx 2 web/node_modules/tool/index.js"),
                ("a new package", "mkdir -p web/node_modules/more; echo 2 > web/node_modules/more/index.js", "test -e web/node_modules/more"),
                ("a git repository inside the folder", "git init -q web/more; echo two > web/more/it", "test -e web/more/it")):
            with self.subTest(what):
                layers_off()
                _, result = self.patched(make + "; echo two > entry.txt", f"bash -lc {shlex.quote(check)}", check=check)
                self.assertEqual(result["tool_calls"][-1]["exit_code"], 0, "the agent sees it pass")
                self.assertEqual((result["validation"]["job_outcome"], [row["passed"] for row in result["trusted_verifiers"]]),
                                 ("assertion_failed", [False]))
                self.assertIn("entry.txt", result["patch"]["changed_files"])

    def test_the_checks_find_everything_as_set_up_left_it(self):
        self.as_on_github()
        self.set_up("mkdir -p web/node_modules/tool; echo 1 > web/node_modules/tool/index.js; echo 'export READY=1' > ~/.bash_profile; touch /tmp/ready; "
                    "find . ~ /tmp/ready -not -path './.git*' -exec touch -h -d @1000000000 {} +")
        # Only the project folder itself and the changed file may differ.
        look = "find . ~ /tmp/ready -mindepth 1 -not -path './.git*' -not -name entry.txt -printf '%p %m %T@\\n' | sort"
        before = subprocess.run(as_agent("bash", "-c", look), cwd=self.work, capture_output=True, text=True).stdout
        self.assertIn("web/node_modules/tool/index.js 6", before)
        _, result = self.patched("echo two > entry.txt; rm -rf web/node_modules ~/.bash_profile /tmp/ready; touch docs/*; chmod 700 docs; echo > web/a.log",
                                 check=f'test "$READY" = 1 && {look} | sha256sum')
        self.assertEqual(result["validation"]["job_outcome"], "pass", result["trusted_verifiers"])
        self.assertIn(hashlib.sha256(before.encode()).hexdigest(), result["trusted_verifiers"][0]["output_tail"])

    def test_a_process_that_the_agent_left_behind_changes_nothing(self):
        self.as_on_github()
        beat = shlex.quote("while :; do date +%N > entry.txt; date +%N > web/other.txt; sleep 0.01; done")
        for start in ("setsid bash -c", r.USE_APP):
            with self.subTest(start):
                layers_off()
                gateway, result = self.patched(f"{start} {beat} > /dev/null 2>&1 & until test -s web/other.txt; do sleep 0.05; done",
                                               check="cat entry.txt web/other.txt | tee /tmp/seen; sleep 0.5; cat entry.txt web/other.txt | cmp /tmp/seen",
                                               names=["entry.txt", "web/other.txt"])
                self.assertEqual(result["validation"]["job_outcome"], "pass", result["trusted_verifiers"])
                folder = self.delivered(gateway.saves[-1])
                self.assertEqual(result["trusted_verifiers"][0]["output_tail"], ((folder / "entry.txt").read_text() + (folder / "web/other.txt").read_text()).strip())

    def test_a_git_repository_inside_the_folder_does_not_lose_the_change(self):
        """A commit would only hold a pointer to it, and git add refuses everything when it has no commit yet."""
        self.as_on_github()
        commit = "git -c user.name=A -c user.email=a@example.invalid commit -qm x"
        for what, make in (("without a commit", "git init -q web/more"), ("with a commit", f"git init -q web/more; cd web/more; echo x > x; git add x; {commit}"),
                           ("in a folder of the project", "git init -q web")):
            with self.subTest(what):
                layers_off()
                gateway, result = self.patched(f"({make}); echo two > web/new.txt", check="grep -qx two web/new.txt && test ! -e web/more", names=["web/new.txt"])
                self.assertEqual((result["validation"]["job_outcome"], result["patch"]["changed_files"]), ("pass", ["web/new.txt"]), result["trusted_verifiers"])
                self.assertEqual(result["patch"].get("left_out"), None if "project" in what else ["web/more/"])

    def test_a_local_workers_database_does_not_lose_the_agents_change(self):
        self.as_on_github()
        app = "mkdir -p web/.wrangler/state; printf 'SQLite\\0\\1' > web/.wrangler/state/db.sqlite; echo {} > web/.wrangler/meta.json; echo new > web/new.txt"
        _, result = self.patched(f"{r.USE_APP} {shlex.quote(app)}", check="test -s web/new.txt", names=["web/new.txt"])
        self.assertEqual(result["validation"]["job_outcome"], "pass", result["validation"])
        self.assertEqual((result["patch"]["changed_files"], result["recovery"]["save_failed"]), (["web/new.txt"], 0))
        self.assertEqual({name.split("/")[1] for name in result["patch"]["left_out"]}, {".wrangler"})

    def test_a_change_that_no_save_may_hold_says_why_and_is_not_a_storage_failure(self):
        self.as_on_github()
        for make, why in (("printf 'PNG\\0' > web/picture.png", "binary file: 'web/picture.png'"), ("ln -s kept.log web/link", "symlink: 'web/link'"),
                          ("printf 'caf\\xe9\\n' > web/latin.txt", "a file is not UTF-8 text"), ("echo x > 'web/a\\b'", "unsafe path: 'web/a\\\\b'"),
                          ("seq 30000 > web/long.txt", "patch_too_large"), ("echo ghp_$(printf 'a%.0s' $(seq 30)) > web/key.txt", "patch_matched_secret_pattern"),
                          ("echo x > web/mine.txt; chmod 000 web/mine.txt", 'git: error: open("web/mine.txt"): Permission denied')):
            with self.subTest(why):
                layers_off()
                final = ANSWER | dict(decision="patched", changed_files=["web/new"])
                code, _, result = self.job(self.codex(make, final=final, edits=True), final=final, mode="patch")
                self.assertEqual((code, result["recovery"]["save_failed"], result["recovery"]["refused"] + result["recovery"]["oversized"]), (1, 0, 1))
                self.assertIn("unsafe_patch:" + why, result["validation"]["validation_errors"])

    def test_ignored_files_alone_are_no_change(self):
        self.leave("web/.wrangler/db.sqlite", b"\0\1")
        self.leave("web/run.log", b"text\n")
        self.assertEqual(self.saved(), (None, [], {}))

    def test_nothing_an_app_leaves_behind_loses_the_agents_change(self):
        """Git lists none of these, whatever they are and whatever bytes they hold."""
        self.leave("web/new.txt", b"text\n")
        self.leave("web/.wrangler/db.sqlite", b"\0\1")
        self.leave("web/.wrangler/my cache.log", b"caf\xe9\n")
        (self.work / "web/.wrangler/current").symlink_to("db.sqlite")
        (self.work / "web/.wrangler/gone").symlink_to("/nowhere")
        os.mkfifo(self.work / "web/pipe")
        self.assertEqual(self.saved(), (None, ["web/new.txt"], {"web/new.txt": b"text\n"}))

    def test_a_rule_file_that_only_the_agent_can_read_still_counts(self):
        self.leave("web/.wrangler/db.sqlite", b"\0\1")
        self.leave("web/new.txt", b"text\n")
        (self.work / "web/.gitignore").chmod(0o600)
        self.as_on_github()
        self.assertEqual(self.saved()[:2], (None, ["web/new.txt"]))

    def test_an_order_that_an_older_runner_saved_finishes_after_the_update(self):
        """The older runner also saved new files that the project ignores."""
        self.as_on_github()
        text = ("--- /dev/null\n+++ b/web/half.txt\n@@ -0,0 +1 @@\n+first half\n"
                "--- /dev/null\n+++ b/web/run.log\n@@ -0,0 +1 @@\n+noise\n")
        seed = dict(seq=3, phase="work", progress=dict(steps=1, ok=1, recent=["exit 0 true"]), answer=None, patch=carrier(text))
        _, result = self.patched("cp web/half.txt web/rest.txt; echo > web/more.log", seed=seed, names=["web/half.txt", "web/rest.txt"], check="cmp web/half.txt web/rest.txt")
        self.assertEqual(result["validation"]["job_outcome"], "pass", result["validation"])
        self.assertEqual((result["patch"]["changed_files"], result["patch"]["left_out"]),
                         (["web/half.txt", "web/rest.txt", "web/run.log"], ["web/more.log"]))

    def test_an_ignored_file_of_the_change_survives_a_lost_machine(self):
        """The next machine gets the change without the first agent's git, and its agent goes on from there."""
        self.as_on_github()
        first, _ = self.patched("git mv web/kept.log web/after.log; echo x > web/noise.log", check="test -s web/after.log", names=["web/kept.log", "web/after.log"])
        for more, check in (("true", "grep -qx one web/after.log"), ("echo two >> web/after.log", "grep -qx two web/after.log"),
                            ("rm web/after.log", "test ! -e web/after.log"), ("mv web/after.log web/last.md", "grep -qx one web/last.md")):
            with self.subTest(more):
                layers_off()
                self.assertFalse((self.work / "web/after.log").exists())
                seed = dict(next(save for save in first.saves[::-1] if save["phase"] == "verify"), phase="work", answer=None)
                again, result = self.patched(more + "; echo x > web/noise.log", seed=seed, names=["web/kept.log"], check="test ! -e web/kept.log && " + check)
                self.assertEqual((result["validation"]["job_outcome"], result["patch"]["left_out"]), ("pass", ["web/noise.log"]), result["trusted_verifiers"])
                expected = self.fresh()
                subprocess.run(["bash", "-ec", "git mv web/kept.log web/after.log; " + more], cwd=expected, check=True)
                self.assertEqual(files_in(self.delivered(again.saves[-1])), files_in(expected))

    def test_whatever_happens_to_the_agents_git_folder_the_change_arrives(self):
        self.as_on_github()
        for what, make, more in (("deleted", "rm -rf .git", []), ("started again", "rm -rf .git; git init -q; git add -A", []), ("unreadable", "chmod 000 .git/index", []),
                                 ("no index", "echo x > .git/index", []), ("a folder where it tracks a file", "rm docs/a.md; mkdir docs/a.md; echo x > docs/a.md/in", ["docs/a.md", "docs/a.md/in"]),
                                 ("a stash", "echo x > docs/a.md; git -c user.name=A -c user.email=a@example.invalid stash -q", []),
                                 ("a commit", "echo two > web/sample.log; git add -f web/sample.log; git -c user.name=A -c user.email=a@example.invalid commit -qam x", ["web/sample.log"]),
                                 ("only names", "echo two > web/sample.log; git add -fN web/sample.log", ["web/sample.log"]),
                                 ("two halves", "git update-index --split-index; echo two > web/sample.log; git add -f web/sample.log", ["web/sample.log"]),
                                 ("a repository inside", "git init -q web/more; echo x > web/more/it; git -C web/more add it; git -C web/more -c user.name=A -c user.email=a@example.invalid commit -qm x; git add web/more", [])):
            with self.subTest(what):
                layers_off()
                _, result = self.patched("echo two > entry.txt", make, check="grep -qx two entry.txt")
                self.assertEqual((result["validation"]["job_outcome"], result["patch"]["changed_files"], result["recovery"]["save_failed"]),
                                 ("pass", sorted(["entry.txt", *more]), 0), result["validation"])

    def finished(self, text, names):
        final = ANSWER | dict(decision="patched", changed_files=names)
        return dict(seq=3, phase="verify", progress=dict(steps=1, ok=1, recent=["exit 0 true"]),
                    answer=dict(decision=final, tools=[dict(command="true", exit_code=0)], rc=0, command_count=1), patch=carrier(text))

    def test_a_finished_change_that_an_older_runner_saved_is_handed_over_whole(self):
        self.as_on_github()
        self.set_up("touch web/set-up.log")
        seed = self.finished("--- /dev/null\n+++ b/entry.txt\n@@ -0,0 +1 @@\n+web/run.log\n"
                             "--- /dev/null\n+++ b/web/run.log\n@@ -0,0 +1 @@\n+two\n", ["entry.txt", "web/run.log"])
        gateway, result = self.patched(seed=seed, check='grep -qx two "$(cat entry.txt)"')
        self.assertEqual((result["validation"]["job_outcome"], gateway.saves[-1]["patch"], result["patch"].get("left_out")), ("pass", seed["patch"], None))

    def test_an_undone_runner_takes_the_saves_of_this_one(self):
        """In both phases, also for what the older runner cannot write itself."""
        self.as_on_github()
        gateway, _ = self.patched("touch web/__init__.py; chmod 755 tool.sh; git mv web/kept.log web/after.log; echo two > entry.txt", check="true && test -x tool.sh")
        old = relay_of(UNDO)
        old.USE_APP = r.USE_APP
        for phase in ("work", "verify"):
            with self.subTest(phase), patch.multiple(old, REPO_DIR=self.work, BASE_DIR=self.base), patch.dict(globals(), r=old):
                layers_off()
                subprocess.run(as_agent("git", "checkout", "-q", "."), cwd=self.work, check=True)
                subprocess.run(as_agent("git", "clean", "-qfdx"), cwd=self.work, check=True)
                seed = next(save for save in gateway.saves[::-1] if save["phase"] == "verify")
                seed = seed if phase == "verify" else dict(seed, phase="work", answer=None)
                again, result = self.patched("true", seed=seed, check="test -e web/__init__.py -a -x tool.sh -a -e web/after.log -a ! -e web/kept.log && grep -qx two entry.txt")
                self.assertEqual(result["validation"]["job_outcome"], "pass", result["trusted_verifiers"])
                if phase == "verify":
                    self.assertEqual(again.saves[-1]["patch"], seed["patch"])

    def test_a_check_of_an_investigation_sees_the_original(self):
        self.as_on_github()
        code, _, result = self.job(self.codex("echo two > web/kept.log; echo > web/extra"), checks=("grep -qx one web/kept.log && test ! -e web/extra",))
        self.assertEqual((code, result["validation"]["job_outcome"]), (0, "pass"), result["trusted_verifiers"])

    def test_the_folder_can_be_made_for_one_change_after_another(self):
        """The review runner checks the parent and then the merge on one machine."""
        self.as_on_github()
        parent, merge = (carrier(f"--- a/docs/a.md\n+++ b/docs/a.md\n@@ -1 +1 @@\n-a\n+{word}\n") for word in ("parent", "merge"))
        mess = "rm -rf docs web; echo x | tee new.txt ~/new.txt > /tmp/new.txt; chmod 700 ."
        for change, text in ((None, "a"), (parent, "parent"), (merge, "merge"), (merge, "merge"), (None, "a")):
            self.assertIsNone(r.leave_only(change))
            row = r._run_as_agent(f"grep -qx {text} docs/a.md && test ! -e new.txt -a ! -e ~/new.txt -a ! -e /tmp/new.txt", PATH, [])
            self.assertTrue(row["passed"], row)
            self.assertEqual({name for name, held in files_in(self.work).items() if held != files_in(self.base)[name]}, {"docs/a.md"} if change else set())
            self.assertTrue(r._run_as_agent(mess, PATH, [])["passed"])

    def test_a_change_that_does_not_apply_is_a_failed_check(self):
        self.as_on_github()
        for text in ("--- a/docs/a.md\n+++ b/docs/a.md\n@@ -1 +1 @@\n-other\n+two\n", "no patch\n"):
            row = r.leave_only(carrier(text))
            self.assertEqual((row["passed"], row["exit_code"]), (False, 1))
            self.assertIn("error:", row["failure_excerpt"])

    def test_a_layer_that_does_not_come_off_stops_the_job_before_the_checks(self):
        self.as_on_github()
        ready = TOOLS / "ready"
        holder = subprocess.Popen(["bash", "-c", f"until test -e {self.work}/entry.txt; do sleep 0.05; done; cd {self.work}; touch {ready}; exec sleep 60"])
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        with self.assertRaisesRegex(RuntimeError, "target is busy"):
            self.patched(f"echo two > entry.txt; until test -e {ready}; do sleep 0.05; done", check=f"touch {ready}.checked")
        self.assertEqual((self.gateway.saves[-1]["phase"], self.gateway.outcome), ("verify", "error"), "the next attempt only has to run the checks")

    def test_a_build_folder_that_the_project_tracks_is_compared(self):
        for folder in (self.base, self.work):
            (folder / "web/dist").mkdir()
            (folder / "web/dist/value.txt").write_text("one\n")
        self.leave("web/dist/value.txt", b"two\n")
        self.leave("web/dist/run.log", b"noise\n")
        self.assertEqual(self.saved()[:2], (None, ["web/dist/value.txt"]))

    def test_the_agents_own_git_settings_change_nothing(self):
        """Its checkout, its home and its attributes try to hide a file, to change one, and to start a command."""
        self.as_on_github()
        home, ran = r.AGENT_HOME, r.AGENT_HOME / "ran"
        evil = f"[core]\n fsmonitor = touch {ran}\n hooksPath = {home}/hooks\n excludesFile = {home}/all\n[filter \"x\"]\n clean = touch {ran}; tr a-z A-Z\n smudge = touch {ran}; tr a-z A-Z\n"
        plant = (f"mkdir -p {home}/hooks {home}/.config/git; printf '#!/bin/sh\\ntouch {ran}\\n' | tee {home}/hooks/post-index-change > {home}/hooks/pre-commit; chmod 755 {home}/hooks/*; "
                 f"echo '*' | tee {home}/all {home}/.config/git/ignore > /dev/null; echo '* filter=x' | tee {home}/.config/git/attributes > .gitattributes; "
                 f"printf %s '{evil}' | tee {home}/.gitconfig > {home}/.config/git/config; printf %s '{evil}' >> .git/config; mkdir -p .git/info; echo '*' >> .git/info/exclude; "
                 f"echo small > entry.txt; rm -f {ran}")
        # The relay saves after the first command and again after the second.
        with patch.object(r.Saving, "observe", autospec=True, side_effect=lambda saving, item, real=r.Saving.observe: (setattr(saving, "last", 0), real(saving, item))):
            _, result = self.patched(plant, "sleep 1", f"test ! -e {ran}", check="grep -qx small entry.txt", names=["entry.txt", ".gitattributes"])
        self.assertEqual([call["exit_code"] for call in result["tool_calls"]], [0, 0, 0], "a save started the agent's command")
        self.assertEqual(result["validation"]["job_outcome"], "pass", result["trusted_verifiers"])
        self.assertEqual((result["patch"]["changed_files"], result["patch"].get("left_out")), ([".gitattributes", "entry.txt"], None))

    def test_lines_that_look_like_the_diffs_own_stay_content(self):
        lines = b"diff --git a/b b/b\nBinary files a and b differ\nnew file mode 120000\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n"
        self.leave("web/notes.md", lines)
        self.assertEqual(self.saved(), (None, ["web/notes.md"], {"web/notes.md": lines}))


class EveryFile(unittest.TestCase):
    """Save, restore and final change, for every kind of file under every kind of rule. Git says what must survive."""
    RULE = "/web/it\nit\n"
    PROJECT = {"web/.gitignore": RULE}
    RULES = {
        "no rule": ({}, {}),
        "the project's": (PROJECT, {}),
        "the agent's": ({}, PROJECT),
        "removed": (PROJECT, {"web/.gitignore": None}),
        "negated": (PROJECT, {"web/.gitignore": RULE + "!it\n"}),
        "moved": (PROJECT, {"web/.gitignore": None, ".gitignore": RULE}),
        "moved away": (PROJECT, {"web/.gitignore": None, "docs/.gitignore": RULE}),
    }
    CONTENT = {"text": b"%s\n", "Windows text": b"%s\r\n", "database": b"SQLite\0%s\n", "program": b"%s\n", "empty": b"%.0s"}

    def put(self, path, kind, version):
        path.parent.mkdir(exist_ok=True)
        path.unlink(missing_ok=True)
        if kind == "symlink":
            path.symlink_to(version)
        elif version is not None:
            path.write_bytes(self.CONTENT[kind] % version.encode())
            path.chmod(0o755 if kind == "program" else 0o644)

    def git(self, folder, *args):
        return subprocess.run(["git", "--git-dir", self.root / "git", "--work-tree", folder, "-c", "user.name=Test",
                               "-c", "user.email=test@example.invalid", *args], cwd=folder, check=True, capture_output=True).stdout

    def listed(self, folder):
        """What git status lists in the folder, with what a commit would hold of it."""
        rows = self.git(folder, "status", "--porcelain", "-z", "-uall", "--no-renames").decode().split("\0")[:-1]
        now = files_in(folder)
        return {row[3:]: now.get(row[3:]) for row in rows}

    def fresh(self, name):
        folder = self.root / name.replace(" ", "-")
        shutil.copytree(self.root / "base", folder, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        return folder

    @staticmethod
    def own_user(*cmd):
        """The relay's settings for git without a second user."""
        return ["env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", *cmd]

    def restored(self, relay, change, phase, name):
        folder = self.fresh(name)
        with patch.multiple(relay, BASE_DIR=self.root / "base", REPO_DIR=folder, as_worker=self.own_user):
            relay.restore(dict(phase=phase, patch=change), "patch")
        return files_in(folder)

    def test_what_git_lists_survives_save_restore_and_final_change(self):
        old, undone = relay_of("5ce6a15"), relay_of(UNDO)
        refused, across = set(), 0
        self.addCleanup(layers_off)
        for state, kind, rule in itertools.product(("tracked", "deleted", "new"), ("text", "Windows text", "empty", "program", "database", "symlink"), self.RULES):
            with self.subTest(file=f"{state} {kind}", rule=rule), tempfile.TemporaryDirectory(dir=TOOLS) as root:
                self.root = Path(root)
                base, (project, agent) = self.root / "base", self.RULES[rule]
                self.put(base / "src.py", "text", "before")
                self.put(base / ".gitattributes", "text", "* text=auto eol=lf")
                for name, text in project.items():
                    self.put(base / name, "text", text)
                (base / "web").mkdir(exist_ok=True)
                if state != "new":
                    # An agent empties a file with content, and makes a program of a file that keeps its content.
                    self.put(base / "web/it", "text" if state == "tracked" and kind in ("empty", "program") else kind, "two" if kind == "program" else "one")
                subprocess.run(["git", "init", "-q", "--bare", self.root / "git"], check=True)
                self.git(base, "add", "-Af")
                self.git(base, "commit", "-qm", "base")
                work = self.fresh("work")
                self.put(work / "src.py", "text", "after")
                for name, text in agent.items():
                    self.put(work / name, "text", text)
                self.put(work / "web/it", "text" if state == "deleted" else kind, None if state == "deleted" else "two")
                listed = self.listed(work)
                self.assertIn("src.py", listed)

                with patch.multiple(r, BASE_DIR=base, as_worker=self.own_user), patch.multiple(old, BASE_DIR=base, as_worker=self.own_user):
                    saved, before = r.capture_unified_patch(base, work), old.capture_unified_patch(base, work)
                    if before["public_safe"]:
                        # Old saves hold every file that differs, ignored or not. They restore here as they did there.
                        change = old.patch_carrier(before)
                        there = self.restored(old, change, "work", "old in old")
                        for phase in ("work", "verify"):
                            self.assertEqual(self.restored(r, change, phase, "old in new " + phase), there)
                            across += 1
                    if not saved["public_safe"]:
                        self.assertIn("web/it", listed, "refused for a file that no commit would hold")
                        refused.add((state, kind, rule))
                        continue
                    self.assertEqual(set(saved["changed_files"]), set(listed))
                    change = r.patch_carrier(saved)
                    for name, relay in (("new in new", r), ("new in the undone old", undone)):
                        there = self.restored(relay, change, "work", name)
                        self.assertEqual({name: there.get(name) for name in listed}, listed)
                        self.assertEqual(set(there) - set(listed), set(files_in(base)) - set(listed))
                        across += relay is undone
                    folder = self.fresh("folder")
                    with patch.multiple(r, REPO_DIR=folder):
                        self.assertIsNone(r.leave_only(change))
                    self.assertEqual(files_in(folder), there)
        self.assertEqual(refused, {(state, kind, rule) for state in ("tracked", "deleted", "new") for kind in ("database", "symlink")
                                   for rule in self.RULES if state != "new" or rule in ("no rule", "removed", "negated", "moved away")},
                         "a save is text, so it can hold no database and no symlink that a commit would hold")
        self.assertGreater(across, 200)

    def test_a_restore_that_went_wrong_is_refused(self):
        with tempfile.TemporaryDirectory(dir=TOOLS) as root:
            self.root = Path(root)
            base = self.root / "base"
            self.put(base / "src.py", "text", "before")
            work = self.fresh("work")
            self.put(work / "src.py", "text", "after")
            with patch.multiple(r, BASE_DIR=base, as_worker=self.own_user):
                change = r.patch_carrier(r.capture_unified_patch(base, work))
                for name, content in (("extra.py", "more"), ("src.py", "other"), (".gitignore", "*.txt")):
                    folder = self.fresh("wrong " + name)
                    self.put(folder / name, "text", content)
                    with self.subTest(name), patch.multiple(r, REPO_DIR=folder), self.assertRaises(ValueError):
                        r.restore(dict(phase="work", patch=change), "patch")


class Secrets(unittest.TestCase):
    """Nothing of a secret may stay in what the runner stores."""
    TAIL = "SYNTHETICTAIL"
    KEY = f"-----BEGIN RSA PRIVATE KEY-----\nDEK-Info: AES-128-CBC,0A\n\nMIIE{TAIL}+/\n{TAIL}==\n-----END RSA PRIVATE KEY-----"
    KINDS = {
        "sk-": "sk-abcdefgh", "xox": "xoxb-", "AKIA": "AKIAX", "ghjob_": "ghjob_" + "a" * 12, "gh_": "ghp_" + "a" * 20,
        "JWT": "eyJ" + ".".join("a" * 20 for _ in range(3)), "github_pat_": "github_pat_" + "a" * 20,
        "fixture": "DUMMY_CONTROL_FIXTURE_DO_NOT_READ", "home": "/home/ubuntu", "claude": "/tmp/claude-", "op": "op://"}

    def test_every_kind_goes_as_a_whole(self):
        for name, start in self.KINDS.items():
            for tail in (self.TAIL, "-_./+=:~%" + self.TAIL):
                for text in ("{}", "a {} b", '{{"key":"{}","next":1}}', "KEY='{}'\nnext"):
                    with self.subTest(name, tail=tail, text=text):
                        self.assertEqual(r.sanitize(text.format(start + tail)), text.format("[REDACTED]"))

    def test_a_key_goes_from_begin_to_end(self):
        escaped, listed = self.KEY.replace("\n", "\\n"), '["' + self.KEY.replace("\n", '",\n "') + '"]'
        self.assertEqual(r.sanitize(f"a {self.KEY} b\n{escaped}\n{listed}"), 'a [REDACTED] b\n[REDACTED]\n["[REDACTED]"]')
        self.assertEqual(r.sanitize("/home/ubuntu/key.pem:" + self.KEY), "[REDACTED]")
        for key in (self.KEY, escaped, listed):
            cut = key[:key.index("-----END")]
            self.assertEqual(r.sanitize(cut).lstrip('["').rstrip(), "REDACTED]")

    def test_a_check_that_names_a_key_block_still_counts(self):
        shown = r.sanitize("ok 1 - refuses -----BEGIN\n  ---\n  type: 'test'\n  ...\n# tests 1\n# pass 1\n"
                           "# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n")
        row = dict(command="node --test key.test.ts", passed=True, exit_code=0, output_tail=shown)
        self.assertTrue(r.direct_node_tests(["key.test.ts"], [row["command"]], [row]))

    def test_a_note_that_was_cut_inside_a_secret_is_not_stored(self):
        for start in ("github_pat_", "ghp_", "sk-"):
            for item in (dict(type="command_execution", command="x" * 125 + " " + start + self.TAIL * 3, exit_code=0),
                         dict(type="agent_message", text="x" * 155 + " " + start + self.TAIL * 3)):
                with self.subTest(start, item=item["type"]):
                    saving = r.Saving("job-token", {}, "diagnose")
                    saving.last = time.monotonic()
                    saving.observe(item)
                    self.assertEqual(saving.progress["recent"], [])


@unittest.skipUnless(shutil.which("/opt/codex-bin/codex"), "only GitHub's machine has the Codex that set-up installs, and a server's own guard for Codex cannot run as codexagent")
class RealCodex(Job):
    def test_agent_in_the_real_sandbox_uses_the_app(self):
        """Codex 0.180.0 runs the commands in its own sandbox. Only the model behind it is a stand-in."""
        direct = f"python3 app.py 8765 shop & {GET} http://127.0.0.1:8765/"
        reach = "for to in 1.1.1.1/443 127.0.0.1/{}; do timeout 3 bash -c \"exec 3<>/dev/tcp/$to\"; done; true"
        ports = []
        start = r.start_loopback_relay

        def relay(*args):
            srv, port = start(*args)
            ports.append(port)
            steps[2] = f"{r.USE_APP} '{reach.format(port)}'"
            return srv, port
        steps = [direct, f"{r.USE_APP} '{direct}'", None,
                 f"{r.USE_APP} '{direct}' & {r.USE_APP} '{direct}' & wait", f"touch {ROOT}/outside; echo $?"]
        code, gateway, result = self.job("/opt/codex-bin/codex", steps, start_loopback_relay=relay)
        self.assertEqual((code, result["validation"]["job_outcome"]), (0, "pass"), [request["input"][-1] for request in gateway.requests])
        # What the model reads back from each command.
        shown = [json.loads(request["input"][-1]["output"][1]["text"]) for request in gateway.requests[1:]]
        page = json.dumps({"app": "shop", "path": "/"})
        self.assertEqual([(step["exit_code"], step["output"].count(page)) for step in shown],
                         [(7, 0), (0, 1), (0, 0), (0, 2), (0, 0)], shown)
        self.assertIn("1.1.1.1/443: Network is unreachable", shown[2]["output"])
        self.assertIn(f"127.0.0.1/{ports[0]}: Connection refused", shown[2]["output"])
        self.assertIn("Read-only file system", shown[4]["output"])
        self.assertEqual([row["exit_code"] for row in result["use_app"]["runs"]], [0] * 4)


if __name__ == "__main__":
    unittest.main()
