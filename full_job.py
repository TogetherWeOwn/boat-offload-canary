"""One whole job on the machine that the real set-up steps made: the real runner, Codex, firewall and user.

Only the gateway and the model behind Codex are stand-ins.
"""
import base64
import importlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

real = {name: value for name, value in os.environ.items() if name.startswith("GH_CODEX_")}
project, control = os.environ["PROJECT"], Path(__file__).resolve().parent
sys.path.insert(0, str(control))
import test_use_app as t  # noqa: E402  It has the stand-ins for the gateway and the model.
os.environ.update(real)
r = importlib.reload(t.r)
REPO, BASE = Path(real["GH_CODEX_REPO_DIR"]), Path(real["GH_CODEX_BASE_DIR"])
SPEC = Path(real["GH_CODEX_JOB_SPEC"])

# Everything that codexagent can write outside the places that are thrown away or private.
SCAN = ("for d in /*; do case $d in /proc|/sys) continue;; esac; "
        "find $d \\( -path /var/tmp -o -path /tmp -o -path /home/codexagent -o -path /dev/shm -o -path /run -o -path /dev/mqueue -o -path /proc \\) -prune "
        "-o ! -type l ! -type c -writable -print 2>/dev/null & done | sort > /tmp/scan; wait; wc -l < /tmp/scan; head -20 /tmp/scan")


def job(name, steps, checks, seed=None, names=("x",)):
    verify = bool(seed) and seed["phase"] == "verify"
    spec = json.loads(SPEC.read_text())
    SPEC.write_text(json.dumps(spec | dict(setup="verify" if verify else "full")))
    work = dict(prompt="Do the work.", schema=json.loads((control / "patch-schema.json").read_text()), trusted_verify_commands=list(checks),
                prior_sha256=None, max_requests=30)
    final = t.ANSWER | dict(decision="patched", changed_files=list(names))
    gateway = t.Gateway(dict(job_token="job-token", max_requests=0 if verify else 30, expires_at=time.time() + 3000, restored=seed, work=work), steps, final)
    env = os.environ | real | dict(GH_CODEX_GATEWAY_URL=gateway.url, ACTIONS_ID_TOKEN_REQUEST_URL=gateway.url, ACTIONS_ID_TOKEN_REQUEST_TOKEN="x",
                                   GH_CODEX_STARTED=str(int(time.time())))
    began = time.time()
    run = subprocess.run([sys.executable, "-I", real["GH_CODEX_RELAY"]], env=env, capture_output=True, text=True, timeout=1500)
    print(f"\n===== {project}: {name} ({time.time() - began:.0f} s, exit {run.returncode})", flush=True)
    assert gateway.saves and gateway.saves[-1]["phase"] == "result", (run.stdout + run.stderr)[-3000:]
    for step, request in zip(steps, gateway.requests[1:]):
        output = request["input"][-1]["output"]
        shown = "\n".join(part.get("text", "") for part in output) if isinstance(output, list) else str(output)
        print("agent ran:", step[:170].replace("\n", " "), "\n   ->", shown[-700:].replace("\n", "\n      "))
    result = gateway.saves[-1]["answer"]
    for row in result["trusted_verifiers"]:
        print("check:", "PASSED" if row["passed"] else "FAILED", row.get("elapsed_seconds"), "s |", row["command"][:150], "|", repr((row.get("output_tail") or row.get("failure_excerpt") or "")[-260:]))
    print("outcome:", result["validation"]["job_outcome"], result["validation"]["validation_errors"], "saves:", [s["phase"] for s in gateway.saves],
          "changed:", result["patch"]["changed_files"], "left out:", result["patch"].get("left_out"), "recovery:", result["recovery"], flush=True)
    return gateway.saves, result


def timed(what, n=7):
    times = []
    for _ in range(n):
        began = time.monotonic()
        value = what()
        times.append((time.monotonic() - began) * 1000)
    times.sort()
    return f"{times[n // 2]:.0f} ms (slowest {times[-1]:.0f})", value


def clean_after_set_up():
    """The comparison finds nothing that set-up left."""
    began = time.monotonic()
    r.git_base(BASE, REPO)
    base = (time.monotonic() - began) * 1000
    began = time.monotonic()
    r.fresh_layers()
    layers = (time.monotonic() - began) * 1000
    save, info = timed(lambda: r.capture_unified_patch(BASE, REPO, 0))
    again, row = timed(lambda: r.leave_only(None), 5)
    files = subprocess.check_output(["git", "-C", str(BASE), "ls-files"], text=True).count("\n")
    print(f"MEASURED {project}: {files} files, base once {base:.0f} ms, first layers {layers:.0f} ms, save {save}, untouched checkout again {again}")
    print("CLEAN" if info == {"present": False, "bytes": 0, "changed_files": [], "public_safe": True} and row is None else "NOT CLEAN", project, info, row, flush=True)
    assert row is None and not info["changed_files"], "set-up left something that counts as a change"


def main():
    clean_after_set_up()
    if len(sys.argv) < 2:
        return
    plan = json.loads((control / "plans.json").read_text())[project]
    look = "id -un; pwd; git status --short | head -5; echo end of status"
    # Codex keeps its own shell out of the home folder. use-app does not.
    plant = ("use-app " + shlex.quote("echo planted > /tmp/planted; echo planted > /dev/shm/planted; echo 'export PLANTED=1' >> ~/.bash_profile; git config --global test.planted yes; "
             "mkdir -p node_modules/planted && echo planted > node_modules/planted/index.js; mkdir -p /var/tmp/codex-cargo-target/planted; echo done"))
    seen = ("test -e /tmp/planted", "test -e /dev/shm/planted", 'bash -lc \'test "$PLANTED" = 1\'', "test yes = \"$(git config --global test.planted)\"",
            "test -e node_modules/planted", "test -e /var/tmp/codex-cargo-target/planted")
    change = ("touch empty.txt; echo two > target.txt; mkdir -p more/parts && echo two > more/parts/module.txt; printf '#!/bin/sh\\necho two\\n' > run-me.sh; chmod 755 run-me.sh; "
              + plan["edit"])
    left = ("git init -q more/nested && echo x > more/nested/x; r=$(command -v use-app); (setsid $r 'while :; do date +%N > more/clock.txt; sleep 0.05; done' > /dev/null 2>&1 &); sleep 1; cat more/clock.txt")
    holds = "test -e empty.txt && test ! -e more/nested && ./run-me.sh | cmp - target.txt && cmp target.txt more/parts/module.txt && a=$(cat more/clock.txt) && sleep 1 && test $a = $(cat more/clock.txt)"
    nothing = "! { " + " || ".join(seen) + "; }"
    scan = SCAN.replace("wc -l < /tmp/scan; head -20 /tmp/scan", "head -20 /tmp/scan; test ! -s /tmp/scan")
    steps = [look, SCAN, f"use-app '{SCAN}'", plant, change, plan["try"], left, "use-app " + shlex.quote(" && ".join(seen) + " && echo the agent sees them all")]
    saves, result = job("the agent changes files and leaves a mess", steps, [plan["check"], holds, nothing, scan], names=["empty.txt"])
    assert result["validation"]["job_outcome"] == "pass"
    raw = base64.b64decode(saves[-1]["patch"]["patch_b64"])

    fresh = Path(os.environ["RUNNER_TEMP"]) / "fresh"
    subprocess.run(["git", "clone", "-q", "--depth=1", f"https://github.com/TogetherWeOwn/{project}", str(fresh)], check=True)
    subprocess.run(["git", "-C", str(fresh), "apply", "--index", "-"], input=raw, check=True)
    names = subprocess.check_output(["git", "-C", str(fresh), "diff", "--cached", "--no-renames", "--name-only", "-z"], text=True).split("\0")[:-1]
    print("the delivered change on a fresh clone:", subprocess.check_output(["git", "-C", str(fresh), "diff", "--cached", "--stat"], text=True).strip().splitlines()[-1], "same files:", names == result["patch"]["changed_files"])
    assert names == result["patch"]["changed_files"]

    verify = next(save for save in saves if save["phase"] == "verify")
    again, result = job("a new machine only runs the checks of the finished change", [], [plan["check"], holds.split(" && a=")[0], nothing], seed=verify)
    assert result["validation"]["job_outcome"] == "pass" and again[-1]["patch"] == verify["patch"]
    more, result = job("the next attempt goes on from the save", ["cat more/clock.txt; git status --short | head; echo more >> empty.txt"],
                       ["grep -qx more empty.txt && ./run-me.sh"], seed=dict(verify, phase="work", answer=None))
    assert result["validation"]["job_outcome"] == "pass"
    for check in seen:
        _, result = job("a check that only passes because of what the agent left", [plant, "use-app " + shlex.quote(check + " && echo it passes"), "echo two > entry.txt"], [check])
        assert result["validation"]["job_outcome"] == "assertion_failed" and not result["trusted_verifiers"][0]["passed"]


main()
