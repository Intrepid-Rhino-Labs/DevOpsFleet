#!/usr/bin/env python3
"""Takes each check out of a Go package in turn, and expects its tests to fail: mutants.py FILE... [--run REGEX]

A check is an `if` whose first line inside returns an error, refuses or logs a refusal. Nothing in the repo is changed: each try is a build overlay.
Exits 1 if the tests still pass without some check, unless that `if` line ends in `// backstop: why`.
"""
import concurrent.futures as cf, json, os, re, subprocess, sys, tempfile

args = sys.argv[1:]
run = args.pop(args.index("--run") + 1) if "--run" in args else "."
files = [os.path.abspath(a) for a in args if a != "--run"]
IF = re.compile(r"^(\s*(?:\} else )?if )(.*?)( \{)(\s*// backstop: .*)?$")


def mutants():
    for path in files:
        lines = open(path).read().split("\n")
        for i, line in enumerate(lines[:-1]):
            m = IF.match(line)
            if not m or not re.match(r"\s*(return\b.*(refuse\(|err\b)|\w+\.Reject\(|s\.logf\()", lines[i + 1]):
                continue
            init, sep, cond = m.group(2).rpartition("; ")
            new = lines[:]
            new[i] = m.group(1) + init + sep + "false && (" + cond + ")" + m.group(3)
            yield path, i + 1, line.strip(), "\n".join(new), bool(m.group(4))


def attempt(m):
    path, n, line, text, backstop = m
    with tempfile.TemporaryDirectory() as d:
        src, over = os.path.join(d, "m.go"), os.path.join(d, "o.json")
        open(src, "w").write(text)
        json.dump({"Replace": {path: src}}, open(over, "w"))
        r = subprocess.run(["go", "test", "-overlay", over, "-count=1", "-timeout=60s", "-run", run, "."],
                           cwd=os.path.dirname(path), capture_output=True, text=True)
    built = "[build failed]" not in r.stdout + r.stderr
    return "%s:%d" % (os.path.basename(path), n), line, r.returncode != 0, built, backstop


bad = 0
with cf.ThreadPoolExecutor(max(2, (os.cpu_count() or 4) // 2)) as pool:
    results = list(pool.map(attempt, mutants()))
for where, line, failed, built, backstop in results:
    if not built or (not failed and not backstop):
        bad += 1
        print("%s  %s  %s" % ("DIDN'T BUILD" if not built else "NOT TESTED", where, line))
print("%d checks taken out, %d noticed, %d marked as backstops, %d problems" % (
    len(results), sum(f and b for _, _, f, b, _ in results), sum(b for *_, b in results), bad))
sys.exit(1 if bad or not results else 0)
