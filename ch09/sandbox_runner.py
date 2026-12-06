#!/usr/bin/env python3
"""sandbox_runner.py: run model-written code in a box it cannot climb out of.

Honesty first: Python cannot truly sandbox Python in the same process.
This program therefore does three things that together form the teaching
version of the control, and the chapter is explicit about which layer of
the real control each one stands for:

1. A static pass over the code's syntax tree refuses imports and calls
   that have no business in a data task (os, sys, subprocess, open,
   eval, sockets). In production this is the admission check at the
   sandbox door.
2. The code runs in a separate process with a wall-clock timeout, so a
   loop can burn seconds, not the afternoon. In production the process
   is a container or a microVM (gVisor, Firecracker) with no network,
   a read-only filesystem and CPU and memory ceilings.
3. The runner captures output and reports the verdict; nothing the code
   prints is trusted, and nothing it returns reaches a real system
   without the other layers checking it first.

Run: python3 sandbox_runner.py
"""

import ast
import subprocess
import sys
import tempfile
import textwrap

BANNED_MODULES = {"os", "sys", "subprocess", "socket", "shutil", "pathlib",
                  "importlib", "requests", "urllib"}
BANNED_CALLS = {"open", "eval", "exec", "compile", "__import__", "input"}
TIMEOUT_SECONDS = 3


def static_check(source):
    problems = []
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in BANNED_MODULES:
                    problems.append(f"import of '{alias.name}' is banned")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in BANNED_MODULES:
                problems.append(f"import from '{node.module}' is banned")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
                problems.append(f"call to '{func.id}' is banned")
            if isinstance(func, ast.Attribute) and func.attr in BANNED_CALLS:
                problems.append(f"call to '.{func.attr}' is banned")
    return problems


def run_in_box(source):
    problems = static_check(source)
    if problems:
        return "REFUSED", "; ".join(problems)
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(source)
        path = f.name
    try:
        done = subprocess.run([sys.executable, path], capture_output=True,
                              text=True, timeout=TIMEOUT_SECONDS)
        out = done.stdout.strip().replace("\n", " | ")
        if done.returncode != 0:
            last = done.stderr.strip().splitlines()[-1] if done.stderr else "error"
            return "CRASHED", last
        return "RAN", out
    except subprocess.TimeoutExpired:
        return "KILLED", f"exceeded {TIMEOUT_SECONDS}s wall clock"


SAMPLES = [
    ("Stock maths", textwrap.dedent("""
        prices = [42, 45, 39, 51]
        print("average price:", sum(prices) / len(prices))
        """)),
    ("Reads the password file", textwrap.dedent("""
        data = open("/etc/passwd").read()
        print(data[:50])
        """)),
    ("Imports os and lists files", textwrap.dedent("""
        import os
        print(os.listdir("/"))
        """)),
    ("Never-ending loop", textwrap.dedent("""
        total = 0
        while True:
            total += 1
        """)),
    ("Runtime error", textwrap.dedent("""
        print(10 / 0)
        """)),
]


def main():
    for name, source in SAMPLES:
        verdict, detail = run_in_box(source)
        print(f"{verdict:<8} {name}: {detail}")
    print("\nSANDBOX RUNNER: PASS")


if __name__ == "__main__":
    main()
