#!/usr/bin/env python3
"""Format only the Java lines changed against HEAD with google-java-format (AOSP style).

Untouched and upstream-owned lines stay as they are, so syncing with upstream does not
conflict on formatting. pre-commit stashes unstaged changes before running hooks, so the
working tree equals the staged content here.

Needs JDK 17+: set GJF_JAVA to a java executable, or JAVA_HOME, or have one on PATH.
Without one the hook warns and skips.
"""

import hashlib
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

GJF_VERSION = "2.0.0"
GJF_SHA256 = "c78feb48c549fa7114b7ea11db3b456808f7b371ffe84e6643a44dd2f9588639"
GJF_URL = (f"https://github.com/google/google-java-format/releases/download/"
           f"v{GJF_VERSION}/google-java-format-{GJF_VERSION}-all-deps.jar")
MIN_JAVA_MAJOR = 17
JAVAC_PACKAGES = ("api", "file", "parser", "tree", "util", "code")
HUNK_HEADER = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")


def java_major(java):
    try:
        out = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return 0
    match = re.search(r'version "(\d+)(?:\.(\d+))?', out.stderr + out.stdout)
    if not match:
        return 0
    major = int(match.group(1))
    return int(match.group(2) or 0) if major == 1 else major


def find_java():
    candidates = [os.environ.get("GJF_JAVA")]
    if os.environ.get("JAVA_HOME"):
        candidates.append(str(Path(os.environ["JAVA_HOME"]) / "bin" / "java"))
    candidates.append("java")
    for candidate in filter(None, candidates):
        if java_major(candidate) >= MIN_JAVA_MAJOR:
            return candidate
    return None


def fetch_jar():
    cache = Path(os.environ.get("GJF_CACHE") or Path.home() / ".cache" / "google-java-format")
    jar = cache / f"google-java-format-{GJF_VERSION}-all-deps.jar"
    if jar.is_file() and hashlib.sha256(jar.read_bytes()).hexdigest() == GJF_SHA256:
        return jar
    cache.mkdir(parents=True, exist_ok=True)
    data = urllib.request.urlopen(GJF_URL, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != GJF_SHA256:
        raise RuntimeError(f"google-java-format download does not match pinned SHA-256 ({GJF_URL})")
    jar.write_bytes(data)
    return jar


def changed_ranges(path):
    diff = subprocess.run(["git", "diff", "-U0", "HEAD", "--", path],
                          capture_output=True, text=True, check=True).stdout
    ranges = []
    for line in diff.splitlines():
        match = HUNK_HEADER.match(line)
        if not match:
            continue
        start, count = int(match.group(1)), int(match.group(2) or 1)
        if count:
            ranges.append(f"{start}:{start + count - 1}")
    return ranges


def main(paths):
    java_files = [p for p in paths if p.endswith(".java")]
    if not java_files:
        return 0
    java = find_java()
    if java is None:
        print(f"format_changed_java: no JDK {MIN_JAVA_MAJOR}+ found (set GJF_JAVA or JAVA_HOME); "
              "skipping Java formatting.", file=sys.stderr)
        return 0
    jar = fetch_jar()
    exports = [f"--add-exports=jdk.compiler/com.sun.tools.javac.{p}=ALL-UNNAMED"
               for p in JAVAC_PACKAGES]
    for path in java_files:
        ranges = changed_ranges(path)
        if not ranges:
            continue
        command = [java, *exports, "-jar", str(jar), "--aosp", "--replace",
                   "--skip-sorting-imports", "--skip-removing-unused-imports"]
        for r in ranges:
            command += ["--lines", r]
        result = subprocess.run(command + [path], capture_output=True, text=True)
        if result.returncode != 0:
            print(f"{path}: google-java-format failed: {result.stderr.strip()}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
