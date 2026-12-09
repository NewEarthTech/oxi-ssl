#!/usr/bin/env python3
"""Finds a test that waits on a child process, a socket, or a channel with
no deadline, which hangs instead of failing when the other side never
answers.

    scripts/test-waits.py [FILE...]

Reads every Rust file of test code, or the FILEs given: the files under a
crate's tests/ and benches/, the conformance crate's src/ (test support),
and the part of any other file under crates/ from its #[cfg(test)]
module on. Comments and string literals are not code. Prints each wait it
finds as FILE:LINE: REASON: TEXT and exits 1, or exits 0 when there is
none. A wait is:

- std's waits on a child: Command's .output() and .status() (a call that
  follows a Command builder in the same statement), and Child's .wait()
  and .wait_with_output(). The conformance crate's CommandDeadline and
  ChildDeadline methods (output_in_time, status_within, wait_in_time, and
  the rest) are the forms with a deadline. A .wait() within three lines
  after a .kill() reaps a child already stopped, and a .wait() on anything
  but a `child` in a file that defines its own no-argument fn wait calls
  that function, whose body this check reads like any other;
- a socket's: .accept() or .incoming() in a function that has neither
  set a listener non-blocking nor connected to one before it (a connection
  already made is queued, so its accept returns at once); and a read
  (.read, .read_exact, .read_to_end, .read_to_string, or a BufReader over
  it) of a stream the function got from TcpStream::connect,
  UnixStream::connect, connect_timeout, or .accept(), with no read timeout
  and no non-blocking mode set on it in the function. A stream handed to
  another function is that function's to bound, which this check does not
  follow;
- a channel's: .recv(), where .recv_timeout() has a deadline.

A thread's .join() is not a wait here: a thread ends when what it waits on
ends, and each of those waits is one this check reads at its source.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BUILDER = re.compile(
    r"Command::new\(|\.command\(\)|\.args?\(|\.env\(|\.envs\(|\.stdin\(|\.stdout\(|\.stderr\(|\.current_dir\("
)
CHILD_WAIT = re.compile(r"\.(output|status)\(\)")
WAIT = re.compile(r"(\b[\w.]*)\.wait\(\)")
WAIT_WITH_OUTPUT = re.compile(r"\.wait_with_output\(\)")
RECV = re.compile(r"\.recv\(\)")
ACCEPT = re.compile(r"\.(accept|incoming)\(\)")
CONNECTS = re.compile(r"\b(TcpStream|UnixStream)::connect(_timeout)?\(")
STREAM = re.compile(
    r"\blet\s+(?:Ok\()?\(?\s*(?:mut\s+)?(\w+)[\s,)]*.*?=\s*.*"
    r"(\b(TcpStream|UnixStream)::connect(_timeout)?\(|\.accept\(\))"
)
FN = re.compile(r"^\s*(pub(\([\w:]+\))?\s+)?(const\s+)?fn\s+\w+")
RAW = re.compile(r'r(#*)"')
CHAR = re.compile(r"'(\\.[^']{0,8}|[^\\])'")
OWN_WAIT = re.compile(r"\bfn\s+wait\s*\(\s*&(mut\s+)?self\s*\)")


def test_files():
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "--", "*.rs"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return [path for path in listed if path.startswith(("crates/", "examples/"))]


def test_region(path, lines):
    """The index of the first line of test code in `path`, or None: all of
    a test or bench file, else from a #[cfg(test)] module on."""
    parts = path.split("/")
    if "tests" in parts or "benches" in parts or path.startswith("crates/oxi-ssl-conformance/src/"):
        return 0
    for index, line in enumerate(lines[:-1]):
        if line.strip().startswith("#[cfg(test)]") and re.match(r"\s*(pub(\(\w+\))?\s+)?mod\s", lines[index + 1]):
            return index
    return None


def reads_unbounded(body, name):
    """Whether `body` reads the stream `name` with no read timeout or
    non-blocking mode set on it."""
    escaped = re.escape(name)
    reads = re.search(
        rf"\b{escaped}\s*\.\s*read(_exact|_to_end|_to_string)?\(|BufReader::new\(\s*(&\s*(mut\s+)?)?{escaped}\b",
        body,
    )
    bounded = re.search(rf"\b{escaped}\s*\.\s*(set_read_timeout\(Some|set_nonblocking\(true\))", body)
    return bool(reads) and not bounded


def function_bounds(lines, index):
    """The first and last line indexes of the function around `index`."""
    start = index
    while start > 0 and not FN.match(lines[start]):
        start -= 1
    end = index + 1
    while end < len(lines) and not FN.match(lines[end]):
        end += 1
    return start, end


def statement(lines, index):
    """The text of the statement that line `index` ends in, back to the end
    of the one before it."""
    text = lines[index]
    at = index - 1
    while at >= 0 and not re.search(r"[;{}]\s*$", lines[at]):
        text = lines[at] + "\n" + text
        at -= 1
    return text


def blank_literals(text):
    """`text` with the insides of its comments and string literals, raw ones
    included, turned to spaces, newlines kept, so a wait quoted in a string
    is not code."""
    out = list(text)
    at, size = 0, len(text)

    def blank(start, end):
        for index in range(start, end):
            if out[index] != "\n":
                out[index] = " "

    while at < size:
        char = text[at]
        if text.startswith("//", at):
            end = text.find("\n", at)
            end = size if end < 0 else end
            blank(at, end)
            at = end
        elif text.startswith("/*", at):
            end = text.find("*/", at + 2)
            end = size if end < 0 else end + 2
            blank(at, end)
            at = end
        elif char == "r" and RAW.match(text, at) and not (at and (text[at - 1].isalnum() or text[at - 1] == "_")):
            hashes = len(RAW.match(text, at).group(1))
            body = at + 2 + hashes
            end = text.find('"' + "#" * hashes, body)
            end = size if end < 0 else end
            blank(body, end)
            at = end + 1 + hashes
        elif char == '"':
            index = at + 1
            while index < size and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            blank(at + 1, min(index, size))
            at = index + 1
        elif char == "'" and CHAR.match(text, at):
            at = CHAR.match(text, at).end()
        else:
            at += 1
    return "".join(out)


def waits(path, text):
    original = text.split("\n")
    text = blank_literals(text)
    lines = text.split("\n")
    first = test_region(path, lines)
    if first is None:
        return
    own_wait = bool(OWN_WAIT.search(text))
    for index in range(first, len(lines)):
        code = lines[index]
        if not code.strip():
            continue
        found = []
        if CHILD_WAIT.search(code) and BUILDER.search(statement(lines, index)):
            found.append("waits on a child with no deadline")
        for match in WAIT.finditer(code):
            receiver = match.group(1)
            reaps = any(".kill()" in lines[at] for at in range(max(first, index - 3), index + 1))
            wrapper = own_wait and not receiver.split(".")[-1].endswith("child")
            if not reaps and not wrapper:
                found.append("waits on a child with no deadline")
        if WAIT_WITH_OUTPUT.search(code):
            found.append("waits on a child with no deadline")
        if RECV.search(code):
            found.append("waits on a channel with no deadline")
        if ACCEPT.search(code):
            start, _ = function_bounds(lines, index)
            before = "\n".join(lines[start:index])
            if "set_nonblocking(true)" not in before and not CONNECTS.search(before):
                found.append("waits for a connection with no deadline")
        stream = STREAM.search(code)
        if stream:
            _, end = function_bounds(lines, index)
            if reads_unbounded("\n".join(lines[index + 1 : end]), stream.group(1)):
                found.append("reads a socket with no deadline")
        for reason in dict.fromkeys(found):
            yield index + 1, reason, original[index].strip()


def main():
    paths = sys.argv[1:] or test_files()
    count = 0
    for path in paths:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        with open(full, encoding="utf-8", errors="replace") as f:
            text = f.read()
        relative = os.path.relpath(full, ROOT).replace(os.sep, "/")
        for number, reason, line in waits(relative, text):
            print(f"{relative}:{number}: {reason}: {line}")
            count += 1
    if count:
        print(f"test-waits: {count} waits with no deadline", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
