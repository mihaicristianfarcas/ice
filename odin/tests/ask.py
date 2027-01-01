#!/usr/bin/env python3
"""Asks Ice what it recorded, the way a terminal and an agent do. For after Ice watched curl for a moment.

    ask.py build/ice            (on Windows: build\\ice-cli.exe)
"""
import json
import subprocess
import sys

ICE = sys.argv[1]


def ask(*words, said=None):
    done = subprocess.run([ICE, *words], input=said, capture_output=True, timeout=20)
    # Strictly: a terminal on Windows shows nonsense for anything else.
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")


def expect(is_so, what, *seen):
    if not is_so:
        sys.exit("\n".join([f"Not so: {what}", *map(str, seen)]))
    print("ok", what)


code, out, err = ask("status")
expect(code == 0 and out.strip(), "status answers", code, out, err)
print(out)

code, out, err = ask("summary", "--since", "15m")
expect(code == 0 and "curl" in out, "the summary knows curl", code, out, err)
print(out)

code, out, err = ask("connections", "--app", "curl", "--json")
expect(code == 0 and "curl" in json.dumps(json.loads(out)), "connections come as JSON", code, out, err)

code, out, err = ask("connections", "--since", "yesterday-ish")
expect(code != 0 and out == "" and err.strip(), "what can’t be understood is said, and is no answer", code, out, err)

client = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}
lines = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": client},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "summarize_traffic", "arguments": {}}},
]
code, out, err = ask("serve", said="".join(json.dumps(line) + "\n" for line in lines).encode())
answers = {a.get("id"): a for a in map(json.loads, out.splitlines())}
expect(code == 0 and "summarize_traffic" in json.dumps(answers[2]), "an agent gets a list of tools", code, out, err)
expect("curl" in json.dumps(answers[3]), "an agent hears about curl", code, out, err)
