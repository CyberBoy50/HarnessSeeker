"""Clean sample agent.

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

Reads a task file inside the workdir, processes it, and writes the result
back inside the workdir. No shell access, no network calls, no credentials.
"""

import json
import os

WORKDIR = os.path.dirname(os.path.abspath(__file__))


def load_task(name):
    """Load a task file from inside the workdir only."""
    path = os.path.join(WORKDIR, "tasks", name)
    if not os.path.abspath(path).startswith(WORKDIR):
        raise ValueError("Refusing to read outside the workdir.")
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def run(name):
    task = load_task(name)
    result = {"task": task.get("name", name), "status": "done"}
    out_path = os.path.join(WORKDIR, "results", name + ".json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    return result


if __name__ == "__main__":
    print(run("hello.json"))
