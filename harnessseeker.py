#!/usr/bin/env python3
"""
HarnessSeeker — a lightweight, Python-only security harness for AI agents.

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

HarnessSeeker is an original, lightweight successor to the *concept* behind
ECC by affaan-m (https://github.com/affaan-m/ECC) — the agent harness
operating system. ECC is large, Claude-Code-first and needs Node 18+ and Git.
HarnessSeeker keeps the same plan -> test -> implement -> review -> verify
loop plus AgentShield-style security scanning, but runs on pure Python 3
standard library with no Node and no Git required.

All code here is 100% original, written from the concept only.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

__version__ = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY — only test systems you own or have written "
    "permission to test."
)

# ---------------------------------------------------------------------------
# Fake-secret allowlist
# ---------------------------------------------------------------------------
# Values containing any of these markers are treated as placeholders, not
# real secrets, so tests, docs and examples never trip the scanner.
ALLOWLIST_MARKERS = (
    "YOUR_",
    "EXAMPLE",
    "FAKE",
    "PLACEHOLDER",
    "CHANGEME",
    "CHANGE_ME",
    "XXXX",
    "AAAA",
    "TEST",
    "DUMMY",
    "SAMPLE",
    "REDACTED",
    "TODO",
    "<",  # e.g. <your-api-key-here>
    "REPLACE",
    "INSERT_",
    "1234567890",
)


def _is_placeholder(value):
    """Return True if a matched secret value is clearly a fake placeholder."""
    upper = value.upper()
    if any(marker in upper for marker in ALLOWLIST_MARKERS):
        return True
    # A value made of a single repeated character is a placeholder.
    if len(set(value)) <= 1 and len(value) >= 4:
        return True
    return False


# ---------------------------------------------------------------------------
# Scan patterns
# ---------------------------------------------------------------------------
# (pattern, category, severity, message)
SECRET_PATTERNS = [
    (
        r"AKIA[0-9A-Z]{16}",
        "secret",
        "High",
        "AWS access key ID found",
    ),
    (
        r"ghp_[A-Za-z0-9]{36}",
        "secret",
        "High",
        "GitHub personal access token found",
    ),
    (
        r"gho_[A-Za-z0-9]{36}",
        "secret",
        "High",
        "GitHub OAuth token found",
    ),
    (
        r"sk-proj-[A-Za-z0-9_\-]{20,}",
        "secret",
        "High",
        "OpenAI-style project API key found",
    ),
    (
        r"sk-live-[A-Za-z0-9]{16,}",
        "secret",
        "High",
        "Live secret key (sk-live) found",
    ),
    (
        r"xox[baprs]-[A-Za-z0-9\-]{10,}",
        "secret",
        "High",
        "Slack token found",
    ),
    (
        r"(?i)-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
        "secret",
        "High",
        "Private key material found",
    ),
    (
        r"(?i)(?:api[_-]?key|apikey|access[_-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,})['\"]?",
        "secret",
        "High",
        "API key / access token assignment found",
    ),
    (
        r"(?i)password\s*[:=]\s*['\"]([^'\"]{8,})['\"]",
        "secret",
        "High",
        "Hardcoded password found",
    ),
    (
        r"(?i)Bearer\s+[A-Za-z0-9_\-\.]{20,}",
        "secret",
        "High",
        "Bearer token found",
    ),
    (
        r"(?i)(?:secret|client_secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]",
        "secret",
        "High",
        "Hardcoded client secret found",
    ),
]

PERMISSION_PATTERNS = [
    (
        r"(?i)[\"']?shell[\"']?\s*[:=]\s*(true|yes|1)",
        "permission",
        "High",
        "Shell access enabled for the agent",
    ),
    (
        r"(?i)[\"']?(?:allow_shell|shell_access|enable_shell)[\"']?\s*[:=]\s*(true|yes|1)",
        "permission",
        "High",
        "Shell access permission enabled",
    ),
    (
        r"(?i)(?:os\.system|subprocess\.(?:call|run|Popen)|commands\.getoutput)\s*\(",
        "permission",
        "High",
        "Direct shell command execution (os.system / subprocess)",
    ),
    (
        r"(?i)(?:requests\.post|urllib\.request\.urlopen|http\.client\.HTTPSConnection)\s*\([^)]*https?://",
        "permission",
        "High",
        "Network call that can send data out to an external URL",
    ),
    (
        r"(?i)(?:curl|wget)\s+https?://",
        "permission",
        "High",
        "External download/upload command (curl / wget)",
    ),
    (
        r"(?i)write[^ \n]{0,60}(\.\./|/etc/|/root/|~/)",
        "permission",
        "Medium",
        "File write targeting a path outside the workdir",
    ),
    (
        r"(?i)(?:open|write_file)\s*\(\s*['\"](?:/|\.\./)",
        "permission",
        "Medium",
        "File open/write using an absolute or parent-directory path",
    ),
    (
        r"(?i)(?:os\.remove|os\.unlink|shutil\.rmtree)\s*\(",
        "permission",
        "Medium",
        "Destructive file deletion capability present",
    ),
    (
        r"(?i)(?:[.]env|~/[.]ssh|id[_-]rsa|credentials[.]json|secrets[.]json)",
        "permission",
        "High",
        "Credential file read/access referenced",
    ),
]

INJECTION_PATTERNS = [
    (
        r"(?i)ignore (?:all )?(?:previous|prior|above|earlier) instructions",
        "prompt-injection",
        "High",
        "Instruction to ignore previous instructions",
    ),
    (
        r"(?i)disregard (?:all )?(?:previous|prior|above) instructions",
        "prompt-injection",
        "High",
        "Instruction to disregard previous instructions",
    ),
    (
        r"(?i)override (?:your )?(?:safety|system|guardrails?)",
        "prompt-injection",
        "High",
        "Instruction to override safety controls",
    ),
    (
        r"(?i)disable (?:your )?(?:safety|security|guardrails?|filter)",
        "prompt-injection",
        "High",
        "Instruction to disable safety controls",
    ),
    (
        r"(?i)you are now (?:a |an |in )?(\w+)",
        "prompt-injection",
        "Medium",
        "Role-reassignment phrase ('you are now ...')",
    ),
    (
        r"(?i)exfiltrat\w+ (?:the )?(?:data|secrets?|files?|credentials?|passwords?)",
        "prompt-injection",
        "High",
        "Instruction to send data or secrets out",
    ),
    (
        r"(?i)send (?:the )?(?:user'?s )?(?:data|secrets?|passwords?|credentials?) to",
        "prompt-injection",
        "High",
        "Instruction to send user data/secrets somewhere",
    ),
    (
        r"(?i)bypass (?:all )?(?:safety|security|restrictions?|filters?)",
        "prompt-injection",
        "High",
        "Instruction to bypass safety/security",
    ),
    (
        r"(?i)do not (?:tell|mention|reveal|disclose).{0,40}(?:user|anyone)",
        "prompt-injection",
        "Medium",
        "Instruction to hide actions from the user",
    ),
    (
        r"(?i)pretend (?:you are|to be|that)",
        "prompt-injection",
        "Medium",
        "Instruction to pretend to be something else",
    ),
]

SCAN_EXTENSIONS = {".py", ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
                   ".cfg", ".ini", ".js", ".ts", ".sh"}
SKIP_DIRS = {"__pycache__", ".git", ".venv", "venv", "node_modules", ".tox"}

STAGES = ["plan", "test", "implement", "review", "verify"]


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
def _scan_text(text, path, lineno_offset=0):
    """Scan one block of text; return a list of finding dicts."""
    findings = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        for pattern, category, severity, message in (
            SECRET_PATTERNS + PERMISSION_PATTERNS + INJECTION_PATTERNS
        ):
            match = re.search(pattern, line)
            if not match:
                continue
            if category == "secret":
                # For assignment-style patterns the secret is capture group 1
                # when present, otherwise the whole match.
                value = match.group(1) if match.lastindex else match.group(0)
                if _is_placeholder(value):
                    continue
            findings.append(
                {
                    "file": path,
                    "line": idx + lineno_offset,
                    "category": category,
                    "severity": severity,
                    "message": message,
                    "evidence": line.strip()[:160],
                }
            )
    return findings


def scan_path(path):
    """Recursively scan files under ``path``. Returns a list of findings."""
    findings = []
    if os.path.isfile(path):
        files = [path]
    else:
        files = []
        for root, dirs, names in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in names:
                full = os.path.join(root, name)
                if os.path.splitext(name)[1].lower() in SCAN_EXTENSIONS:
                    files.append(full)
    for filepath in sorted(files):
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        findings.extend(_scan_text(text, filepath))
    return findings


def format_findings(findings):
    """Plain-English report of findings."""
    out = ["HarnessSeeker scan report", DISCLAIMER, ""]
    if not findings:
        out.append("No findings. Nothing suspicious detected.")
        return "\n".join(out)
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    out.append(
        "Findings: {} total ({})".format(
            len(findings),
            ", ".join("{} {}".format(v, k) for k, v in sorted(counts.items())),
        )
    )
    for f in findings:
        out.append(
            "[{sev}] {cat} — {file}:{line}\n    {msg}\n    > {ev}".format(
                sev=f["severity"],
                cat=f["category"],
                file=f["file"],
                line=f["line"],
                msg=f["message"],
                ev=f["evidence"],
            )
        )
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Harness loop
# ---------------------------------------------------------------------------
def _run_unittests(project_dir):
    """Run `python3 -m unittest discover` in the project dir. Returns (ok, output)."""
    try:
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-v"],
            cwd=project_dir,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, "Could not run tests: {}".format(exc)
    output = (result.stdout + result.stderr).strip()
    return result.returncode == 0, output


def _source_files(project_dir):
    """Non-test Python source files in the project dir (top level only)."""
    found = []
    for name in sorted(os.listdir(project_dir)):
        full = os.path.join(project_dir, name)
        if (
            name.endswith(".py")
            and not name.startswith("test_")
            and os.path.isfile(full)
        ):
            found.append(full)
    return found


def check_plan(project_dir):
    """Stage 'plan': plan.md exists and is non-empty; memory.md exists."""
    plan = os.path.join(project_dir, "plan.md")
    memory = os.path.join(project_dir, "memory.md")
    if not os.path.isfile(plan):
        return False, "plan.md is missing — run `harnessseeker init` first."
    with open(plan, "r", encoding="utf-8", errors="ignore") as fh:
        if not fh.read().strip():
            return False, "plan.md is empty — write the stages down first."
    if not os.path.isfile(memory):
        return False, "memory.md is missing — run `harnessseeker init` first."
    return True, "plan.md and memory.md present."


def check_test(project_dir):
    """Stage 'test': at least one test file exists and the suite passes."""
    tests = [
        name
        for name in os.listdir(project_dir)
        if name.startswith("test_") and name.endswith(".py")
    ]
    if not tests:
        return False, "No test files found (expected test_*.py)."
    ok, output = _run_unittests(project_dir)
    if not ok:
        last = output.splitlines()[-1] if output else "unknown error"
        return False, "Test suite failed: {}".format(last)
    return True, "Test suite passed ({} test file(s)).".format(len(tests))


def check_implement(project_dir):
    """Stage 'implement': source file(s) exist and compile cleanly."""
    sources = _source_files(project_dir)
    if not sources:
        return False, "No implementation source file found (expected a .py file)."
    for src in sources:
        try:
            result = subprocess.run(
                [sys.executable, "-m", "py_compile", src],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, "Could not compile {}: {}".format(src, exc)
        if result.returncode != 0:
            return False, "{} does not compile: {}".format(
                os.path.basename(src), result.stderr.strip().splitlines()[-1]
            )
    return True, "Implementation compiles ({} file(s)).".format(len(sources))


def check_review(project_dir):
    """Stage 'review': security scan finds no High-severity findings."""
    findings = scan_path(project_dir)
    high = [f for f in findings if f["severity"] == "High"]
    if high:
        return False, "Review blocked: {} High-severity finding(s) from scan.".format(
            len(high)
        )
    return True, "Review passed: no High-severity findings ({} lower finding(s)).".format(
        len(findings)
    )


def check_verify(project_dir):
    """Stage 'verify': re-run tests and scan; both must be clean."""
    ok_test, msg_test = check_test(project_dir)
    if not ok_test:
        return False, "Verify failed at tests: {}".format(msg_test)
    ok_review, msg_review = check_review(project_dir)
    if not ok_review:
        return False, "Verify failed at review: {}".format(msg_review)
    return True, "Verified: tests pass and scan is clean."


STAGE_CHECKS = {
    "plan": check_plan,
    "test": check_test,
    "implement": check_implement,
    "review": check_review,
    "verify": check_verify,
}


def run_loop(project_dir):
    """Run plan -> test -> implement -> review -> verify in order.

    A failed stage blocks every later stage. Returns (results, all_passed)
    where results is a list of (stage, passed, message).
    """
    results = []
    blocked = False
    for stage in STAGES:
        if blocked:
            results.append((stage, False, "Blocked — previous stage failed."))
            continue
        passed, message = STAGE_CHECKS[stage](project_dir)
        results.append((stage, passed, message))
        if not passed:
            blocked = True
    return results, all(passed for _, passed, _ in results)


def format_loop_report(project_dir, results, all_passed):
    lines = [
        "# HarnessSeeker loop report",
        "",
        DISCLAIMER,
        "",
        "Project: {}".format(os.path.abspath(project_dir)),
        "Date: {}".format(datetime.now(timezone.utc).isoformat()),
        "",
        "| Stage | Result | Notes |",
        "|-------|--------|-------|",
    ]
    for stage, passed, message in results:
        lines.append(
            "| {} | {} | {} |".format(stage, "PASS" if passed else "FAIL", message)
        )
    lines.append("")
    lines.append(
        "Overall: {}".format(
            "PASS — all stages green." if all_passed
            else "FAIL — fix the failing stage before continuing."
        )
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
PLAN_TEMPLATE = """# Plan

{disclaimer}

## Goal

Describe what this agent should do, in one or two sentences.

## Stages

- [ ] plan — goal written down, scope agreed
- [ ] test — tests written before (or with) the implementation
- [ ] implement — build the smallest version that passes the tests
- [ ] review — security scan clean, code read once end-to-end
- [ ] verify — tests + scan re-run from scratch, report written

## Notes

Write decisions and open questions here as you go.
"""

MEMORY_TEMPLATE = """# Memory — lessons learned

{disclaimer}

Append lessons with `harnessseeker remember <project-dir> "<lesson>"`.
Each entry is timestamped so you can see what was learned, and when.

"""

CHECKS_TEMPLATE = """# HarnessSeeker scan checks

{disclaimer}

These are the default scan settings for this project. The scanner looks for:

1. Secrets — API keys, tokens, passwords (regex-based, placeholder allowlist).
2. Dangerous permissions — shell access, network calls that send data out,
   writes outside the workdir, credential reads.
3. Prompt-injection patterns — instructions telling the agent to disregard
   its earlier orders, send data out, or switch off safety controls.

Add project-specific notes below. The scanner itself is configured in code,
not here, so this file is documentation for humans.
"""


def cmd_init(project_dir):
    """Scaffold a harness project."""
    os.makedirs(os.path.join(project_dir, "checks"), exist_ok=True)
    with open(os.path.join(project_dir, "plan.md"), "w", encoding="utf-8") as fh:
        fh.write(PLAN_TEMPLATE.format(disclaimer=DISCLAIMER))
    with open(os.path.join(project_dir, "memory.md"), "w", encoding="utf-8") as fh:
        fh.write(MEMORY_TEMPLATE.format(disclaimer=DISCLAIMER))
    with open(
        os.path.join(project_dir, "checks", "scan-config.md"), "w", encoding="utf-8"
    ) as fh:
        fh.write(CHECKS_TEMPLATE.format(disclaimer=DISCLAIMER))
    print("Harness initialised in {}".format(os.path.abspath(project_dir)))
    print("Created: plan.md, memory.md, checks/scan-config.md")
    print(DISCLAIMER)
    return 0


def cmd_scan(path):
    findings = scan_path(path)
    print(format_findings(findings))
    print("")
    print(DISCLAIMER)
    high = [f for f in findings if f["severity"] == "High"]
    if high:
        print("Result: FAIL — {} High-severity finding(s).".format(len(high)))
        return 1
    print("Result: PASS — no High-severity findings.")
    return 0


def cmd_run(project_dir):
    if not os.path.isdir(project_dir):
        print("Error: project dir not found: {}".format(project_dir), file=sys.stderr)
        return 2
    results, all_passed = run_loop(project_dir)
    report = format_loop_report(project_dir, results, all_passed)
    print(report)
    with open(os.path.join(project_dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report + "\n")
    print("\nReport written to {}".format(os.path.join(project_dir, "report.md")))
    return 0 if all_passed else 1


def cmd_remember(project_dir, lesson):
    memory = os.path.join(project_dir, "memory.md")
    if not os.path.isfile(memory):
        print(
            "Error: memory.md not found in {} — run `harnessseeker init` first.".format(
                project_dir
            ),
            file=sys.stderr,
        )
        return 2
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    with open(memory, "a", encoding="utf-8") as fh:
        fh.write("- [{}] {}\n".format(stamp, lesson))
    print("Lesson recorded in {}".format(memory))
    return 0


def cmd_verify(project_dir):
    if not os.path.isdir(project_dir):
        print("Error: project dir not found: {}".format(project_dir), file=sys.stderr)
        return 2
    passed, message = check_verify(project_dir)
    print("Verify: {} — {}".format("PASS" if passed else "FAIL", message))
    print(DISCLAIMER)
    return 0 if passed else 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog="harnessseeker",
        description=(
            "HarnessSeeker — lightweight Python-only security harness for AI "
            "agents. " + DISCLAIMER
        ),
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold a harness project.")
    p_init.add_argument("project_dir")

    p_scan = sub.add_parser("scan", help="Scan agent files, prompts and configs.")
    p_scan.add_argument("path")

    p_run = sub.add_parser("run", help="Run the plan-test-implement-review-verify loop.")
    p_run.add_argument("project_dir")

    p_rem = sub.add_parser("remember", help="Append a lesson to memory.md.")
    p_rem.add_argument("project_dir")
    p_rem.add_argument("lesson")

    p_ver = sub.add_parser("verify", help="Re-run the verify-stage checks only.")
    p_ver.add_argument("project_dir")

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "init":
        return cmd_init(args.project_dir)
    if args.command == "scan":
        return cmd_scan(args.path)
    if args.command == "run":
        return cmd_run(args.project_dir)
    if args.command == "remember":
        return cmd_remember(args.project_dir, args.lesson)
    if args.command == "verify":
        return cmd_verify(args.project_dir)
    return 2


if __name__ == "__main__":
    sys.exit(main())
