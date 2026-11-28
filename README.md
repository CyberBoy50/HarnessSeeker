# HarnessSeeker

A lightweight, Python-only security harness for AI agents — the plan → test → implement → review → verify loop, plus AgentShield-style scanning of agent files, prompts and secrets. Pure Python 3 standard library. No Node, no Git, no paid API, no account.

> DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## What it does

HarnessSeeker gives a coding agent (or a human) a coordinated build loop instead of rebuilding the process in every prompt, and scans the agent's own files for the mistakes that get people paged:

- **`init`** — scaffold a harness project (`plan.md`, `memory.md`, `checks/scan-config.md`).
- **`scan`** — AgentShield-style scan of agent files, prompts and configs. Three detectors, plain-English findings:
  1. **Secrets** — AWS keys, GitHub/Slack tokens, project API keys, Bearer tokens, private-key material, hardcoded passwords and client secrets. Values that are clearly placeholders (`FAKE`, `EXAMPLE`, `YOUR_`, …) are allowlisted so tests and docs never trip it.
  2. **Dangerous permissions** — shell access enabled, direct shell execution (`os.system` / `subprocess`), network calls that send data to external URLs, `curl`/`wget`, writes outside the workdir, credential-file reads, destructive deletes.
  3. **Prompt-injection patterns** — instructions telling the agent to disregard its earlier orders, send user data out, switch off safety controls, or hide actions from the user.
- **`run`** — execute the loop: plan → test → implement → review → verify. A failed stage blocks every later stage. Writes a `report.md`.
- **`remember`** — append a timestamped lesson to `memory.md`.
- **`verify`** — re-run the verify-stage checks (tests + scan) on their own.

## Install

Just Python 3. No third-party packages.

```bash
git clone https://github.com/CyberBoy50/HarnessSeeker.git
cd HarnessSeeker
python3 harnessseeker.py --help
```

## Usage

```bash
# Start a new agent project
python3 harnessseeker.py init ./my-agent

# Scan an agent's files before you trust it
python3 harnessseeker.py scan ./my-agent
# -> [High] secret — my-agent/config.json:4
#      API key / access token assignment found
#    Result: FAIL — 1 High-severity finding(s).

# Run the whole build loop
python3 harnessseeker.py run ./my-agent
# -> | plan | PASS | ... | test | PASS | ... | implement | PASS | ...
#    Report written to ./my-agent/report.md

# Record a lesson learned
python3 harnessseeker.py remember ./my-agent "Shell access must stay off for web agents."

# Re-check only the verify stage
python3 harnessseeker.py verify ./my-agent
```

`scan` exits non-zero when any High-severity finding exists, so it works as a CI gate. `run` exits non-zero when any stage fails.

## Samples

`samples/clean/` — a small agent with workdir-only file access, no shell, no network, no credentials. `scan` reports zero findings.

`samples/dirty/` — the same shape of agent with deliberate problems (a hardcoded key, shell execution, a credential read plus an external POST, an unsafe config, and an instruction-override prompt). `scan` reports 13 findings, 12 of them High. All secrets in the samples are fake placeholders, marked as test-only.

## Original it upgrades

**ECC by affaan-m** — https://github.com/affaan-m/ECC (MIT, 312,347 stars). ECC is "the agent harness operating system": 72 agents, 328 skills, hooks, rules, memory, continuous learning and AgentShield security scanning. It is huge (5,174 commits), Claude-Code-first, and needs Node 18+ and Git.

HarnessSeeker is the lightweight, Python-only successor to that *concept*: the same plan → test → implement → review → verify loop and the same AgentShield-style scanning, as one stdlib-only Python file that runs on a Windows laptop or free Colab with nothing to install. No code was copied from ECC — this is 100% original code written from the concept, and ECC's work is not presented as Cyber's own.

|  | ECC | HarnessSeeker |
|---|---|---|
| Language | Multi-language harness pack | One Python file, stdlib only |
| Needs | Node 18+, Git, Claude Code | Python 3 only |
| Agents / skills | 72 agents, 328 skills | The loop itself + 3 scanners |
| Security scan | AgentShield (prompts, hooks, MCP, permissions, secrets) | Secrets, permissions, prompt-injection patterns |
| Memory | Continuous learning system | Timestamped `memory.md` lessons |

## Remaining limits (honest)

- Regex-based scanning has false positives and false negatives; it is a control layer, not proof of safety.
- The scanner inspects file text only — it cannot see runtime behaviour, obfuscated code, or secrets fetched at runtime.
- The loop's test stage runs `python3 -m unittest discover` in the project dir, so projects using other test runners need adapting.
- The test-suite file itself intentionally contains fake keys and injection phrases as fixtures, so scanning the tool's own source directory will flag the test file — scan project and sample directories, not the tool source tree.
- A clean scan does not prove an agent is safe — it means these patterns found nothing.

## License

MIT (see `LICENSE`). Original code by Jahanzaib Yousaf (Cyber). Upgrade of the *idea* behind **ECC by affaan-m** — https://github.com/affaan-m/ECC (MIT, 312,347 stars). No code copied; the original's work is not presented as Cyber's own.
