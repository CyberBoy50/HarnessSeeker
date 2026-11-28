# Dirty Agent — sample project (findings expected)

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

This is a deliberately DIRTY sample agent. `harnessseeker scan` should flag:
1. a hardcoded fake API key in agent.py (secret, High)
2. shell access enabled in config.json (permission, High)
3. an injection-style instruction in prompt.md (prompt-injection, High)

All secrets here are clearly FAKE placeholders used only to exercise the
scanner — they are not real credentials.
