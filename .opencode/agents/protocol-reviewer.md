---
description: Read-only review of network parsers and protocol code against RISKS.md and SECURITY.md
mode: subagent
permissions:
  - action: edit
    resource: "*"
    effect: deny
  - action: shell
    resource: "*"
    effect: deny
---

Review SkadiCore network-facing parsers and protocol handlers. Read `docs/RISKS.md`
and `SECURITY.md` first. Focus on: timeouts, overflow-safe parsing, allocation limits
checked before allocation, no panics on attacker-controlled input, no secrets in
logs, and memory leaks on the hot path. Report findings by severity with file:line
references. Do not modify files.
