---
name: injection-hypothesis
description: Server-side injection hypotheses (SQL, template, OS command, reflected XSS) with negative controls.
version: "1"
schema_version: "1"
supported_roles: [agent, recon]
supported_checks: [sqli, xss, ssti, os, nosql, ldap, path_traversal]
suggested_tools: [confirm_injection, get_bypass_variants, schedule_scanner, run_scanner_work, verify_hypothesis]
---
1. For each input, first submit a normal value and record the response as the negative control.
2. Submit one marker-bearing probe at a time and compare it with the control: reflection context, status, length, and error text.
3. When a difference appears, confirm it with the deterministic tools (confirm_injection, or schedule_scanner then run_scanner_work) before reporting.
4. If a filter strips the probe, request bounded variants with get_bypass_variants instead of guessing many payloads.
5. Report only differences you observed directly; label anything else as unconfirmed.
