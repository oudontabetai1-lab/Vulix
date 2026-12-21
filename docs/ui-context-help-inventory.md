# UI context help inventory

This inventory covers concise explanations for non-check labels, controls, and runtime states. Scanner descriptions remain owned by Check Help and the Check Catalog; this registry must not restate scanner behavior.

## P1 inventory

| Screen group | Items | Placement status | Placement rationale |
| --- | --- | --- | --- |
| Portal / history | `portal.scan_id`, `portal.confirmed_vs_total_findings`, `portal.latest_vs_history` | 配置済み | Beside scan identity, finding totals, and the latest/history distinction. |
| Portal / history (progress) | `portal.progress_denominator` | 配置済み | Placed beside the Monitor header `Fields Tested` label (`current/total`) where progress against the known plan is displayed (not the Portal status column). |
| Scan setup | `setup.scan_mode`, `setup.scope_and_exclusions`, `setup.auth_configured_vs_authenticated`, `setup.preflight_readiness`, `setup.concurrency_and_limits` | 配置済み | Beside mode, scope, authentication, readiness, and resource controls. |
| Live monitor | `monitor.scan_state_vs_ws_state`, `monitor.eta_uncertainty`, `monitor.pause_resume_stop`, `monitor.partial_or_unexecuted` | 配置済み | `monitor.scan_state_vs_ws_state` and `monitor.eta_uncertainty` sit beside the canonical `/app` common-header execution-state and ETA badges (`#scanContext`), so they appear across all screens whenever a scan is selected; `monitor.pause_resume_stop` sits beside the Monitor intervention bar label (`介入`, outside action buttons); `monitor.partial_or_unexecuted` sits beside Monitor's `#monitorDeliveryHealth` status bar (delivery/dropped/unparsed status noting that 0 items does not mean completed/safe). |
| Findings | `findings.severity_confidence_verification`, `findings.hypothesis_vs_confirmed`, `findings.reverify_and_evidence` | 配置済み | Beside finding badges and evidence/reverification actions. |
| Crawl / traffic | `crawl.scope_and_auth_boundary`, `traffic.empty_vs_failed_capture` | 配置済み | Beside scope/auth indicators and capture status. |
| Agent skills / settings / audit | `skills.available_enabled_executed`, `settings.secret_scope_and_audit` | 配置済み | Beside capability status and secret/audit summaries. |
| Common shell / navigation | `shell.navigation_groups`, `shell.active_scan_context` | 配置済み | Beside navigation group labels and the active scan context in the shell header. |

P2 and P3 entries may be added for secondary terminology without changing the boundary above. Every entry must include a placement reason so that help remains adjacent to the user decision it explains.

## P2 inventory (Workspace, Exploration-only, Observation, and Advisor)

| Screen group | Items | Placement status | Placement rationale |
| --- | --- | --- | --- |
| Scan setup | `setup.exploration_only_profile`, `setup.passive_observation` | 配置済み | Beside the opt-in Exploration-only/Advisor permission boundary toggle and passive observation ON/OFF toggle, clarifying allowed targets, read-only operation scope, zero-tx observation, and separation from human-initiated active scans. |
| Common shell / navigation | `shell.workspace_views_and_assistance`, `shell.advisor_readonly` | 配置済み | Beside the common workspace view/assistance selectors and the read-only Advisor copilot toggle, clarifying non-additive permissions, zero target network egress in Advisor/observe/review, and legacy Normal/Agent/Hybrid compatibility. |

## Static and dynamic boundaries

Metadata is static, localized copy. Runtime context is a separate block containing capability status, an unavailable reason, effective value, mode, and redacted runtime state. `available` is the only ready state; `unavailable`, `unsupported`, `not_implemented`, and `prerequisite_missing` must remain visibly distinct. Unknown identifiers use the safe localized fallback and never reuse stale copy.

Runtime values are treated as untrusted display data. DOM text nodes are used instead of HTML interpolation, and sensitive keys such as tokens, secrets, passwords, cookies, authorization headers, and API keys are redacted before rendering. Documentation links accept only site-relative paths or HTTPS URLs.

## Accessibility contract

Each `(i)` trigger is a real `button` with `type="button"`, an accessible label, and `aria-expanded`, `aria-controls`, and `aria-describedby` relationships. Hover and focus expose the concise summary; activation with click, Enter, or Space pins the detailed dialog. Escape, the close button, and an outside pointer close it and restore focus to the trigger. Triggers remain enabled when their paired control is disabled, so unavailable reasons are available to keyboard and touch users.
