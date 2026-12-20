# Browser session adapter

## Existing capabilities

| Capability | Reuse | Minimal change | New work |
|---|---|---|---|
| Scanner browser | `BrowserManager` owns a Playwright browser/context/page, scope guards, proxy, TLS settings, auth and cookie/storage handling. | Identity and operation metadata flow through NetworkCapture into its existing request logger. | Broader action protocol adapter wiring remains incremental. |
| Manual inspection | `ManualCrawlSession` owns a separate browser/context/page and records steps/flows. The monitor exposes start, stop, MFA and import routes. | New identity per start; its own observation pipeline and in-memory MFA state. | Share action adapter while preserving independent lifetime. |
| Evidence/traffic | Existing request logger and passive observation pipeline are authoritative; manual events already have `session_id`/`actor` envelope fields. | Keep network pair and manual event correlation on existing record paths. | Envelope normalization and compact audit summary retention of `action_id` are deferred until the passive-observation change is on this branch. UI timeline rendering can then consume it. |
| Scope | Runtime URL scope guards, manual origin checks and flow/runtime checks exist. | Keep scope owned by each session and fail closed on out-of-scope navigation/actions. | Common adapter must call existing checks, not duplicate policy. |
| Proxy/TLS | Existing scanner config and manual crawl proxy setup. | Carry settings in owning engine/context. | Cross-engine normalization is not part of this contract. |
| Auth/MFA | Scanner auth configuration and cookie/storage state; manual MFA state is in-memory. | Never copy credentials into session metadata or action logs. | Explicit, redacted auth-state handoff. |

## Ownership and boundaries

`BrowserSession` is metadata and correlation, not a browser context owner. Scanner sessions belong to one scan's `BrowserManager`; Inspection `ManualSession` belongs to the operator and must not depend on a Scan. Each start receives a fresh session ID, scope, identity and context. ScanEngine creates a scan-owned observation pipeline; MonitorServer gives ManualSession a separate pipeline with no scan audit logger. Scan stop/reset therefore cannot stop the manual pipeline. Each browser context and cookie jar is independently created. The operation contract exposes `scope_policy` and `permission_boundary` slots so adapters can enforce the existing `ScopePolicy`/`PermissionBoundary`; calls must fail closed when denied.

browser-use and the scanner cannot currently share one Live Context: browser-use owns its Playwright integration/context while `BrowserManager` creates and controls its own context and scanner-specific routes. Transfer should be staged: (1) export/import Playwright Storage State with secrets kept out of logs, (2) verify authentication state in the receiving isolated context, then (3) transfer an allowlisted Flow to replay. This does not preserve in-memory page state, service-worker state, open dialogs or all browser internals.

The session engine is the actual browser engine name (`chromium`, `firefox`, or `webkit`), and capabilities are populated from that engine. `require_capability` rejects an unknown engine or a missing capability. Chromium-only CDP interception/target attachment, screencast, and protocol-specific behavior are unsupported on other engines; adapters must report unsupported capability and must never silently substitute Chromium. Proxy and TLS semantics may also differ by engine and require explicit capability checks.

`session_id`, `actor`, and `action_id` are correlation metadata on existing observations. `action_id` is minted at operation start and copied onto each request at send time, so all exchanges caused by one navigation share it even if responses arrive later. Existing evidence/request logs remain the sole durable source; no duplicate timeline or event database is introduced. Secrets, cookie values, MFA values and credentials never enter identity fields or action targets; action targets are URL-redacted and capped at 256 characters.
