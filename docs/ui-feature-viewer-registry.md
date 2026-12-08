# UI Feature & Evidence Viewer Registry

## Contract

The registry API version is `1.0`. The browser module is a read-only projection of
backend declarations. It may consume the capability manifest, plugin UI metadata,
agent skill metadata, runtime profile state, and the check catalog, but it must not
copy scanner definitions, check descriptions, permission policy, or third-party
runtime code.

The Python `build_ui_capability_manifest` helper produces JSON-serializable
metadata with the registry version, source versions, plugin projections, evidence
types, agent skills, runtime profiles, workspace scopes, and supported modes.
Sensitive metadata is redacted before it leaves the projection boundary.
The monitor exposes this projection read-only at `/api/ui/feature-viewer-registry`
and its versioned equivalent.

## Evidence viewers

`EvidenceViewerRegistry` registers a renderer by evidence type. Built-in viewers
cover `http`, `json`, `dom`, `screenshot`, and `timeline`; applications may add
custom types. Renderers return DOM nodes and must use `textContent` or other DOM
APIs. Raw HTML insertion and execution of third-party JavaScript are not part of
the contract.

Unknown types, malformed values, renderer failures, and incomplete or legacy
manifests render a structured fallback card. Fallbacks preserve the type and
availability state while redacting fields such as authorization, cookies, tokens,
secrets, passwords, credentials, and API keys.

## Screen consumption

The manifest lists the screen viewers in `viewers` (`evidence`, `traffic`). The
Findings, Crawl, and Traffic screens of `/app` load the manifest once per page
(`loadViewerManifest`; a failed load is not cached and is retried on the next
mount) and ask `resolveViewer(state, viewerId, kind)` which viewer to use:

- Findings: the evidence block keeps the existing kind selection
  (`EvidenceViewerRegistry.evidenceKind` or an explicitly registered custom viewer)
  and renders it with the dedicated viewer only when the manifest declares that
  evidence type. Otherwise it renders the generic viewer with a visible
  "専用表示なし（汎用表示）" note and the reason. The evidence text is kept.
- Crawl: each finding card in the node detail shows the resolved evidence viewer
  (`証跡表示: DOM` or the same "専用表示なし" text). The manifest loads in the
  background so the graph is not delayed.
- Traffic: the request/response cards are the `traffic` viewer registered on the
  shared `screenViewers` instance. If it cannot be used, the screen shows a
  generic card with only method, redacted URL, status, and sizes.

Screens never wait for the manifest before drawing their lists. Until it
arrives, evidence and traffic details show the generic viewer with the reason
`manifest_pending`; when it arrives, only that block is redrawn. A manifest that
does not answer within 5 seconds counts as `manifest_unavailable`.

Reasons are `manifest_pending`, `manifest_unavailable`, `viewer_unregistered`, and
`type_unregistered`. A missing manifest never makes a viewer look supported.

## Capability and workspace gating

Feature, action, and viewer controls are enabled only when the manifest declares
the capability and the selected mode and workspace scope permit it. Unsupported,
partial, blocked, and failed states remain distinct and show a human-readable
reason. A missing declaration is unsupported; it is never treated as success.

## Agent runtime display

The runtime projection uses `standard` when the profile is missing or unknown.
`minimal` and explicitly selected `experimental` profiles are preserved. The
projection displays role, work item, selected tools and skills, unavailable or
policy-denied reasons, goal-candidate state, and budget information. Agent
hypotheses are visually distinct from independently confirmed findings; a
hypothesis is never promoted by the viewer.

## Check catalog boundary

Check descriptions are resolved by `check_id`, catalog version, and locale. Static
description data is separate from dynamic runtime availability (`supported`,
`partial`, or `unsupported`). Unknown IDs show an unavailable description and do
not acquire runtime support implicitly. Empty check selection is rejected by
`validateSelectedChecks`; no default selection is silently applied.
