# Plugin SDK contract

The Plugin SDK exposes typed, executable capabilities through one manifest and
one registry. A manifest identifies a capability, its compatibility version,
supported targets and transports, prerequisites, permissions, state-change
class, cost, schemas, evidence types, and display metadata. `plugin_id` values
are stable, lower-case identifiers; the SDK API version is `1.0`, and unknown
or newer versions are rejected rather than guessed.

Built-in scanners and deterministic grounding tools are registered through
thin adapters over their existing canonical modules. Adapters provide metadata
and an invocation boundary; they do not duplicate scanner implementations or
create a second tool registry. Skills remain non-executable, untrusted
playbooks selected by the Skill registry. Tools, scanners, oracles, and payload
strategies are typed executable capabilities and must be registered as
plugins.

Selection produces a minimal tool surface. Role, target, transport, service,
dependency, precondition, permission, and state-change filters return explicit
machine-readable exclusion reasons and compact input schemas. Runtime
invocation validates input types, re-checks permissions and scope, removes
credential and internal context, enforces cost and cancellation limits, and
isolates handler failures. Results retain distinct blocked, unsupported,
missing-prerequisite, timeout, cancellation, and error statuses; none is
reported as a no-finding result.

External entry-point discovery may be added later. It is intentionally deferred
until loading, version compatibility, provenance, and process isolation can be
specified without weakening the fail-closed boundary.
