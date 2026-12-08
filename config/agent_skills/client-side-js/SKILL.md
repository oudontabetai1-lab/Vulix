---
name: client-side-js
description: Client-side JavaScript source-to-sink review for DOM XSS and exposed routes.
version: "1"
schema_version: "1"
supported_roles: [agent, recon]
supported_checks: [dom_xss, js_static, xss]
suggested_tools: [analyze_js_dataflow, fingerprint_tech]
---
1. Collect inline and same-origin script sources from pages you visit.
2. Pass each source to analyze_js_dataflow and note source-to-sink flows (location, hash, postMessage into innerHTML, eval, document.write).
3. Drive the matching source in the browser (for example a URL fragment) with a harmless marker and observe whether it reaches the sink.
4. Record client-side routes and API endpoints found in scripts as pages to explore.
