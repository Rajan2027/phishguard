> Status: the incremental mutation handling described below is **not implemented** in `content.js` (it rescans all anchors on each debounced pass). Treat this file as a design target, not current behaviour. Tracked as roadmap item R-20.

# Performance and resource-use changes

This release keeps the existing initial full-page scan, then makes mutation-driven work incremental.

- `MutationObserver` records are folded into a `Set` of affected anchors and a page-signals dirty flag. It no longer retains an unbounded array of full mutation records while the 500 ms debounce is pending.
- Later scans re-analyse only anchors whose `href`, text, or containing subtree changed. They do not re-query every anchor in the document.
- Link host parsing is cached per anchor and invalidated when its `href` changes.
- Link lookups and domain-age requests are triggered only for changed anchors; existing page limits (300 hosts and 30 registrable domains) remain in place.
- The 300-host limit no longer marks hostnames beyond the submitted batch as already queried.
- Changes to `action`, password `type`, `formaction`, and `src` trigger page-signal re-evaluation, while an anchor-only `href` change does not unnecessarily re-run the page-level assessment.
- Removed anchors are pruned from the tracked anchor and risk-report sets.

## Verification status

Syntax checks and dependency-free detector/background tests were run. DOM integration and performance benchmarks require the project dependencies (`jsdom` and `fake-indexeddb`), which were not installed in the execution environment; those tests are included but are not claimed as passing. A Chrome/Playwright benchmark has not been run.
