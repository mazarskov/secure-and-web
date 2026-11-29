# Repository atlas

The embedded source is a snapshot from checkpoint 3 development. The
[final report](../docs/FINAL-REPORT.md) describes the submission version.

Open **[index.html](index.html)** directly in a browser. No installation, application
server, internet connection, or build step is needed. Everything is embedded in
that one HTML file.

- **File map:** click a block for its purpose, dependencies, incoming connections,
  functions, and source. Use the view selector to include tests, documentation,
  tooling, or libraries. “Only neighbors” isolates the selected file’s connections.
- **Function map:** choose a file, then click a function to see its direct callers
  and callees. “Only neighbors” focuses on that function. Named application
  functions and important anonymous route/event handlers are included; small
  inline callbacks, test fixtures, and library internals remain in source.
- **Request walkthroughs:** follow a preset account through 67 stages across
  startup, registration, login, unlocking, saving/reading/editing/deleting an
  entry, and locking/logout. Each stage has **Transformation**, **On the wire**,
  and **Where it lives** views, plus a link to the responsible function/source.
- **Review notes:** inspect eight observations about cleanup candidates, archived
  material, possible simplification, and intentional architectural boundaries.

Search matches file paths and function names. Drag the background to pan, drag
blocks to rearrange, and scroll to zoom. Use **Fit** or `0` to fit the map, `+`/`−`
to zoom, `/` to search, and `Esc` to clear selection. **Reset layout** restores
the initial block positions.

Solid arrows represent imports/runtime dependencies; dashed blue arrows represent
HTTP requests; dotted purple arrows represent injected services and callbacks.
Arrows point from the caller/consumer toward the dependency. Function relationships
include callbacks registered by a function, not just immediate invocations.

This is a **hardcoded snapshot of the working tree on 9 November 2026**, including
uncommitted project changes present when it was created. The page does not scan
the repository or execute the embedded application source. The static JSON inside
`<script id="snapshot" type="application/json">` contains the descriptions,
relationships, function line numbers, and source snapshots; update it manually
when the app changes. The viewer’s CSS and JavaScript are in the same HTML file.

The walkthrough preset uses `test@test.test`, master password
`$trongP@ssword!23`, and a **University mail** entry with its own password,
`V@ultEntry!42`. The account is an educational example; the viewer does not
create it. Each journey describes its own starting state rather than changing
a live database as you navigate.

The real salt, Argon2id/HKDF authentication output, wrapped vault key, verifier,
entry ciphertexts, server envelopes, session hashes, HMAC tokens and revisions
were generated once and checked for cryptographic round trips. They are now
hardcoded. Expand a value to see its full content; previews shorten long strings.
CryptoKey objects are illustrated through properties, with raw key bytes omitted.
SQLite BLOBs appear as Base64 for readability; fictional example timestamps are
labeled. **Where it lives** distinguishes browser memory, HttpOnly cookies,
server memory, SQLite columns and the separate server storage key file. No
cryptographic computation or API request runs in the viewer.

Use **Previous/Next**, the stage list/dropdown, or the left/right arrow keys to
move through a journey. The full example credential and artifact provenance are
available in the expandable preset at the top of the walkthroughs.

The source tab works offline even if the page is copied elsewhere. “Open original
file” links use relative paths and work while the page remains in this folder.
Certificate/key bytes, generated databases, the private server storage key,
dependency internals, and the PDF’s binary contents are not embedded. Generated
database/key blocks describe their role without reading their contents.

Review notes are source-based observations, not proof that a function or file is
safe to remove. Package scripts, HTTP routes, injected callbacks, static serving,
and the test runner also provide entry points.
