<!--
Copyright (c) Meta Platforms, Inc. and affiliates.

This source code is licensed under the MIT license found in the
LICENSE file in the root directory of this source tree.
-->

# Components and origins

Meta Platforms, Inc. holds the copyright in the code written for this
study. The historical component records below retain their original attribution.
None of the listed third-party files are part of this compact reader. Their
upstream notices are not replaced.

## Previously included in the study package, not shipped here

### `g0/src/gh-aw-firewall/containers/squid/clienthello-eof.patch`

- Component: Squid HTTP proxy
- Relation: patch against upstream source
- Notice: Patch context lines are upstream Squid code (GPL-2.0-or-later).

### `g0/src/gh-aw-firewall/scripts/ci/compiler-agent-acceptance-v0.28.66.patch`

- Component: githubnext/gh-aw
- Relation: patch against upstream source
- Notice: Patch context lines are upstream gh-aw code.

### `e1/sdk/rustclient/Cargo.toml`

- Component: rmcp (Rust MCP SDK) dependency declaration
- Relation: dependency manifest
- Notice: Declares third-party crates; no third-party code vendored.

## Withheld pending a rights decision

These files are in the internal tree and are **not** in this
release. Each is third-party content that Meta did not author and
has no recorded decision to redistribute. Releasing them is an
owner decision, not a packaging one.

- `experiments/e2/gemini_sanitizer_extract.js`
  - Verbatim extract of Gemini CLI 0.68.0 bundle code (upstream copyright, not ours). No redistribution decision on record.

- `experiments/r13_ide/ide/toolchain/claude_desktop/x/usr/lib/claude-desktop/resources/gnome-search-provider/searchProvider.js`
  - File copied out of an installed Anthropic Claude Desktop build (third-party proprietary). No redistribution decision on record.

## Named but not vendored

The hosts, proxies, SDKs and registry packages the study measured are
named with a pinned version or commit in the pre-registrations and in
the paper. None of their source is vendored here.
