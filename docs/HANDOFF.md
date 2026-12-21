# Agent Handoff & Roadmap (`mmm`)

This document captures the current state, key design decisions, and prioritized next steps so future coding agents (or human contributors) can pick up development immediately without rediscovering context.

---

## 1. Current State (v0.4.0)

- **Core Architecture**: Single-binary Rust CLI (`mmm-cli` crate, `mmm` binary, `mmm` library; MSRV Rust `1.99.1`).
  - **Ruby (first-class)**: 2-pass official **Ruby Prism** (`ruby-prism` 2.x) + **Rubydex** (`rubydex` 0.4.4) + [`cccc-rb`](https://github.com/moznion/cccc) (`cccc-core`) integration.
    - Pass 1 delegates Cognitive Complexity, McCabe Cyclomatic Complexity, and Ruby 4.0 syntax diagnostics to `cccc_rb::analyze_source` (100% parity with `cccc`).
    - Pass 2 walks `ruby_prism::parse` via `Visit` to build `mmm`'s UAST, extract comments / `# mmm-ignore` suppressions, compute normalized AST clone fingerprints, and collect exact per-file Ruby state facts (`FileStateFacts` + `OwnerIvarProfile`).
    - Workspace Rubydex pass (`src/rubydex_adapter.rs`) builds local graphs in parallel from in-memory sources, resolves lexical & ancestor constant references, multi-level superclass & mixin chains (`Namespace::ancestors()`), and filters pure `class`/`module` namespace shells via `Definition::lexical_nesting_id()`.
  - **TS / TSX / JS / Python / Rust**: Tree-sitter grammars normalized into the same UAST.
- **3 Diagnostic Layers (15 core rules) + Orthogonal 4-Axis Model (`State > Coupling > Complexity > Code`)**:
  - **Micro**: Cognitive & Cyclomatic complexity (`cccc-rb` parity for Ruby), `complex-boolean-condition` (plus exact nesting depth distribution).
  - **Meso**: `long-method` (excludes declarative data tables/heredocs), `too-many-branches`, `ai-slop-stub` (AST-only, respects idiomatic Ruby abstract `base.rb` / multi-level inherited & transitive mixin `raise NotImplementedError`), and Ruby Prism `mutable-instance-state` (post-construction `@ivar` writes & receiver mutations with cross-method flow, memoization/accumulator/view-layer exemptions).
  - **Macro (Modular Mirage & Shared/Cross-File State)**: Ruby Prism + Rubydex `shared-mutable-state` (Ractor-shareability grounded `$global`, `@@cvar`, class `@ivar`, `Thread.current[]=`, `ENV[]=`, mutable constants, `cattr_*/mattr_*`, unfrozen `class_attribute` defaults, and inherited `class_attribute` in-place mutations; `Mutex#synchronize` downgraded to `info`), `cross-file-mutable-state` (Concern/Host, Superclass/Subclass, and reopened-class implicit mutable `@ivar` coupling), Union-Find clustered `cross-file-duplicate-ast` (exact Prefix-Filtered Jaccard, `--boundary` / `isolated_boundaries`), Tarjan SCC `dependency-cycle` (file & condensed package cycles), `unstable-dependency` (SDP $I = \frac{C_e}{C_a + C_e}$), and non-merge rename-tracked `git-cochange-coupling` (Jaccard + Lift) / `git-short-term-churn` (500-commit window).
- **Agent-First CLI & Tooling**:
  - JSON default (`--compact`, `--human`, `--format simple|jsonl|sarif`), `--limit`/`--offset`, `-C <lines>`, `--diff [BASE]` (`summary.diff`), `--fail-on <severity>` gate, grounded `summary.function_metrics` distributions (`sum`/`mean`/`median`/`p90`/`p95`/`max` + `cyclomatic_branch_sum`), `summary.graph_metrics`, `summary.state_metrics` (with `cross_file_ivar_couplings` and `rails.persistence_callback_registrations`), `summary.by_axis`, HATEOAS `next_actions`, `mmm schema`, `mmm skill`. Zero arbitrary synthetic scores or letter grades.
  - Read-only `mmm check` (never creates `.mmm/` inside target repos).
  - `mmm snapshot` (baseline schema v4) + `mmm verify --verify-cmd` asymmetric `State > Coupling > Complexity > Code` guardrail (intra-State visibility hierarchy `shared > class_level > cross_file_instance > single_file_instance` with conservation bounds; rejects Concern-splitting state gaming, lower-axis-only regressions, SCC-merge gaming via participating file/package counts, config/suppression tampering, and corrupt baseline JSON; DB/persistent state explicitly out of scope; graceful v1/v2/v3 baseline compatibility).
  - Rayon parallelism (`-j`) + content-hash cache (`--cache`, schema v10), auto-discovered `mmm.toml` / `.mmm.toml`, `[rules]` severity overrides, inline `# mmm-ignore`, `--axis` filtering, and `Correctness > State > Coupling > Complexity > Code` finding sort order.
- **CI / Release Automation**:
  - `.github/workflows/ci.yml`: Runs `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, and `cargo build --release --locked` on Ubuntu + macOS.
  - `.github/workflows/release.yml`: Tag push (`v*`) builds and publishes prebuilt archives (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) + `SHA256SUMS.txt` to GitHub Releases.
- **Test Status**: 22/22 integration tests passing in `tests/integration.rs` with zero compiler and clippy warnings.

---

## 2. Prioritized Next Steps (Backlog for Next Sessions)

### Completed (Rails & Ruby Signal-to-Noise Improvements)
- **Rails Layer-Aware Cycle Weighting & Parent/Child Namespace Exclusion** (`src/analyzers/macro_layer.rs`): Excludes Ruby parent/child namespace pairs (`foo.rb <-> foo/bar.rb`), downgrades same-layer `model <-> model` cycles to `Info`, and keeps cross-layer (`job <-> model`, etc.) cycles at `Error`.
- **ActiveRecord / ORM & Polymorphic Subclass Awareness for `scattered-functionality`** (`src/analyzers/macro_layer.rs`): Skips ORM/ActiveYaml/Rails framework models and polymorphic strategy/tool subclasses.
- **Rails Mixin / Namespace / STI Awareness for `unstable-dependency`** (`src/analyzers/macro_layer.rs`): Skips `include`/`extend`/`prepend` concern targets, parent/child namespaces, STI parent->subclass edges, and `config/` bootstrap files.
- **High-Precision Ruby `ai-slop-stub` Detection** (`src/analyzers/meso.rs`, `src/analyzers/mod.rs`): Uses exact identifier matching for `NotImplementedError`, ignores conditional/early-return defensive guards, and suppresses abstract base methods confirmed via local or cross-file inheritance/mixin analysis.
- **Scoped Condition Checks** (`src/ruby_prism_adapter.rs`, `src/analyzers/micro.rs`): Models Ruby `BlockNode`/`LambdaNode` as `UKind::Block` so assignments and boolean operators inside blocks do not leak into outer conditions; refines `complex-boolean-condition` to distinguish unparenthesized mixed precedence from explicitly grouped 2-op conditions.
- **Evidence-Grounded Evaluation Redesign** (`src/model.rs`, `src/analyzers/mod.rs`, `src/main.rs`, `src/output.rs`, `src/config.rs`, `src/cache.rs`): Removed all uncalibrated heuristic scores (`overall_debt`, `LayerScores`, `impact_score`, `verification_tax`, `--max-score`) and arbitrary grades (`GOLD`/`GOOD`/`MIRAGE_RISK`/`HIGH_DEBT`). Replaced with exact counts (`by_layer`, `by_severity`, `by_rule`, `diff`), order-statistic distributions (`summary.function_metrics`), exact graph/clone counts (`summary.graph_metrics`), and exact-delta `mmm verify` retention gating (`MetricDelta`).
- **Percentile Complexity Rollup & Severity Exit Gate** (`src/model.rs`, `src/analyzers/mod.rs`, `src/main.rs`, `src/output.rs`): Adds `summary.function_metrics` distributions (`sum`/`mean`/`median`/`p90`/`p95`/`max`) and `--fail-on <severity>` (`fail_on` in `mmm.toml`).
- **Tarjan SCC Cycle Detection & Cross-Layer Feedback Edges** (`src/analyzers/macro_layer.rs`): Upgraded `dependency-cycle` from 2-node pairs to iterative Tarjan's Strongly Connected Components ($O(V + E)$), detecting all cycles of length $\ge 2$ and attaching exact `cross_layer_edges` for cross-layer SCCs.
- **Declarative Data-Table Exclusion for `long-method`** (`src/ruby_prism_adapter.rs`, `src/uast.rs`, `src/analyzers/meso.rs`): Excludes zero-control-flow single-statement data maps/schemas and heredoc-dominated methods (using Prism heredoc `closing_loc()`) from `long-method` while preserving procedural long-method detection.
- **Exact Prefix-Filtered Shingle Inverted Index** (`src/analyzers/macro_layer.rs`): Replaced $O(N^2)$ clone pair comparison with $O(N)$ exact-hash buckets + Bayardo WWW 2007 prefix-filtered inverted indexing over sorted shingle slices (zero allocations per Jaccard check, 2.5x+ end-to-end speedup on large monoliths).
- **CI Clippy Gate** (`.github/workflows/ci.yml`): Enforces `cargo clippy --all-targets -- -D warnings` in CI.
- **Clippy Cleanup**: Zero warnings under `cargo clippy --all-targets -- -D warnings`.

### P1 — Multi-Language `cccc-*` Parity & Distribution
1. **Delegate Non-Ruby Complexity to `cccc-es` / `cccc-py` / `cccc-rs`**:
   - Mirror the Ruby `cccc-rb` Option 2 pattern for TS/JS (`cccc-es` / `oxc`), Python (`cccc-py`), and Rust (`cccc-rs` / `syn`) so every supported language shares `cccc-core`'s exact scoring.
2. **MCP Server Mode (`mmm mcp`)**:
   - Expose `check`, `snapshot`, `verify`, and `schema` over stdio MCP so MCP-native clients can invoke `mmm` without shell escaping.
3. **Distribution Polishing**:
   - Add `x86_64-apple-darwin` release target if Intel Mac support is needed.
   - Optionally publish `mmm-cli` to crates.io (`cargo publish`) once CLI flags/JSON schema stabilize (note: crates.io versions cannot be deleted after publishing, only yanked).
   - Optionally add a Homebrew Formula (`ohbarye/homebrew-tap`) or document `mise use github:ohbarye/mmm` after cutting `v0.1.0`.

---

## 3. Release Procedure

```bash
# 1. Verify tests pass cleanly
cargo test --locked

# 2. Bump version in Cargo.toml if needed, commit, then tag and push
git tag v0.1.0
git push origin v0.1.0
```

GitHub Actions (`release.yml`) will automatically build macOS/Linux binaries, compute `SHA256SUMS.txt`, and create the GitHub Release.
