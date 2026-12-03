# AGENTS.md

Instructions for AI coding agents working on **`mmm`** (`mmm-cli` — Micro · Meso · Macro code quality & Modular Mirage analyzer CLI).

## Project Overview

`mmm` is a single-binary Rust CLI designed for autonomous coding-agent improvement loops (`check` -> `snapshot` -> edit -> `verify`).

- **Ruby (first-class)**: 2-pass official **Ruby Prism** (`ruby-prism`) + [`cccc-rb`](https://github.com/moznion/cccc) (`cccc-core`) integration for 100% `cccc`-identical Cognitive/Cyclomatic complexity, Ruby 4.0 syntax fidelity, and Rails Zeitwerk constant-reference dependency graphs.
- **TypeScript / TSX / JavaScript / Python / Rust**: Tree-sitter grammars normalized into a shared UAST.
- **3 Diagnostic Layers**:
  - **Micro**: Cognitive & McCabe Cyclomatic complexity, Atoms of Confusion, nesting depth, cryptic identifiers.
  - **Meso**: AI Machine Signatures (`long-method`, `too-many-branches`, `ai-slop-stub`).
  - **Macro (Modular Mirage)**: Cross-file Union-Find clustered AST clones (boundary-aware), circular dependencies, Stable Dependencies Principle (`unstable-dependency`), `scattered-functionality`, and Git co-change/churn coupling.

## Development Commands

Requires Rust (2024 edition), a C99 compiler, and `libclang` (for `ruby-prism`).

```bash
# Run all unit & integration tests (must pass with zero compiler warnings)
cargo test --locked

# Build optimized release binary (./target/release/mmm)
cargo build --release --locked

# Quick smoke check against bundled sample apps
cargo run -- check examples/sample_ruby_app --no-git --human --top-cognitive 5
cargo run -- check examples/sample_ai_repo --no-git --human
```

See `docs/HANDOFF.md` for the prioritized roadmap, known Rails heuristics to refine next, and the release procedure (`.github/workflows/ci.yml` and `.github/workflows/release.yml`).

## Architecture Map

- `src/main.rs` — `clap` CLI definition (`check`, `snapshot`, `verify`, `schema`, `skill`), config/flag merging, retention gate (`verify`), exit codes (`0` clean/pass, `1` CLI/runtime error, `2` quality/test/parse gate failure).
- `src/ruby_prism_adapter.rs` — 2-pass Ruby engine: Pass 1 calls `cccc_rb::analyze_source` for exact complexity & syntax errors; Pass 2 walks `ruby_prism::parse` via `Visit` to build `UFile`, extract comments/`# mmm-ignore` suppressions, and collect Rails Zeitwerk constant references.
- `src/uast.rs` — Tree-sitter multi-language UAST mapper (TS/TSX/JS/Python/Rust), α-renamed normalized clone token fingerprinting (preserves call names, constants, and Ruby symbols), and `mmm-ignore` parser.
- `src/analyzers/micro.rs` — Micro layer detectors + complexity attribution (uses `cccc-rb` scores when present).
- `src/analyzers/meso.rs` — Meso layer detectors (respects idiomatic Ruby abstract `base.rb` `raise NotImplementedError`).
- `src/analyzers/macro_layer.rs` — Macro layer: Union-Find clone clustering, `--boundary` / `isolated_boundaries`, import & Zeitwerk dependency graph, Git co-change/churn (excludes `impl + spec` pairs).
- `src/analyzers/custom.rs` — `ast-grep`-style declarative relational custom rules (`[[custom_rules]]`: `node_kind`, `inside`, `has`, `pattern`).
- `src/analyzers/mod.rs` — Rayon parallel walker, default test/spec/migration exclusion (`--include-tests`), cache integration, inline suppression & `[rules]` severity overrides, grounded metric distribution & graph-metric aggregation.
- `src/config.rs` — Ancestor-walking `mmm.toml` / `.mmm.toml` discovery and schema (`MmmConfig`).
- `src/cache.rs` — Content-hash + config-hash incremental file cache (`.mmm/cache.json`).
- `src/git.rs` — `git diff` hunk parser (`--diff`) and `git log` co-change/churn scanner (250 commits).
- `src/model.rs` — Report DTOs and single-source `rule_catalog()`.
- `src/output.rs` — JSON (default / `--compact`), JSONL, SARIF 2.1.0, `simple`, `--human`, HATEOAS `next_actions`, `mmm schema`, and `mmm skill`.
- `tests/integration.rs` — End-to-end binary tests covering all layers, Ruby Prism/Zeitwerk, `--boundary`, `--diff`, `--cache`, `mmm.toml`, inline suppressions, and `verify` retention gate.

## Non-Negotiable Design Invariants

1. **Agent-First CLI Contract**:
   - Keep JSON as the default output with zero ANSI escape sequences.
   - Preserve `--limit`/`--offset` pagination, `-C` source context, HATEOAS `next_actions`, and fail-loudly stderr summaries (`MMM_FAIL:`, `MMM_ERROR:`, `MMM_VERIFY_*`).
   - Whenever adding/changing commands, flags, or rules, update `rule_catalog()` (`src/model.rs`) and `generate_schema_json()` / `generate_skill_markdown()` (`src/output.rs`) in the same change so `mmm schema` and `mmm skill` never drift.
2. **Read-Only `mmm check`**:
   - `mmm check` must NEVER create `.mmm/` or write files inside the target repository (write failure dumps to `std::env::temp_dir()`). Only `snapshot`, `verify`, and explicit `--cache` may write `.mmm/`.
3. **Ruby Parser & Complexity Parity**:
   - Keep Ruby parsed exclusively via `ruby-prism` + `cccc-rb` (do not re-introduce `tree-sitter-ruby` or diverge Ruby Cognitive/Cyclomatic scores from `cccc-rb`).
   - In Prism `Visit`, iterate chained `RescueNode::subsequent()` as flat siblings, never nested children.
4. **Syntax Error Guard**:
   - Files with parse errors must always fail loudly (exit 2) and must never be silently scored as zero-debt clean code or suppressed by `mmm-ignore`.
5. **Retention Gate Integrity**:
   - `mmm verify` must reject failing `--verify-cmd` tests, syntax errors, and Modular Mirage regressions (improving local Micro/Meso counts/complexity while increasing Macro structural findings) using exact metric/count deltas—never opaque heuristic scores or grades.
6. **Real-World Rails Signal-to-Noise**:
   - Respect Ruby/Rails idioms: parenthesized `if (x = expr)` is allowed, `base.rb` / `*_base.rb` `raise NotImplementedError` is allowed, `impl + spec` Git co-change is ignored, and `--boundary` / `isolated_boundaries` suppresses intentional cross-boundary duplication.
7. **Verification Before Finishing**:
   - Always add/update integration tests in `tests/integration.rs` for new rules or CLI behavior and verify `cargo test` passes with zero warnings.
