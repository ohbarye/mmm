# AGENTS.md

Instructions for AI coding agents working on **`mmm`** (`mmm-cli` — Micro · Meso · Macro code quality & Modular Mirage analyzer CLI).

## Project Overview

`mmm` is a single-binary Rust CLI designed for autonomous coding-agent improvement loops (`check` -> `snapshot` -> edit -> `verify`).

- **Ruby / Rails (deepest support today)**: 2-pass official **Ruby Prism** (`ruby-prism`) + **Rubydex** (`rubydex`) + [`cccc-rb`](https://github.com/moznion/cccc) (`cccc-core`) integration for 100% `cccc`-identical Cognitive/Cyclomatic complexity, Ruby 4.0 syntax fidelity, and lexically-resolved cross-file constant/inheritance/mixin dependency graphs (with pure namespace-shell filtering).
- **TypeScript / TSX / JavaScript / Python / Rust (basic today, expandable)**: Tree-sitter grammars normalized into a shared UAST, with room for deeper language-specific engines in the future.
- **3 Diagnostic Layers (15 core rules) + Orthogonal 4-Axis View (`State > Coupling > Complexity > Code`)**:
  - **Micro**: Cognitive & McCabe Cyclomatic complexity, `complex-boolean-condition` (plus exact nesting-depth distribution statistics).
  - **Meso**: Block-spanning `long-method` (excluding declarative data tables/heredocs), `too-many-branches`, AST-only `ai-slop-stub`, and Ruby Prism `mutable-instance-state` (post-construction `@ivar` writes & receiver mutations with cross-method flow).
  - **Macro (Modular Mirage & Shared/Cross-File State)**: Ruby Prism + Rubydex `shared-mutable-state` (Ractor-shareability grounded globals, class vars, class `@ivar`, `Thread.current[]=`, mutable constants, inherited `class_attribute` in-place mutation), `cross-file-mutable-state` (Concern/Host, Superclass/Subclass, and reopened-class implicit mutable `@ivar` coupling), cross-file Union-Find clustered AST clones (exact Prefix-Filtered Jaccard, boundary-aware), Tarjan SCC file & condensed package cycles, Stable Dependencies Principle (`unstable-dependency` + package $C_a, C_e, I$), and non-merge rename-tracked Git co-change (Jaccard + Lift) & Churn × Complexity hotspots.

## Development Commands

Requires Rust (`>= 1.99.1`, 2024 edition), a C99 compiler, and `libclang` (for `ruby-prism`).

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
- `src/ruby_prism_adapter.rs` — 2-pass Ruby engine: Pass 1 calls `cccc_rb::analyze_source` for exact complexity & syntax errors; Pass 2 walks `ruby_prism::parse` via `Visit` to build `UFile`, extract comments/`# mmm-ignore` suppressions, and collect explicit `require`/`require_relative` imports and per-file state facts.
- `src/rubydex_adapter.rs` — Cross-file Ruby static resolver powered by `rubydex`: builds local graphs in parallel from in-memory sources, resolves lexical & ancestor constant references, superclass inheritance, and mixins, and filters pure `class`/`module` namespace shells via `lexical_nesting_id()`.
- `src/uast.rs` — Tree-sitter multi-language UAST mapper (TS/TSX/JS/Python/Rust), α-renamed normalized clone token fingerprinting (preserves call names, constants, and Ruby symbols), and `mmm-ignore` parser.
- `src/analyzers/micro.rs` — Micro layer detectors (`cognitive-complexity`, `cyclomatic-complexity`, `complex-boolean-condition`; uses `cccc-rb` scores for Ruby) + exact nesting depth metric collection.
- `src/analyzers/meso.rs` — Meso layer detectors (`long-method`, `too-many-branches`, AST-only `ai-slop-stub`; respects idiomatic Ruby abstract `base.rb` `raise NotImplementedError`).
- `src/analyzers/state.rs` — Ruby Prism static state collector (`FileStateFacts`) & analyzer (`mutable-instance-state`, `shared-mutable-state`, `state_metrics`, Rails `persistence_callback_registrations`).
- `src/analyzers/macro_layer.rs` — Macro layer: exact Prefix-Filtered Union-Find clone clustering, `--boundary` / `isolated_boundaries`, import & Zeitwerk dependency graph, iterative Tarjan SCC file & condensed architectural package graph, and Git co-change (Jaccard + Lift) / Churn × Complexity hotspots.
- `src/analyzers/mod.rs` — Rayon parallel walker, default test/spec/migration/Ridgepole-schema exclusion (`--include-tests`), cache integration, inline suppression & `[rules]` severity overrides, grounded metric distribution & graph-metric aggregation.
- `src/config.rs` — Ancestor-walking `mmm.toml` / `.mmm.toml` discovery and schema (`MmmConfig`).
- `src/cache.rs` — Content-hash + config-hash incremental file cache (`.mmm/cache.json`).
- `src/git.rs` — `git diff` hunk parser (`--diff`) and non-merge rename-tracked `git log` co-change/churn scanner (500 commits).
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
   - `mmm verify` acts as an observer + asymmetric guardrail (DB/persistent state is intentionally out of scope): it must reject failing `--verify-cmd` tests, syntax/correctness errors, corrupt baseline JSON (exit 1), config/suppression tampering (`config_hash` mismatch or `suppressed_findings` increase), and lower-axis-only / Modular Mirage regressions, while allowing genuine higher-axis `State > Coupling > Complexity > Code` trade-offs (with explicit disclosure and cycle/complexity guardrails)—never opaque heuristic scores or grades.
6. **Grounded Evidence & Real-World Rails Signal-to-Noise**:
   - Default to metrics and algorithms grounded in software engineering theory, graph theory, or exact statistics; adopt original rules only when empirically proven high-signal on real codebases (never invent arbitrary synthetic scores or letter grades).
   - Respect Ruby/Rails idioms: `base.rb` / `*_base.rb` / cross-file inherited `raise NotImplementedError` is allowed, declarative lookup tables/heredocs are excluded from `long-method`, `impl + spec` Git co-change and Ridgepole `db/schemata/*.schema.rb` are ignored, and `--boundary` / `isolated_boundaries` suppresses intentional cross-boundary duplication.
7. **Verification Before Finishing**:
   - Always add/update integration tests in `tests/integration.rs` for new rules or CLI behavior and verify `cargo test` passes with zero warnings.
