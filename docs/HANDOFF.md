# Agent Handoff & Roadmap (`mmm`)

This document captures the current state, key design decisions, and prioritized next steps so future coding agents (or human contributors) can pick up development immediately without rediscovering context.

---

## 1. Current State (v0.1.0)

- **Core Architecture**: Single-binary Rust CLI (`mmm-cli` crate, `mmm` binary, `mmm` library).
  - **Ruby (first-class)**: 2-pass official **Ruby Prism** (`ruby-prism` 2.x) + [`cccc-rb`](https://github.com/moznion/cccc) (`cccc-core`) integration.
    - Pass 1 delegates Cognitive Complexity, McCabe Cyclomatic Complexity, and Ruby 4.0 syntax diagnostics to `cccc_rb::analyze_source` (100% parity with `cccc`).
    - Pass 2 walks `ruby_prism::parse` via `Visit` to build `mmm`'s UAST, extract comments / `# mmm-ignore` suppressions, compute normalized AST clone fingerprints, and build a **Rails Zeitwerk constant-reference dependency graph**.
  - **TS / TSX / JS / Python / Rust**: Tree-sitter grammars normalized into the same UAST.
- **Diagnostic Layers**:
  - **Micro**: Cognitive & Cyclomatic complexity, Atoms of Confusion (`nested-ternary`, `assignment-in-condition` with RuboCop-style parenthesized Ruby allowance, `complex-boolean-condition`, `omitted-braces`, `ruby-precedence-logic`), `deep-nesting`, `cryptic-identifier`.
  - **Meso**: `long-method`, `too-many-branches`, `ai-slop-stub` (respects idiomatic Ruby `base.rb` / `*_base.rb` `raise NotImplementedError`).
  - **Macro (Modular Mirage)**: Union-Find clustered `cross-file-duplicate-ast` (local variables α-renamed, call/constant/symbol tokens preserved, `--boundary` / `isolated_boundaries` respected), `dependency-cycle`, `unstable-dependency` (SDP $I = \frac{C_e}{C_a + C_e}$), `scattered-functionality`, and `git-cochange-coupling` / `git-short-term-churn` (250-commit window, automatically ignoring `impl + spec` pairs).
- **Agent-First CLI & Tooling**:
  - JSON default (`--compact`, `--human`, `--format simple|jsonl|sarif`), `--limit`/`--offset`, `-C <lines>`, `--diff [BASE]` (`verification_tax`), HATEOAS `next_actions`, `mmm schema`, `mmm skill`.
  - Read-only `mmm check` (never creates `.mmm/` inside target repos).
  - `mmm snapshot` + `mmm verify --verify-cmd` retention gate (rejects both failing tests and Modular Mirage score gaming).
  - Rayon parallelism (`-j`) + content-hash cache (`--cache`), auto-discovered `mmm.toml` / `.mmm.toml`, `ast-grep`-style `[[custom_rules]]`, `[rules]` severity overrides, inline `# mmm-ignore`.
- **CI / Release Automation**:
  - `.github/workflows/ci.yml`: Runs `cargo test --locked` and `cargo build --release --locked` on Ubuntu + macOS.
  - `.github/workflows/release.yml`: Tag push (`v*`) builds and publishes prebuilt archives (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) + `SHA256SUMS.txt` to GitHub Releases.
- **Test Status**: 9/9 integration tests passing in `tests/integration.rs` with zero compiler warnings.

---

## 2. Prioritized Next Steps (Backlog for Next Sessions)

### P1 — High-Impact Rails / Signal-to-Noise Improvements
1. **Rails Layer-Aware Cycle Weighting (`src/analyzers/macro_layer.rs`)**:
   - Currently all 2-node Zeitwerk `dependency-cycle` findings are `Severity::Error`.
   - In Rails, ActiveRecord `Model <-> Model` bidirectional associations (`has_many` / `belongs_to`) are often expected, whereas `Model <-> Job`, `Model <-> Mailer`, or cross-layer cycles are genuine architectural smells.
   - Proposal: classify files by Rails layer (`model`, `job`, `mailer`, `controller`, `form`, `component`, `service`, `lib`), downgrade same-layer `model <-> model` cycles to `Info` (or make configurable via `mmm.toml`), and keep cross-layer cycles at `Error`.
2. **ActiveRecord Model Awareness for `scattered-functionality` (`src/analyzers/macro_layer.rs`)**:
   - A small 30-line file inheriting from `ApplicationRecord` (with its own DB table) is not a scattered helper fragment. Skip `scattered-functionality` when the file defines an ActiveRecord/ORM model subclass.
3. **Percentile Complexity Rollup in `Summary` (`src/model.rs`, `src/analyzers/mod.rs`)**:
   - Surface `cccc-core`-style `median` / `p90` / `p95` / `max` for Cognitive & Cyclomatic complexity in `Summary` JSON so agents can track tail complexity across large repos.

### P2 — Multi-Language `cccc-*` Parity & Distribution
4. **Delegate Non-Ruby Complexity to `cccc-es` / `cccc-py` / `cccc-rs`**:
   - Mirror the Ruby `cccc-rb` Option 2 pattern for TS/JS (`cccc-es` / `oxc`), Python (`cccc-py`), and Rust (`cccc-rs` / `syn`) so every supported language shares `cccc-core`'s exact scoring.
5. **MCP Server Mode (`mmm mcp`)**:
   - Expose `check`, `snapshot`, `verify`, and `schema` over stdio MCP so MCP-native clients can invoke `mmm` without shell escaping.
6. **Distribution Polishing**:
   - Add `x86_64-apple-darwin` release target if Intel Mac support is needed.
   - Optionally publish `mmm-cli` to crates.io (`cargo publish`) once CLI flags/JSON schema stabilize (note: crates.io versions cannot be deleted after publishing, only yanked).
   - Optionally add a Homebrew Formula (`ohbarye/homebrew-tap`) or document `mise use github:ohbarye/mmm` after cutting `v0.1.0`.

### P3 — Hygiene
7. **Clippy Cleanup**:
   - Rust 2024 edition clippy suggests collapsing nested `if`/`if let` chains (`collapsible_if`). Once cleaned up, enable `cargo clippy --all-targets -- -D warnings` in `.github/workflows/ci.yml`.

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
