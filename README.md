# `mmm` — Micro · Meso · Macro

An **Agent-First** code quality & **Modular Mirage** analyzer CLI written in Rust.

`mmm` measures software debt across three complementary layers — **Micro** (cognitive & cyclomatic load), **Meso** (AI procedural bloat & stubs), and **Macro** (cross-file *Modular Mirage*: normalized AST clones, Rails Zeitwerk & import dependency smells, Git temporal coupling) — and pairs them with a test-backed **Retention Gate** (`mmm verify`) so coding agents can refactor autonomously without breaking tests or gaming local metrics by scattering code across files.

- **Ruby (first-class)**: Powered by official **Ruby Prism** (`ruby-prism`) + [`cccc-rb`](https://github.com/moznion/cccc) (`cccc-core`) for 100% `cccc`-identical Cognitive & Cyclomatic Complexity, Ruby 4.0 syntax fidelity, and **Rails Zeitwerk constant-reference dependency graphs**.
- **Multi-language**: Also supports **TypeScript / TSX**, **JavaScript**, **Python**, and **Rust** via Tree-sitter.

---

## Why `mmm`?

Traditional complexity tools (like `cccc`) excel at single-function metrics, and traditional linters (like RuboCop / Biome) excel at local style and bug patterns. However, when AI coding agents generate or refactor code, a different failure mode emerges — **Modular Mirage**:

- Tests pass, and each individual file looks small and clean,
- Yet related logic is copy-pasted across files, stable core modules depend on volatile leaf modules (SDP violations), implicit circular dependencies creep in, and pairs of files constantly co-change in Git.

`mmm` detects all three layers in one fast parallel pass (< 1s on a 1,300-file Rails monolith) and speaks an **Agent-First CLI protocol** designed to eliminate shell Pipe Tax (`| tail`, `| sed`).

---

## Diagnostic Layers

### 1. Micro Layer — Human Cognitive Load & Reading Friction
- **Cognitive Complexity & McCabe Cyclomatic Complexity** (delegated to `cccc-rb` / `cccc-core` for Ruby, with Sonar logical-operator run folding)
- **Atoms of Confusion**: `nested-ternary`, `assignment-in-condition` (RuboCop-compatible: allows parenthesized Ruby `if (x = expr)`), `complex-boolean-condition`, `omitted-braces`, `ruby-precedence-logic` (`and`/`or` mixed with `=` or `&&`/`||`)
- **Reading Non-Linearity**: `deep-nesting`, `cryptic-identifier`

### 2. Meso Layer — AI Machine Signatures
- `long-method`, `too-many-branches`, `ai-slop-stub` (`todo!()`, `NotImplementedError` outside abstract `base.rb`, `throw new Error("not implemented")`, deferral comments)

### 3. Macro Layer — Modular Mirage & Temporal Coupling
- `cross-file-duplicate-ast`: Union-Find clustered normalized AST clone detection across files via exact Prefix-Filtered Jaccard shingle indexing (α-renames local variables while preserving method calls, constants, and Ruby symbols; supports `--boundary` to respect intentional domain boundaries)
- `dependency-cycle`: Circular dependencies of length $\ge 2$ via Tarjan's Strongly Connected Components ($O(V+E)$) across explicit imports **and Rails Zeitwerk constant references** (Rails layer-aware: excludes parent/child namespaces, downgrades same-layer model-only SCCs to `info`, keeps cross-layer SCCs at `error`)
- `unstable-dependency`: Stable Dependencies Principle (SDP) violations ($I = \frac{\text{fan-out}}{\text{fan-in} + \text{fan-out}}$)
- `scattered-functionality`: Single-consumer micro-fragment files
- `git-cochange-coupling` & `git-short-term-churn`: Git commit co-change hotspots (250-commit window, automatically excluding healthy `impl + spec` pairs)

---

## Agent-First CLI Features

- **JSON by default** (ANSI-free); switch to `--compact`, `--human`, `--format simple`, `--format jsonl`, or `--format sarif`
- **No Pipe Tax**: `--limit 20`, `--offset N`, `--lang`, `--file`, `--symbol`, `--layer`, and `-C <lines>` inline source context
- **Grounded Metrics Only (Zero Synthetic Scores/Grades)**: Reports exact finding counts (`by_layer`, `by_severity`, `by_rule`), order-statistic distributions (`sum`/`mean`/`median`/`p90`/`p95`/`max`) of McCabe Cyclomatic Complexity $V(G)$, Campbell/Sonar Cognitive Complexity, nesting depth, and effective lines, plus exact dependency-graph & clone-cluster counts (`internal_edges`, `dependency_cycles`, `cross_layer_cycles`, `sdp_violations`, `clone_clusters`, `cloned_functions`, `cochange_pairs`)
- **PR / Diff Scope**: `mmm check --diff HEAD~1` restricts findings to changed hunks and populates exact `summary.diff` counts while preserving full-repo cross-file context
- **HATEOAS `next_actions`**: Every JSON response includes contextual next commands with typed parameters
- **Retention Gate (`mmm verify --verify-cmd`)**: Executes your test suite, compares exact metric and finding count deltas against `.mmm/baseline.json`, and **rejects test failures, regressions, and local-for-macro Modular Mirage trade-offs**
- **Read-Only `check`**: `mmm check` never writes into the target repository
- **Parallel + Cached**: Rayon multi-threading (`-j`) + content-hash parse cache (`--cache`)
- **Project Config & Custom AST Rules**: Auto-discovers `mmm.toml` / `.mmm.toml` with `[thresholds]`, `[rules]` severity overrides (`off|info|warning|error|critical`), `isolated_boundaries`, and `ast-grep`-style `[[custom_rules]]` (`node_kind`, `inside`, `has`, `pattern`)
- **Inline Suppression**: `# mmm-ignore` / `# mmm-ignore: rule-id` / `// mmm-ignore-next-line: rule-id`
- **Single-Source Self-Description**: `mmm schema` and `mmm skill` stay guaranteed in sync with the binary

---

## Install

### Prebuilt binaries (GitHub Releases — no Rust or `libclang` required)

Download the archive for your platform (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) from [GitHub Releases](https://github.com/ohbarye/mmm/releases), extract `mmm`, and place it on your `PATH`.

Or via [`mise`](https://mise.jdx.dev/) (once a release tag is published):

```bash
mise use github:ohbarye/mmm
```

### From source via Cargo

Requires a Rust toolchain, C99 compiler, and `libclang` (for `ruby-prism`).

```bash
# Install latest main from GitHub
cargo install --locked --git https://github.com/ohbarye/mmm

# Or build locally
cargo build --release --locked
# binary at ./target/release/mmm
```

---

## Quick Start

```bash
# Check a Ruby/Rails repo (JSON default for agents; add --human for terminal reading)
mmm check /path/to/rails-app --lang ruby --top-cognitive 10 --human

# Respect intentional modular-monolith boundaries when checking cross-file clones
mmm check /path/to/rails-app --lang ruby \
  --boundary "app/**/billing/**" \
  --boundary "app/**/shipping/**" \
  --layer macro --human

# PR / diff-only scope with inline source context
mmm check . --diff HEAD~1 -C 2

# Autonomous AI refactoring loop with Retention Gate
mmm snapshot .
# ... edit code ...
mmm verify . --verify-cmd "bundle exec rspec"

# Generate up-to-date CLI schema and Agent SKILL.md
mmm schema
mmm skill
```

### Example `mmm.toml`

```toml
languages = ["ruby"]
exclude = ["tmp/**", "vendor/**"]
isolated_boundaries = ["app/**/billing/**", "app/**/shipping/**"]
cache = true

[thresholds]
max_cognitive = 15
max_cyclomatic = 12
max_nesting = 4
long_method_lines = 50
too_many_branches = 8

[rules]
cryptic-identifier = "off"

[[custom_rules]]
id = "ruby-inline-rescue-modifier"
languages = ["ruby"]
layer = "micro"
severity = "warning"
node_kind = "rescue_modifier"
inside = "method"
message = "Inline `rescue` modifier swallows StandardError silently."
fix_hint = "Use an explicit `begin ... rescue SpecificError => e ... end` block."
```

---

## License

MIT
