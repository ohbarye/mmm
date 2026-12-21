# `mmm` — Micro · Meso · Macro

[![CI](https://github.com/ohbarye/mmm/actions/workflows/ci.yml/badge.svg)](https://github.com/ohbarye/mmm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](Cargo.toml)

**Grounded code quality & Modular Mirage analyzer CLI for humans and autonomous coding agents.**

No arbitrary health scores. No opaque letter grades. No syntax-linter duplication.
`mmm` focuses on **14 high-signal rules** across three layers — **Micro**, **Meso**, and **Macro** — organized along the **State > Coupling > Complexity > Code** priority hierarchy and grounded by default in established software engineering metrics, graph algorithms, and exact statistics (with original detectors adopted only when empirically validated on real codebases), paired with a test-backed **Retention Gate** (`mmm verify`).

- **Ruby / Rails (deepest support today)**: 2-pass official **Ruby Prism** (`ruby-prism`) + **Rubydex** (`rubydex`) + [`cccc-rb`](https://github.com/moznion/cccc) (`cccc-core`) engine for 100% `cccc`-identical Cognitive & Cyclomatic complexity, Ruby 4.0 syntax fidelity, and **lexically-resolved cross-file constant & inheritance dependency graphs**.
- **TypeScript / TSX / JavaScript / Python / Rust (basic support today, expandable)**: Tree-sitter UAST support for complexity, branching, AST stubs, clones, and relative-import dependency graphs — designed so deeper language-specific engines (e.g. `cccc-*` parity and module alias resolution) can be added over time.

---

## Why `mmm`?

Style linters (RuboCop, Biome, Ruff) own local syntax and idiom rules — `mmm` intentionally leaves those to them. Single-function complexity tools (`cccc`) excel at per-function complexity.

Yet when humans or AI coding agents evolve a large codebase, a distinct structural failure mode emerges — **Modular Mirage**:

- Tests pass, linters are green, and every individual function looks small and clean,
- Yet identical logic is copy-pasted across files (even in tiny 9-line, `cognitive = 2` methods invisible to `cccc`),
- Deep Rails block chains (`find_each` -> `tagged` -> `with_lock` -> `after_commit`) split branches across anonymous `<block>` units so per-block complexity stays low while the enclosing method grows into an 80-line, 10-branch monolith,
- Stable core modules silently leak upward dependencies (`app/models -> app/forms`), creating circular dependencies across architectural layers, and
- Frequently modified files accumulate structural complexity without surfacing as top refactoring priorities.

| Capability | Style Linters (RuboCop / Biome) | Function Complexity (`cccc`) | `mmm` |
| :--- | :---: | :---: | :---: |
| Local style & syntax lint rules | **Yes** | — | Deliberately delegated to linters |
| Cognitive & McCabe Cyclomatic Complexity | Partial | **Yes** | **Yes** (100% `cccc-rb` parity for Ruby) |
| Complex multi-clause boolean conditions | Partial | — | **Yes** (`complex-boolean-condition`) |
| Block-spanning method bloat & branching | Partial | Split per `<block>` | **Yes** (declarative data tables excluded) |
| AST-only unimplemented stubs (`todo!()`, `NotImplementedError`) | — | — | **Yes** (`ai-slop-stub`, zero comment noise) |
| Post-construction, cross-file & process-shared mutable state (Ruby Prism + Rubydex) | Partial (`Style/GlobalVars`) | — | **Yes** (`mutable-instance-state`, `cross-file-mutable-state`, `shared-mutable-state`, inherited `class_attribute` mutation) |
| Cross-file $\alpha$-renamed AST clone clusters | — | — | **Yes** (exact Prefix-Filtered Jaccard) |
| File & condensed package dependency SCCs | — | — | **Yes** (imports + Rails Zeitwerk) |
| Package coupling & SDP violations ($C_a, C_e, I$) | — | — | **Yes** (with cut-candidate `sample_edges`) |
| Git co-change (Jaccard + Lift) & churn hotspots | — | — | **Yes** (`--no-merges`, `-M` rename-tracked) |
| Test + non-regression **Retention Gate** | — | — | **Yes** (`mmm verify`) |

---

## Mathematical & Software Engineering Foundations

By default, every metric and detector in `mmm` maps directly to an established mathematical or software-engineering formulation — original rules are adopted only when empirically proven high-signal on real repositories:

| Layer | Rule / Metric | Mathematical Definition / Algorithm | Basis |
| :--- | :--- | :--- | :--- |
| **Syntax** | `parse-error` | Parser error nodes fail loudly (exit 2, unsuppressible) | Never score broken code as clean |
| **Micro** | `cyclomatic-complexity` | $V(G) = E - N + 2P$ (delegated to `cccc-rb` for Ruby) | McCabe, *IEEE TSE* 1976 |
| **Micro** | `cognitive-complexity` | Nesting-weighted flow breaks with logical-operator run folding (`cccc-rb`) | Campbell / SonarSource, 2018 |
| **Micro** | `complex-boolean-condition` | Unparenthesized mixed `&&`/`\|\|` precedence or $\ge 3$ boolean operators | Gopstein et al., *ESEC/FSE* 2017 |
| **Micro** | Distribution Rollups | Exact nearest-rank order statistics: $\text{sum}, \text{mean}, p_{50}, p_{90}, p_{95}, \max$ (including nesting depth & effective lines) | Descriptive statistics |
| **Meso** | `long-method` | Effective non-comment lines $\ge 50$, excluding purely declarative data tables & heredocs | arXiv:2605.02741; empirical Rails tuning |
| **Meso** | `too-many-branches` | Total control-flow branches $\ge 8$ across method and nested blocks | arXiv:2605.02741; catches block-split Rails debt |
| **Meso** | `ai-slop-stub` | AST-only unimplemented stubs (`todo!()`, `unimplemented!()`, `raise NotImplementedError` outside abstract bases) | AntiSlop taxonomy (safety net for `verify`) |
| **Meso** | `mutable-instance-state` | Post-construction `@ivar` writes & receiver mutations (`<<`, `[]=`) with cross-method flow (excludes strict `\|\|=`/`defined?` memoization & integer accumulators) | Moseley & Marks (*Out of the Tar Pit*, 2006); Coblenz et al. (*ICSE* 2016) |
| **Macro** | `shared-mutable-state` | `$global`, `@@cvar`, class-level `@ivar`/`\|\|=`, `Thread.current[]=`, mutable constants & `class_attribute` defaults (`Mutex#synchronize` annotated as `info`) | Wulf & Shaw (1973); Ruby Ractor shareability criterion |
| **Macro** | `cross-file-duplicate-ast` | Exact $\alpha$-renamed hash buckets + Prefix-Filtered 4-shingle Jaccard $\ge 0.85$ + Union-Find clustering | Bayardo et al., *WWW* 2007 |
| **Macro** | `dependency-cycle` | Iterative Tarjan Strongly Connected Components ($\|C\| \ge 2$) in $O(\|V\| + \|E\|)$ | Tarjan, *SIAM J. Comput.* 1972 |
| **Macro** | `unstable-dependency` & Package Graph | $C_a$, $C_e$, and Instability $I = \frac{C_e}{C_a + C_e}$ on both file and condensed package graphs | Robert C. Martin, *ASD* 2002 |
| **Macro** | `git-cochange-coupling` | Symmetric Jaccard $\frac{c_{AB}}{c_A + c_B - c_{AB}} \ge 0.5$ and Lift $\frac{c_{AB} \cdot N}{c_A \cdot c_B} \ge 2.0$ over non-merge, rename-tracked history | Agrawal et al., *SIGMOD* 1993; Evolution Radar |
| **Macro** | `git-short-term-churn` | Exact intersection: $(\text{commits} \ge \max(5, p_{90})) \cap (\text{elevated Cognitive or Cyclomatic})$ | Nagappan & Ball, *ICSE* 2005; Tornhill |
| **Gate** | Retention Gate (`verify`) | Asymmetric `State > Coupling > Complexity > Code` guardrail (exact Pareto + allowed higher-axis trade-offs + anti-gaming integrity + `--verify-cmd`) | Observer + asymmetric guardrail (DB/persistent state explicitly out of scope) |

### Design Invariants

- **Zero synthetic scores or letter grades**: `mmm` never combines incompatible units into an opaque "overall debt" or `A`–`F` grade.
- **Axis-first, unit-safe ordering**: findings sort strictly by `(in_diff, axis [Correctness > State > Coupling > Complexity > Code], severity, layer, rule_id)` and only compare measured units within the same rule.
- **Explicit scope boundaries**: static State analysis covers in-memory Ruby state (`shared > class-level > instance` + per-field `writers`/`readers` and per-class max/p90); DB / ActiveRecord persistent state is intentionally out of scope, and non-Ruby languages explicitly report `state_metrics.applicable = false`.
- **Empirical discipline**: rules that fail real-world signal-to-noise validation (e.g. word-list identifier heuristics, comment substring matching, Zeitwerk-hostile micro-file flags, or style-linter duplicates) are deliberately excluded.
- **Read-only `check`**: `mmm check` never creates `.mmm/` or writes files inside the target repository.

---

## Built for Real-World Ruby & Rails

`mmm` is validated on multi-thousand-file production Rails monoliths (~1s end-to-end):

- **2-Pass Prism + `cccc-rb` Engine**: exact Ruby 4.0 syntax parsing via `ruby-prism` with 100% `cccc` complexity parity (flat chained `rescue` siblings, block/lambda scoping, compound `@ivar` assignment nodes).
- **Rubydex Cross-File Dependency & Inheritance Graph**: resolves lexical & ancestor constant references (including value constants like `Controller::SCOPE`), `include`/`extend`/`prepend`, and class inheritance statically without booting Rails, while filtering pure `class`/`module` namespace shells and preserving explicit `require`/`require_relative`.
- **Condensed Architectural Package View**: collapses thousands of file edges into architectural packages (`app/models`, `app/forms`, `app/jobs`, `packs/*`, or `--boundary` globs), reporting Martin $(C_a, C_e, I)$ and package-level Tarjan SCCs sorted by ascending edge count — immediately surfacing single-edge layer leaks with concrete `sample_edges` (`app/models/foo.rb -> app/forms/bar.rb`).
- **Rails Signal-to-Noise Safeguards**:
  - Idiomatic abstract bases (`base.rb`, concerns, and cross-file inherited bases) are allowed to `raise NotImplementedError`.
  - Purely declarative hash/array lookup tables and SQL heredocs with zero control flow are excluded from `long-method`.
  - Parent/child namespaces (`order.rb <-> order/validator.rb`), STI subclasses, and `include`d concerns are excluded from SDP/cycle noise; same-layer ActiveRecord model cycles are downgraded to `info` while upward cross-layer cycles (`model -> job/mailer/controller/form`) stay `error`.
  - Specs, migrations, seeds, and Ridgepole `db/schemata/*.schema.rb` are excluded by default (`--include-tests` to include).
  - `--boundary` / `isolated_boundaries` suppresses intentional cross-boundary duplication in modular monoliths.

---

## See It in Action

Running `mmm check examples/sample_ruby_app --no-git --human --limit 3`:

```text
mmm v0.4.0 | target: examples/sample_ruby_app | status: issues_found
  files: 6 (cache_hits: 0) | functions: 9 | parse_errors: 0 | findings: 8 (suppressed: 1)
  severity   => critical: 0 | error: 4 | warning: 4 | info: 0
  layers     => micro: 2 | meso: 4 | macro: 2
  cognitive  => sum=31 mean=3.44 p50=1 p90=11 p95=11 max=11
  cyclomatic => sum=37 mean=4.11 p50=2 p90=11 p95=11 max=11
  nesting    => p50=1 p90=4 p95=4 max=4 | lines => p50=5 p90=36 p95=36 max=36
  macro      => edges=7 cycles=1 (cross_layer=0) pkg_cycles=0 sdp=0 clone_clusters=1 (2 fns) cochange=0 hotspots=0

Architectural Package Coupling (top by edge activity):
  - .                        files=1    Ca=0    Ce=1    I=1.00 (in=0 out=1)
  - lib                      files=5    Ca=1    Ce=0    I=0.00 (in=1 out=0)

Showing 3 of 8 findings (offset 0); pass --offset 3 to retrieve the next page.
- [Error/macro] cross-file-duplicate-ast lib/billing_fallback.rb:8..30 (estimate_regional_tax)
    Modular Mirage (clone cluster of 2): 'estimate_regional_tax' (lib/billing_fallback.rb:8) and 'compute_tax_breakdown' (lib/invoice_service.rb:54) share 100% normalized AST structure across 2 files.
    Fix: Extract the duplicated logic shared across 2 files (starting with 'lib/billing_fallback.rb' and 'lib/invoice_service.rb') into a single canonical shared module/concern.
- [Error/macro] dependency-cycle lib/billing_fallback.rb:3..3
    Modular Mirage (2-module cycle): 'lib/billing_fallback.rb' and 'lib/receipt_formatter.rb' form a circular dependency.
    Fix: Break the cycle between 'lib/billing_fallback.rb' and 'lib/receipt_formatter.rb' by extracting shared types or merging artificially split files.
- [Error/micro] complex-boolean-condition lib/invoice_service.rb:16..16 (self.calculate_total)
    Complex boolean condition in 'self.calculate_total' (&&:2, ||:1, negations:2).
    Fix: Extract each logical clause into a positively-named boolean variable, constant, or predicate method.
```

---

## Autonomous Agent Workflow & Retention Gate

`mmm` is built as a closed-loop harness for coding agents:

```mermaid
flowchart LR
    A["1. mmm check"] --> B["2. mmm snapshot"]
    B --> C["3. Refactor Code"]
    C --> D["4. mmm verify --verify-cmd"]
    D -->|Tests pass & MetricDelta clean| E["ACCEPT"]
    D -->|Test fail, syntax error, or Modular Mirage regression| C
```

- **JSON by default** (zero ANSI escapes), with `--compact`, `--human`, `--format simple`, `--format jsonl`, and `--format sarif`.
- **Zero Pipe Tax**: built-in `--limit`, `--offset`, `--lang`, `--file`, `--symbol`, `--layer`, `--axis`, and `-C <lines>` inline source context — no `| head`, `| tail`, or `| sed`.
- **HATEOAS `next_actions`**: every JSON response includes contextual next commands with typed parameters (targeting `--axis state` / `--axis coupling` first, and the exact regressed `--axis` on `verify` rejection).
- **Asymmetric Retention Gate (`mmm verify`)**: runs your test suite, rejects test failures, syntax/correctness regressions, config/suppression tampering, and lower-axis-only regressions (e.g. DRYing code in a way that adds Coupling, Complexity, or State), while allowing genuine higher-axis improvements (`State ↓` with acyclic Coupling/Code shift, `Coupling ↓` with threshold-bounded Complexity/Code, `Complexity ↓` with Code/duplication increase) with explicit trade-off disclosure.
- **Self-Describing Single Source of Truth**: `mmm schema` and `mmm skill` emit the live CLI schema and Agent `SKILL.md` directly from the binary.

---

## Install

### Prebuilt binaries (GitHub Releases — no Rust or `libclang` required)

Download the archive for your platform (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) from [GitHub Releases](https://github.com/ohbarye/mmm/releases), extract `mmm`, and place it on your `PATH`.

Or via [`mise`](https://mise.jdx.dev/) (once a release tag is published):

```bash
mise use github:ohbarye/mmm
```

### From source via Cargo

Requires a Rust toolchain (`>= 1.99.1`, 2024 edition), a C99 compiler, and `libclang` (for `ruby-prism`).

```bash
# Install latest main from GitHub
cargo install --locked --git https://github.com/ohbarye/mmm

# Or build locally
cargo build --release --locked
# Binary at ./target/release/mmm
```

---

## Quick Start

```bash
# One-shot architectural & complexity audit of a Ruby/Rails repo
mmm check /path/to/rails-app --lang ruby --top-cognitive 10 --human

# Respect intentional modular-monolith boundaries for clones & package coupling
mmm check /path/to/rails-app --lang ruby \
  --boundary "app/**/billing/**" \
  --boundary "app/**/shipping/**" \
  --layer macro --human

# PR / diff-only scope with inline source context and CI severity gate
mmm check . --diff HEAD~1 --fail-on error -C 2

# Autonomous refactoring loop with test-backed Retention Gate
mmm snapshot .
# ... edit code ...
mmm verify . --verify-cmd "bundle exec rspec"

# Generate live CLI schema and Agent SKILL.md
mmm schema
mmm skill
```

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Analysis completed cleanly (or `mmm verify` returned `ACCEPT`) |
| `1` | CLI argument or runtime I/O error |
| `2` | Gate failure: syntax error, `--fail-on` / `--max-cognitive` / `--max-cyclomatic` threshold exceeded, or `mmm verify` returned `REJECT` |

### Inline Suppression & `mmm.toml`

Suppress genuine local exceptions inline (parse errors cannot be suppressed):

```ruby
# mmm-ignore: complex-boolean-condition -- domain rule reads clearer inline
```

Auto-discovered `mmm.toml` / `.mmm.toml` supports thresholds, per-rule severity overrides (`off|info|warning|error|critical`), `isolated_boundaries`, and parse caching:

```toml
languages = ["ruby"]
exclude = ["tmp/**", "vendor/**"]
isolated_boundaries = ["app/**/billing/**", "app/**/shipping/**"]
cache = true

[thresholds]
max_cognitive = 15
max_cyclomatic = 12
long_method_lines = 50
too_many_branches = 8

[rules]
complex-boolean-condition = "error"
```

---

## License

MIT
