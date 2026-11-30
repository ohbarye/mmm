use crate::model::{
    rule_catalog, CheckReport, Finding, NextAction, Pagination, ParamSpec, Summary, VerifyReport,
};
use crate::uast::SourceLang;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TOOL_NAME: &str = "mmm";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn build_check_next_actions(
    target: &str,
    summary: &Summary,
    pagination: &Pagination,
    page_findings: &[Finding],
    diff_base: Option<&str>,
) -> Vec<NextAction> {
    let mut actions = Vec::new();

    if pagination.has_more {
        let next_offset = pagination.offset + pagination.returned;
        let mut params = BTreeMap::new();
        params.insert(
            "offset".into(),
            ParamSpec {
                value: Some(json!(next_offset)),
                default: Some(json!(0)),
                r#enum: vec![],
                description: "Next page offset for remaining findings".into(),
            },
        );
        params.insert(
            "limit".into(),
            ParamSpec {
                value: Some(json!(pagination.limit)),
                default: Some(json!(20)),
                r#enum: vec![],
                description: "Max findings per page".into(),
            },
        );
        let diff_flag = diff_base
            .map(|b| if b.is_empty() { " --diff".to_string() } else { format!(" --diff {b}") })
            .unwrap_or_default();
        actions.push(NextAction {
            id: "fetch_next_page".into(),
            command: format!(
                "mmm check {target}{diff_flag} --offset {next_offset} --limit {}",
                pagination.limit
            ),
            reason: format!(
                "Showing {}/{} findings; fetch the next page without shell piping.",
                pagination.returned, pagination.total
            ),
            params,
        });
    }

    if let Some(top) = page_findings.first() {
        let mut params = BTreeMap::new();
        params.insert(
            "file".into(),
            ParamSpec {
                value: Some(json!(top.location.file)),
                default: None,
                r#enum: vec![],
                description: "File path to inspect".into(),
            },
        );
        params.insert(
            "context".into(),
            ParamSpec {
                value: Some(json!(3)),
                default: Some(json!(0)),
                r#enum: vec![],
                description: "Surrounding lines of source code to embed".into(),
            },
        );
        let sym_part = top
            .location
            .symbol
            .as_deref()
            .map(|s| format!(" --symbol {s}"))
            .unwrap_or_default();
        actions.push(NextAction {
            id: "inspect_top_hotspot".into(),
            command: format!(
                "mmm check {target} --file {}{sym_part} -C 3",
                top.location.file
            ),
            reason: format!(
                "Inspect highest-impact {} finding ({}) with inline source context.",
                top.layer.as_str(),
                top.rule_id
            ),
            params,
        });
    }

    if summary.by_layer.get("macro").copied().unwrap_or(0) > 0 {
        let mut params = BTreeMap::new();
        params.insert(
            "layer".into(),
            ParamSpec {
                value: Some(json!("macro")),
                default: None,
                r#enum: vec!["micro".into(), "meso".into(), "macro".into(), "syntax".into()],
                description: "Filter findings to one diagnostic layer".into(),
            },
        );
        actions.push(NextAction {
            id: "focus_modular_mirage".into(),
            command: format!("mmm check {target} --layer macro"),
            reason: "Address cross-file Modular Mirage debt first so local refactors do not scatter code further.".into(),
            params,
        });
    }

    if summary.total_findings > 0 {
        actions.push(NextAction {
            id: "save_baseline_before_refactor".into(),
            command: format!("mmm snapshot {target}"),
            reason: "Capture current scores in .mmm/baseline.json before editing so the retention gate can verify net improvement.".into(),
            params: BTreeMap::new(),
        });

        let mut params = BTreeMap::new();
        params.insert(
            "verify-cmd".into(),
            ParamSpec {
                value: None,
                default: None,
                r#enum: vec![],
                description: "Shell command that runs the project's test suite (must exit 0)".into(),
            },
        );
        actions.push(NextAction {
            id: "verify_after_refactor".into(),
            command: format!("mmm verify {target} --verify-cmd \"<test-command>\""),
            reason: "Run tests and re-score against baseline; rejects regressions or Modular Mirage score gaming.".into(),
            params,
        });
    }

    actions
}

pub fn render_check_json(report: &CheckReport, compact: bool) -> String {
    if compact {
        serde_json::to_string(report).unwrap_or_else(|_| "{}".into())
    } else {
        serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
    }
}

pub fn render_check_jsonl(report: &CheckReport) -> String {
    let mut lines = Vec::new();
    lines.push(
        json!({
            "event": "start",
            "tool": report.tool,
            "version": report.version,
            "target": report.target,
            "config_path": report.config_path,
            "diff_base": report.diff_base,
        })
        .to_string(),
    );
    for f in &report.findings {
        lines.push(
            json!({
                "event": "finding",
                "finding": f,
            })
            .to_string(),
        );
    }
    lines.push(
        json!({
            "event": "summary",
            "summary": report.summary,
            "pagination": report.pagination,
            "top_functions": report.top_functions,
            "next_actions": report.next_actions,
            "log_path": report.log_path,
        })
        .to_string(),
    );
    lines.join("\n")
}

/// cccc-style grep/editor-friendly single-line format: `path:line: [severity/layer] rule_id: message`
pub fn render_check_simple(report: &CheckReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        let sym = f
            .location
            .symbol
            .as_deref()
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "{}:{}: [{:?}/{}] {}{}: {}\n",
            f.location.file,
            f.location.start_line,
            f.severity,
            f.layer.as_str(),
            f.rule_id,
            sym,
            f.message
        ));
    }
    out
}

pub fn render_check_sarif(report: &CheckReport) -> String {
    let rules: Vec<serde_json::Value> = rule_catalog()
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.title,
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": format!("{} ({})", r.evidence, r.default_fix) },
                "properties": { "layer": r.layer }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} Fix: {}", f.message, f.fix_hint) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.location.file },
                        "region": {
                            "startLine": f.location.start_line,
                            "endLine": f.location.end_line
                        }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool,
                    "version": report.version,
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

pub fn render_check_human(report: &CheckReport) -> String {
    let mut out = String::new();
    let s = &report.summary;
    out.push_str(&format!(
        "mmm v{} | target: {} | grade: {} | overall_debt: {:.1}/100\n",
        report.version, report.target, s.grade, s.scores.overall_debt
    ));
    if let Some(cfg) = &report.config_path {
        out.push_str(&format!("  config: {cfg}\n"));
    }
    out.push_str(&format!(
        "  files: {} (cache_hits: {}) | functions: {} | parse_errors: {} | findings: {} (suppressed: {})\n",
        s.files_analyzed,
        s.cache_hits,
        s.functions_analyzed,
        s.parse_errors,
        s.total_findings,
        s.suppressed_findings
    ));
    out.push_str(&format!(
        "  complexity => cognitive(p50={} p90={} p95={} max={}) | cyclomatic(p50={} p90={} p95={} max={})\n",
        s.complexity.cognitive.median,
        s.complexity.cognitive.p90,
        s.complexity.cognitive.p95,
        s.complexity.cognitive.max,
        s.complexity.cyclomatic.median,
        s.complexity.cyclomatic.p90,
        s.complexity.cyclomatic.p95,
        s.complexity.cyclomatic.max,
    ));
    out.push_str(&format!(
        "  scores => micro(cognitive): {:.1} | meso(procedural): {:.1} | macro(mirage): {:.1}",
        s.scores.micro_cognitive_load, s.scores.meso_procedural_debt, s.scores.macro_modular_mirage
    ));
    if let Some(vt) = s.scores.verification_tax {
        out.push_str(&format!(" | verification_tax(diff): {:.1}", vt));
    }
    out.push('\n');

    if !report.top_functions.is_empty() {
        out.push_str("\nTop Complex Functions:\n");
        for m in &report.top_functions {
            out.push_str(&format!(
                "  - {}:{} ({}) [{}] cognitive={} cyclomatic={} nesting={} lines={}\n",
                m.file, m.start_line, m.name, m.language, m.cognitive, m.cyclomatic, m.max_nesting, m.effective_lines
            ));
        }
    }

    if report.findings.is_empty() {
        out.push_str("\nNo findings in the selected scope.\n");
    } else {
        out.push_str(&format!("\n{}\n", report.pagination.summary_hint));
        for f in &report.findings {
            let sym = f
                .location
                .symbol
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            out.push_str(&format!(
                "- [{:?}/{}] {} {}:{}..{}{}\n    {}\n    Fix: {}\n",
                f.severity,
                f.layer.as_str(),
                f.rule_id,
                f.location.file,
                f.location.start_line,
                f.location.end_line,
                sym,
                f.message,
                f.fix_hint
            ));
            if !f.context.is_empty() {
                for c in &f.context {
                    let marker = if c.highlight { ">" } else { " " };
                    out.push_str(&format!("    {} {:>4} | {}\n", marker, c.line, c.text));
                }
            }
        }
    }

    if !report.next_actions.is_empty() {
        out.push_str("\nNext actions:\n");
        for a in &report.next_actions {
            out.push_str(&format!("  * {}: {}\n      {}\n", a.id, a.command, a.reason));
        }
    }
    if let Some(lp) = &report.log_path {
        out.push_str(&format!("\nFull log: {lp}\n"));
    }
    out
}

pub fn render_verify_human(report: &VerifyReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "mmm verify v{} | decision: {}\n",
        report.version, report.decision
    ));
    out.push_str(&format!(
        "  test_gate: {} (exit {}, {} ms)\n",
        if report.test_gate.passed { "PASS" } else { "FAIL" },
        report.test_gate.exit_code,
        report.test_gate.duration_ms
    ));
    out.push_str(&format!(
        "  scores => overall: {:.1} | micro: {:.1} | meso: {:.1} | macro: {:.1}\n",
        report.current_scores.overall_debt,
        report.current_scores.micro_cognitive_load,
        report.current_scores.meso_procedural_debt,
        report.current_scores.macro_modular_mirage
    ));
    if let Some(d) = &report.delta {
        out.push_str(&format!(
            "  delta  => overall: {:+.1} | micro: {:+.1} | meso: {:+.1} | macro: {:+.1}\n",
            d.overall_debt, d.micro_cognitive_load, d.meso_procedural_debt, d.macro_modular_mirage
        ));
    }
    for r in &report.reasons {
        out.push_str(&format!("  - {r}\n"));
    }
    out.push_str(&format!("  tail_summary: {}\n", report.tail_summary));
    out
}

pub fn write_log_file(base_dir: &Path, prefix: &str, content: &str) -> Result<PathBuf, String> {
    let dir = base_dir.join(".mmm").join("logs");
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create log dir {}: {e}", dir.display()))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let path = dir.join(format!("{prefix}-{ts}.log"));
    fs::write(&path, content).map_err(|e| format!("failed to write log {}: {e}", path.display()))?;
    Ok(path)
}

pub fn generate_schema_json() -> serde_json::Value {
    let langs: Vec<serde_json::Value> = SourceLang::ALL
        .iter()
        .map(|l| {
            json!({
                "name": l.name(),
                "aliases": l.aliases()
            })
        })
        .collect();

    json!({
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "design_principles": [
            "JSON-by-default (ANSI-free structured output; --compact, --human, --format simple|jsonl|sarif)",
            "Context-window protection (--limit 20, --offset pagination, -C source context)",
            "HATEOAS next_actions with typed params on every response",
            "Fail-loudly tail summary with full log path",
            "cccc-inspired parallel Rayon parsing, content-hash --cache, mmm.toml auto-discovery, dual Cognitive+Cyclomatic complexity",
            "ast-grep-inspired inline suppressions (mmm-ignore), per-rule severity overrides, and declarative [[custom_rules]] with inside/has/pattern relational matchers",
            "Retention gate (mmm verify --verify-cmd) preventing test breakage and Modular Mirage score gaming",
            "Single-source schema and Agent SKILL.md generation"
        ],
        "supported_languages": langs,
        "config_files": ["mmm.toml", ".mmm.toml"],
        "inline_suppression": [
            "# mmm-ignore",
            "# mmm-ignore: rule-id-1, rule-id-2",
            "// mmm-ignore-next-line: rule-id"
        ],
        "commands": [
            {
                "name": "check",
                "summary": "Analyze a repository or file across Micro (cognitive/cyclomatic), Meso (AI procedural debt), Macro (Modular Mirage + Git coupling), and custom AST rules.",
                "args": [
                    { "name": "path", "type": "path", "default": ".", "description": "Target directory or source file" },
                    { "name": "--lang", "type": "list<string>", "description": "Restrict analysis to languages (comma-separated, e.g. ruby,ts)" },
                    { "name": "--exclude-lang", "type": "list<string>", "description": "Exclude languages (comma-separated)" },
                    { "name": "--exclude", "type": "repeatable<glob>", "description": "Exclude file paths matching glob (e.g. spec/**)" },
                    { "name": "--include-tests", "type": "bool", "default": false, "description": "Include test/spec/migration/seed files (excluded by default)" },
                    { "name": "--boundary", "type": "repeatable<glob>", "description": "Intentionally isolated domain boundary glob (e.g. app/**/billing/**)" },
                    { "name": "--config", "type": "optional<path>", "description": "Explicit mmm.toml path (overrides auto-discovery)" },
                    { "name": "--no-config", "type": "bool", "default": false, "description": "Ignore mmm.toml / .mmm.toml" },
                    { "name": "--diff", "type": "optional<string>", "description": "Limit findings to git diff and compute verification_tax" },
                    { "name": "--limit", "type": "usize", "default": 20, "description": "Maximum findings returned in one page" },
                    { "name": "--offset", "type": "usize", "default": 0, "description": "Pagination offset" },
                    { "name": "--file", "type": "optional<string>", "description": "Filter findings matching file path substring" },
                    { "name": "--symbol", "type": "optional<string>", "description": "Filter findings matching function/symbol substring" },
                    { "name": "--layer", "type": "enum", "enum": ["micro", "meso", "macro", "syntax"], "description": "Filter findings to one layer" },
                    { "name": "-C, --context", "type": "usize", "default": 0, "description": "Include N surrounding source code lines per finding" },
                    { "name": "--format", "type": "enum", "default": "json", "enum": ["json", "jsonl", "sarif", "simple", "human"], "description": "Output format" },
                    { "name": "--compact", "type": "bool", "default": false, "description": "Emit compact single-line JSON (lowest token usage)" },
                    { "name": "--human", "type": "bool", "default": false, "description": "Shorthand for --format human" },
                    { "name": "--max-score", "type": "optional<f64>", "description": "Fail loudly (exit 2) if overall_debt exceeds threshold" },
                    { "name": "--fail-on", "type": "optional<enum>", "enum": ["info", "warning", "error", "critical"], "description": "Fail loudly (exit 2) if any finding in scope meets or exceeds this severity" },
                    { "name": "--max-cognitive", "type": "optional<usize>", "description": "Cognitive complexity threshold & exit gate (cccc-style)" },
                    { "name": "--max-cyclomatic", "type": "optional<usize>", "description": "Cyclomatic complexity threshold & exit gate (cccc-style)" },
                    { "name": "--top-cognitive", "type": "optional<usize>", "description": "Include top-N most cognitively complex functions across files" },
                    { "name": "--top-cyclomatic", "type": "optional<usize>", "description": "Include top-N most cyclomatically complex functions across files" },
                    { "name": "--cache", "type": "bool", "default": false, "description": "Enable content-hash parse cache (.mmm/cache.json)" },
                    { "name": "--no-cache", "type": "bool", "default": false, "description": "Disable cache even if enabled in mmm.toml" },
                    { "name": "-j, --jobs", "type": "optional<usize>", "description": "Parallel Rayon worker threads (default: logical CPUs)" },
                    { "name": "--no-git", "type": "bool", "default": false, "description": "Disable Git co-change and churn analysis" }
                ]
            },
            {
                "name": "snapshot",
                "summary": "Save a baseline score snapshot (.mmm/baseline.json) before starting an autonomous refactoring loop.",
                "args": [
                    { "name": "path", "type": "path", "default": ".", "description": "Target directory" },
                    { "name": "--out", "type": "path", "default": ".mmm/baseline.json", "description": "Output baseline JSON path" }
                ]
            },
            {
                "name": "verify",
                "summary": "Retention gate: execute --verify-cmd tests and re-analyze against baseline; rejects test failures and Modular Mirage score gaming.",
                "args": [
                    { "name": "path", "type": "path", "default": ".", "description": "Target directory" },
                    { "name": "--verify-cmd", "type": "string", "required": true, "description": "Shell command to run test suite" },
                    { "name": "--baseline", "type": "path", "default": ".mmm/baseline.json", "description": "Baseline snapshot file" },
                    { "name": "--human", "type": "bool", "default": false, "description": "Human-readable output" }
                ]
            },
            {
                "name": "schema",
                "summary": "Emit complete self-describing CLI and rule schema as JSON.",
                "args": []
            },
            {
                "name": "skill",
                "summary": "Generate an up-to-date Agent SKILL.md directly from the CLI definition.",
                "args": []
            }
        ],
        "rules": rule_catalog()
    })
}

pub fn generate_skill_markdown() -> String {
    let mut rules_table = String::new();
    for r in rule_catalog() {
        rules_table.push_str(&format!(
            "| `{}` | `{}` | `{}` | {} |\n",
            r.id, r.layer, r.default_severity, r.title
        ));
    }

    format!(
        r#"---
name: mmm-cli
description: Use the `mmm` CLI to detect and autonomously refactor Modular Mirage (cross-file structural debt), AI Machine Signatures, and human cognitive/cyclomatic load (Ruby, TS/JS, Python, Rust) with a test-backed retention gate.
---

# `mmm` CLI Agent Workflow (Auto-Generated from v{TOOL_VERSION})

> Never pipe `mmm` through `tail`, `head`, or `sed`. Use `--limit`, `--offset`, `--lang`, `--file`, `--symbol`, `--layer`, `-C`, and `--compact` directly.

## Supported Languages
`ruby` (`rb`), `typescript` (`ts`), `tsx`, `javascript` (`js`/`es`), `python` (`py`), `rust` (`rs`).

## Standard Autonomous Improvement Loop

1. **Measure baseline (JSON by default, parallel + optional `--cache`)**:
   ```bash
   mmm check . --lang ruby --cache --limit 20
   ```
   For PR/change-only Verification Tax and CI severity gating:
   ```bash
   mmm check . --diff HEAD~1 --fail-on error
   ```
   For cross-file complexity ranking (`cccc`-style; `summary.complexity` also includes `median`/`p90`/`p95`/`max` rollups):
   ```bash
   mmm check . --top-cognitive 10
   ```
2. **Capture baseline snapshot before editing**:
   ```bash
   mmm snapshot .
   ```
3. **Inspect top hotspot with inline source context (no extra `sed`/`cat`)**:
   ```bash
   mmm check . --file <path> --symbol <method> -C 3
   ```
4. **Suppress genuine false positives explicitly (never globally hide debt)**:
   ```ruby
   # mmm-ignore: nested-ternary -- lookup table would be less clear here
   ```
5. **Run the retention gate**:
   ```bash
   mmm verify . --verify-cmd "bundle exec rspec"
   ```
   - `decision: "ACCEPT"` means tests pass and debt improved without Modular Mirage regression.
   - `decision: "REJECT"` exits non-zero and prints a tail summary + full log path.

## Active Rules (Single Source of Truth)

| Rule ID | Layer | Severity | Description |
| :--- | :--- | :--- | :--- |
{rules_table}
"#
    )
}
