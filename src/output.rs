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

#[derive(Debug, Default)]
pub struct CheckActionFilters<'a> {
    pub diff_base: Option<&'a str>,
    pub axis: Option<&'a str>,
    pub layer: Option<&'a str>,
    pub file: Option<&'a str>,
    pub symbol: Option<&'a str>,
}

fn build_pagination_action(
    target: &str,
    pagination: &Pagination,
    filters: &CheckActionFilters<'_>,
) -> NextAction {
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
    let mut flags = String::new();
    if let Some(b) = filters.diff_base {
        if b.is_empty() {
            flags.push_str(" --diff");
        } else {
            flags.push_str(&format!(" --diff {b}"));
        }
    }
    if let Some(a) = filters.axis {
        flags.push_str(&format!(" --axis {a}"));
    }
    if let Some(l) = filters.layer {
        flags.push_str(&format!(" --layer {l}"));
    }
    if let Some(f) = filters.file {
        flags.push_str(&format!(" --file {f}"));
    }
    if let Some(s) = filters.symbol {
        flags.push_str(&format!(" --symbol {s}"));
    }
    NextAction {
        id: "fetch_next_page".into(),
        command: format!(
            "mmm check {target}{flags} --offset {next_offset} --limit {}",
            pagination.limit
        ),
        reason: format!(
            "Showing {}/{} findings; fetch the next page without shell piping.",
            pagination.returned, pagination.total
        ),
        params,
    }
}

fn build_inspect_hotspot_action(target: &str, top: &Finding) -> NextAction {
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
    NextAction {
        id: "inspect_top_hotspot".into(),
        command: format!(
            "mmm check {target} --file {}{sym_part} -C 3",
            top.location.file
        ),
        reason: format!(
            "Inspect top-ranked {} finding ({}) with inline source context.",
            top.layer.as_str(),
            top.rule_id
        ),
        params,
    }
}

fn build_axis_focus_action(target: &str, axis: &str, reason: &str) -> NextAction {
    let mut params = BTreeMap::new();
    params.insert(
        "axis".into(),
        ParamSpec {
            value: Some(json!(axis)),
            default: None,
            r#enum: vec![
                "state".into(),
                "coupling".into(),
                "complexity".into(),
                "code".into(),
                "correctness".into(),
            ],
            description: "Filter findings to one optimization axis (State > Coupling > Complexity > Code)".into(),
        },
    );
    NextAction {
        id: format!("focus_{axis}_axis"),
        command: format!("mmm check {target} --axis {axis}"),
        reason: reason.into(),
        params,
    }
}

fn build_refactor_loop_actions(target: &str) -> [NextAction; 2] {
    let snapshot_action = NextAction {
        id: "save_baseline_before_refactor".into(),
        command: format!("mmm snapshot {target}"),
        reason: "Capture current metric distributions and finding counts in .mmm/baseline.json before editing so the retention gate can verify exact deltas.".into(),
        params: BTreeMap::new(),
    };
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
    let verify_action = NextAction {
        id: "verify_after_refactor".into(),
        command: format!("mmm verify {target} --verify-cmd \"<test-command>\""),
        reason: "Run tests and evaluate asymmetric State > Coupling > Complexity > Code deltas against baseline; allows higher-axis trade-offs while rejecting lower-axis-only regressions.".into(),
        params,
    };
    [snapshot_action, verify_action]
}

pub fn build_check_next_actions(
    target: &str,
    summary: &Summary,
    pagination: &Pagination,
    page_findings: &[Finding],
    filters: &CheckActionFilters<'_>,
) -> Vec<NextAction> {
    let mut actions = Vec::new();
    if pagination.has_more {
        actions.push(build_pagination_action(target, pagination, filters));
    }
    if let Some(top) = page_findings.first() {
        actions.push(build_inspect_hotspot_action(target, top));
    }
    if summary.by_axis.get("correctness").copied().unwrap_or(0) > 0 {
        actions.push(build_axis_focus_action(
            target,
            "correctness",
            "Address Correctness findings (parse errors / unfinished AST stubs) before structural refactoring.",
        ));
    } else if summary.by_axis.get("state").copied().unwrap_or(0) > 0 {
        actions.push(build_axis_focus_action(
            target,
            "state",
            "Address State findings first (State > Coupling > Complexity > Code): eliminate shared/cross-method mutable state before tuning lower axes.",
        ));
    } else if summary.by_axis.get("coupling").copied().unwrap_or(0) > 0 {
        actions.push(build_axis_focus_action(
            target,
            "coupling",
            "Address Coupling findings first (State > Coupling > Complexity > Code): break dependency cycles and SDP violations before optimizing Code.",
        ));
    }
    if summary.total_findings > 0 {
        actions.extend(build_refactor_loop_actions(target));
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

fn render_human_summary_header(out: &mut String, report: &CheckReport) {
    let s = &report.summary;
    out.push_str(&format!(
        "mmm v{} | target: {} | status: {}\n",
        report.version, report.target, s.status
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
        "  severity   => critical: {} | error: {} | warning: {} | info: {}\n",
        s.by_severity.get("critical").copied().unwrap_or(0),
        s.by_severity.get("error").copied().unwrap_or(0),
        s.by_severity.get("warning").copied().unwrap_or(0),
        s.by_severity.get("info").copied().unwrap_or(0),
    ));
    out.push_str(&format!(
        "  layers     => micro: {} | meso: {} | macro: {}\n",
        s.by_layer.get("micro").copied().unwrap_or(0),
        s.by_layer.get("meso").copied().unwrap_or(0),
        s.by_layer.get("macro").copied().unwrap_or(0),
    ));
    out.push_str(&format!(
        "  axes       => state: {} | coupling: {} | complexity: {} | code: {} | correctness: {}\n",
        s.by_axis.get("state").copied().unwrap_or(0),
        s.by_axis.get("coupling").copied().unwrap_or(0),
        s.by_axis.get("complexity").copied().unwrap_or(0),
        s.by_axis.get("code").copied().unwrap_or(0),
        s.by_axis.get("correctness").copied().unwrap_or(0),
    ));
}

fn render_human_metrics(out: &mut String, s: &Summary) {
    let fm = &s.function_metrics;
    out.push_str(&format!(
        "  cognitive  => sum={} mean={:.2} p50={} p90={} p95={} max={}\n",
        fm.cognitive_complexity.sum,
        fm.cognitive_complexity.mean,
        fm.cognitive_complexity.median,
        fm.cognitive_complexity.p90,
        fm.cognitive_complexity.p95,
        fm.cognitive_complexity.max,
    ));
    out.push_str(&format!(
        "  cyclomatic => sum={} mean={:.2} p50={} p90={} p95={} max={}\n",
        fm.cyclomatic_complexity.sum,
        fm.cyclomatic_complexity.mean,
        fm.cyclomatic_complexity.median,
        fm.cyclomatic_complexity.p90,
        fm.cyclomatic_complexity.p95,
        fm.cyclomatic_complexity.max,
    ));
    out.push_str(&format!(
        "  nesting    => p50={} p90={} p95={} max={} | lines => p50={} p90={} p95={} max={}\n",
        fm.nesting_depth.median,
        fm.nesting_depth.p90,
        fm.nesting_depth.p95,
        fm.nesting_depth.max,
        fm.effective_lines.median,
        fm.effective_lines.p90,
        fm.effective_lines.p95,
        fm.effective_lines.max,
    ));
    let gm = &s.graph_metrics;
    out.push_str(&format!(
        "  macro      => edges={} (fan_out p90={} max={}) cycles={} ({} files, cross_layer={}) pkg_cycles={} sdp={} clone_clusters={} ({} fns) cochange={} hotspots={}\n",
        gm.internal_edges,
        gm.p90_fan_out,
        gm.max_fan_out,
        gm.dependency_cycles,
        gm.dependency_cycle_files,
        gm.cross_layer_cycles,
        gm.package_cycles_count,
        gm.sdp_violations,
        gm.clone_clusters,
        gm.cloned_functions,
        gm.cochange_pairs,
        gm.churn_hotspots,
    ));
    if s.state_metrics.applicable {
        let st = &s.state_metrics;
        out.push_str(&format!(
            "  state      => shared={} class_ivar={} cross_file_ivar={} post_ctor_mut={} cross_method_fields={} (max/cls={} p90/cls={}) stateful_classes={} accumulators={} rails_callbacks={}\n",
            st.shared_write_sites,
            st.class_level_write_sites,
            st.cross_file_ivar_couplings,
            st.post_construction_mutation_sites,
            st.cross_method_flow_fields,
            st.max_cross_method_fields_per_class,
            st.p90_cross_method_fields_per_class,
            st.stateful_classes,
            st.accumulator_fields,
            st.rails.persistence_callback_registrations,
        ));
    }
    if let Some(diff) = &s.diff {
        out.push_str(&format!(
            "  diff       => findings_in_diff={} (error: {}, warning: {})\n",
            diff.findings_in_diff,
            diff.by_severity.get("error").copied().unwrap_or(0),
            diff.by_severity.get("warning").copied().unwrap_or(0),
        ));
    }
}

fn render_human_package_graph(out: &mut String, s: &Summary) {
    let gm = &s.graph_metrics;
    if !gm.packages.is_empty() {
        out.push_str("\nArchitectural Package Coupling (top by edge activity):\n");
        for p in gm.packages.iter().take(8) {
            out.push_str(&format!(
                "  - {:<24} files={:<4} Ca={:<4} Ce={:<4} I={:.2} (in={} out={})\n",
                p.package, p.files, p.ca, p.ce, p.instability, p.incoming_edges, p.outgoing_edges
            ));
        }
    }
    if gm.package_cycles.is_empty() {
        return;
    }
    out.push_str("\nPackage-Level Dependency Cycles (smallest reverse edges first):\n");
    for (idx, cyc) in gm.package_cycles.iter().enumerate() {
        out.push_str(&format!(
            "  SCC #{} ({} packages): {}\n",
            idx + 1,
            cyc.packages.len(),
            cyc.packages.join(", ")
        ));
        for e in cyc.edge_counts.iter().take(6) {
            let sample = e
                .sample_edges
                .first()
                .map(|s| format!(" e.g. {s}"))
                .unwrap_or_default();
            out.push_str(&format!("    {} -> {}: {} edge(s){}\n", e.from, e.to, e.edges, sample));
        }
        if cyc.edge_counts.len() > 6 {
            out.push_str(&format!(
                "    ... ({} more package edges)\n",
                cyc.edge_counts.len() - 6
            ));
        }
    }
}

fn render_human_top_functions(out: &mut String, report: &CheckReport) {
    if report.top_functions.is_empty() {
        return;
    }
    out.push_str("\nTop Complex Functions:\n");
    for m in &report.top_functions {
        out.push_str(&format!(
            "  - {}:{} ({}) [{}] cognitive={} cyclomatic={} nesting={} lines={}\n",
            m.file, m.start_line, m.name, m.language, m.cognitive, m.cyclomatic, m.max_nesting, m.effective_lines
        ));
    }
}

fn render_human_findings(out: &mut String, report: &CheckReport) {
    if report.findings.is_empty() {
        out.push_str("\nNo findings in the selected scope.\n");
        return;
    }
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
        for c in &f.context {
            let marker = if c.highlight { ">" } else { " " };
            out.push_str(&format!("    {} {:>4} | {}\n", marker, c.line, c.text));
        }
    }
}

pub fn render_check_human(report: &CheckReport) -> String {
    let mut out = String::new();
    render_human_summary_header(&mut out, report);
    render_human_metrics(&mut out, &report.summary);
    render_human_package_graph(&mut out, &report.summary);
    render_human_top_functions(&mut out, report);
    render_human_findings(&mut out, report);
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

fn render_verify_axes_delta_line(
    out: &mut String,
    axes: &crate::model::AxisDeltas,
    legacy_v3: bool,
) {
    let state_part = match &axes.state {
        Some(st) => format!(
            "shared:{:+} cls:{:+} mut:{:+} flow:{:+} max_cls:{:+}",
            st.shared_write_sites,
            st.class_level_write_sites,
            st.post_construction_mutation_sites,
            st.cross_method_flow_fields,
            st.max_cross_method_fields_per_class
        ),
        None => "n/a".into(),
    };
    let coupling_part = if legacy_v3 {
        format!(
            "cyc:{:+} pkg_cyc:{:+} sdp:{:+} edges:{:+} (legacy baseline: re-snapshot for v3)",
            axes.coupling.dependency_cycles,
            axes.coupling.package_cycles_count,
            axes.coupling.sdp_violations,
            axes.coupling.internal_edges
        )
    } else {
        format!(
            "cyc_files:{:+} xlayer_files:{:+} pkg_cyc:{:+} sdp:{:+} edges:{:+} fan_out:{:+}",
            axes.coupling.dependency_cycle_files,
            axes.coupling.cross_layer_cycle_files,
            axes.coupling.package_cycle_packages,
            axes.coupling.sdp_violations,
            axes.coupling.internal_edges,
            axes.coupling.max_fan_out
        )
    };
    out.push_str(&format!(
        "  axes     => state({state_part}) | coupling({coupling_part}) | complexity(cog:{:+} br:{:+}) | code(clones:{:+} lines:{:+})\n",
        axes.complexity.cognitive_sum,
        axes.complexity.cyclomatic_branch_sum,
        axes.code.clone_clusters,
        axes.code.effective_lines_sum,
    ));
}

pub fn render_verify_human(report: &VerifyReport) -> String {
    let mut out = String::new();
    let s = &report.current_summary;
    let rule_note = report
        .decision_rule
        .as_deref()
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    out.push_str(&format!(
        "mmm verify v{} | decision: {}{}\n",
        report.version, report.decision, rule_note
    ));
    out.push_str(&format!(
        "  test_gate: {} (exit {}, {} ms)\n",
        if report.test_gate.passed { "PASS" } else { "FAIL" },
        report.test_gate.exit_code,
        report.test_gate.duration_ms
    ));
    out.push_str(&format!(
        "  findings => total: {} | micro: {} | meso: {} | macro: {} | error+critical: {}\n",
        s.total_findings,
        s.by_layer.get("micro").copied().unwrap_or(0),
        s.by_layer.get("meso").copied().unwrap_or(0),
        s.by_layer.get("macro").copied().unwrap_or(0),
        s.by_severity.get("error").copied().unwrap_or(0)
            + s.by_severity.get("critical").copied().unwrap_or(0),
    ));
    out.push_str(&format!(
        "  metrics  => cognitive(sum={} max={}) | cyclomatic(sum={} max={}) | cycles={} | sdp={} | clones={}\n",
        s.function_metrics.cognitive_complexity.sum,
        s.function_metrics.cognitive_complexity.max,
        s.function_metrics.cyclomatic_complexity.sum,
        s.function_metrics.cyclomatic_complexity.max,
        s.graph_metrics.dependency_cycles,
        s.graph_metrics.sdp_violations,
        s.graph_metrics.clone_clusters,
    ));
    if let Some(d) = &report.delta {
        out.push_str(&format!(
            "  delta    => total: {:+} | micro: {:+} | meso: {:+} | macro: {:+} | error+critical: {:+} | cog_sum: {:+} | cyc_sum: {:+} | cycles: {:+} | clones: {:+}\n",
            d.total_findings,
            d.micro_findings,
            d.meso_findings,
            d.macro_findings,
            d.error_or_critical_findings,
            d.cognitive_sum,
            d.cyclomatic_sum,
            d.dependency_cycles,
            d.clone_clusters,
        ));
        if let Some(axes) = &d.axes {
            let legacy_v3 = report
                .baseline
                .as_ref()
                .is_some_and(|b| b.schema_version < 3);
            render_verify_axes_delta_line(&mut out, axes, legacy_v3);
        }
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

fn schema_check_args() -> serde_json::Value {
    json!([
        { "name": "path", "type": "path", "default": ".", "description": "Target directory or source file" },
        { "name": "--lang", "type": "list<string>", "description": "Restrict analysis to languages (comma-separated, e.g. ruby,ts)" },
        { "name": "--exclude-lang", "type": "list<string>", "description": "Exclude languages (comma-separated)" },
        { "name": "--exclude", "type": "repeatable<glob>", "description": "Exclude file paths matching glob (e.g. spec/**)" },
        { "name": "--include-tests", "type": "bool", "default": false, "description": "Include test/spec/migration/seed files (excluded by default)" },
        { "name": "--boundary", "type": "repeatable<glob>", "description": "Intentionally isolated domain boundary glob (e.g. app/**/billing/**)" },
        { "name": "--config", "type": "optional<path>", "description": "Explicit mmm.toml path (overrides auto-discovery)" },
        { "name": "--no-config", "type": "bool", "default": false, "description": "Ignore mmm.toml / .mmm.toml" },
        { "name": "--diff", "type": "optional<string>", "description": "Limit findings to git diff and populate summary.diff counts" },
        { "name": "--limit", "type": "usize", "default": 20, "description": "Maximum findings returned in one page" },
        { "name": "--offset", "type": "usize", "default": 0, "description": "Pagination offset" },
        { "name": "--file", "type": "optional<string>", "description": "Filter findings matching file path substring" },
        { "name": "--symbol", "type": "optional<string>", "description": "Filter findings matching function/symbol substring" },
        { "name": "--layer", "type": "enum", "enum": ["micro", "meso", "macro", "syntax"], "description": "Filter findings to one layer" },
        { "name": "--axis", "type": "enum", "enum": ["state", "coupling", "complexity", "code", "correctness"], "description": "Filter findings to one optimization axis (State > Coupling > Complexity > Code)" },
        { "name": "-C, --context", "type": "usize", "default": 0, "description": "Include N surrounding source code lines per finding" },
        { "name": "--format", "type": "enum", "default": "json", "enum": ["json", "jsonl", "sarif", "simple", "human"], "description": "Output format" },
        { "name": "--compact", "type": "bool", "default": false, "description": "Emit compact single-line JSON (lowest token usage)" },
        { "name": "--human", "type": "bool", "default": false, "description": "Shorthand for --format human" },
        { "name": "--fail-on", "type": "optional<enum>", "enum": ["info", "warning", "error", "critical"], "description": "Fail loudly (exit 2) if any finding in scope meets or exceeds this severity" },
        { "name": "--max-cognitive", "type": "optional<usize>", "description": "Cognitive complexity threshold & exit gate (cccc-style)" },
        { "name": "--max-cyclomatic", "type": "optional<usize>", "description": "Cyclomatic complexity threshold & exit gate (cccc-style)" },
        { "name": "--top-cognitive", "type": "optional<usize>", "description": "Include top-N most cognitively complex functions across files" },
        { "name": "--top-cyclomatic", "type": "optional<usize>", "description": "Include top-N most cyclomatically complex functions across files" },
        { "name": "--cache", "type": "bool", "default": false, "description": "Enable content-hash parse cache (.mmm/cache.json)" },
        { "name": "--no-cache", "type": "bool", "default": false, "description": "Disable cache even if enabled in mmm.toml" },
        { "name": "-j, --jobs", "type": "optional<usize>", "description": "Parallel Rayon worker threads (default: logical CPUs)" },
        { "name": "--no-git", "type": "bool", "default": false, "description": "Disable Git co-change and churn analysis" }
    ])
}

fn schema_commands() -> serde_json::Value {
    json!([
        {
            "name": "check",
            "summary": "Analyze a repository or file across Micro (cognitive/cyclomatic/boolean complexity), Meso (block-spanning bloat/branches/AST stubs), and Macro (Modular Mirage clones, dependency/package cycles, SDP, Git coupling/hotspots).",
            "args": schema_check_args()
        },
        {
            "name": "snapshot",
            "summary": "Save a baseline metric & finding snapshot (.mmm/baseline.json) before starting an autonomous refactoring loop.",
            "args": [
                { "name": "path", "type": "path", "default": ".", "description": "Target directory" },
                { "name": "--out", "type": "path", "default": ".mmm/baseline.json", "description": "Output baseline JSON path" }
            ]
        },
        {
            "name": "verify",
            "summary": "Retention gate: execute --verify-cmd tests and compare exact metric/count deltas against baseline; rejects test failures and local-for-macro regressions.",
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
    ])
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
            "Default to grounded SE & mathematical metrics (McCabe Cyclomatic V(G), Campbell/Sonar Cognitive Complexity, Tarjan SCC file & condensed package cycle detection, Robert C. Martin Ca/Ce/I SDP metrics, exact Prefix-Filtered Jaccard AST similarity, Ruby Prism/Ractor static state & post-construction mutation analysis, non-merge rename-tracked Git Jaccard+Lift co-change & Churn x Complexity hotspots, exact counts and order-statistic distributions) plus empirically proven domain rules — never arbitrary synthetic scores or grades",
            "Currently deepest on Ruby/Rails (official Ruby Prism + Rubydex static constant/inheritance resolver + cccc-rb + static state observation), with basic Tree-sitter support for TypeScript/TSX, JavaScript, Python, and Rust and room for deeper multi-language engines in the future",
            "JSON-by-default (ANSI-free structured output; --compact, --human, --format simple|jsonl|sarif)",
            "Context-window protection (--limit 20, --offset pagination, -C source context)",
            "HATEOAS next_actions with typed params on every response",
            "Fail-loudly tail summary with full log path",
            "Parallel Rayon parsing, content-hash --cache, mmm.toml auto-discovery, inline suppressions (mmm-ignore), and per-rule severity overrides",
            "Retention gate (mmm verify --verify-cmd) enforcing test passage, config/suppression integrity, and bounded State > Coupling > Complexity > Code dominance against baseline",
            "Single-source schema and Agent SKILL.md generation"
        ],
        "supported_languages": langs,
        "config_files": ["mmm.toml", ".mmm.toml"],
        "inline_suppression": [
            "# mmm-ignore",
            "# mmm-ignore: rule-id-1, rule-id-2",
            "// mmm-ignore-next-line: rule-id"
        ],
        "commands": schema_commands(),
        "rules": rule_catalog()
    })
}

pub fn generate_skill_markdown() -> String {
    let mut rules_table = String::new();
    for r in rule_catalog() {
        rules_table.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` | {} |\n",
            r.id, r.layer, r.axis, r.default_severity, r.title
        ));
    }

    format!(
        r#"---
name: mmm-cli
description: Use the `mmm` CLI to detect and autonomously refactor Modular Mirage (cross-file structural debt), AI Machine Signatures, and human cognitive/cyclomatic load (Ruby, TS/JS, Python, Rust) with a test-backed retention gate.
---

# `mmm` CLI Agent Workflow (Auto-Generated from v{TOOL_VERSION})

> Never pipe `mmm` through `tail`, `head`, or `sed`. Use `--limit`, `--offset`, `--lang`, `--file`, `--symbol`, `--layer`, `--axis`, `-C`, and `--compact` directly.

## Optimization Priority (`State > Coupling > Complexity > Code`)
Findings from `mmm check` are ordered by axis priority (`Correctness > State > Coupling > Complexity > Code`) before severity so higher-leverage structural issues always surface before cosmetic Code duplication or length.

- **Allowed higher-axis trade-offs** (`mmm verify` accepts with explicit trade-off disclosure):
  1. Reducing **State** (e.g., demoting `$global`/`@@cvar` to `@ivar`, eliminating cross-file Concern/Inheritance/Reopened `@ivar` coupling, splitting a multi-field class, or isolating state into a dedicated collaborator) may increase acyclic Coupling or Code (no new circular dependencies, Complexity stays within thresholds).
  2. Reducing **Coupling** (breaking cycles, shrinking SCC participant files, fixing SDP, or cutting fan-out/edges) may increase Complexity within thresholds or Code.
  3. Reducing **Complexity** (e.g., un-abstracting a wrong abstraction) may increase Code **including duplication/clones** when State and Coupling do not regress.
  4. Reducing **Code** (deduplication / shortening) is accepted **only** when State, Coupling, and Complexity do not regress.
- **Explicit Scope Boundaries**:
  - Static State analysis covers in-memory Ruby state only; DB / ActiveRecord persistent state is intentionally out of scope.
  - Non-Ruby languages currently report `state_metrics.applicable = false` (only Coupling, Complexity, and Code are evaluated in `verify`).
  - Running `mmm verify` without a saved `.mmm/baseline.json` checks tests and syntax only (`decision_rule: "test_and_syntax_only"`).

## Supported Languages
- **Deepest support today**: `ruby` (`rb`) — official Ruby Prism + Rubydex static constant/inheritance graph + `cccc-rb` + static in-memory state observation.
- **Basic support today (Tree-sitter, expandable)**: `typescript` (`ts`), `tsx`, `javascript` (`js`/`es`), `python` (`py`), `rust` (`rs`).

## Standard Autonomous Improvement Loop

1. **Measure baseline (JSON by default, ordered by `State > Coupling > Complexity > Code`)**:
   ```bash
   mmm check . --lang ruby --cache --limit 20
   ```
   Focus on a single optimization axis:
   ```bash
   mmm check . --axis state
   ```
   For PR/change-only diff scoping and CI severity gating:
   ```bash
   mmm check . --diff HEAD~1 --fail-on error
   ```
   For cross-file complexity ranking (`cccc`-style; `summary.function_metrics` includes `sum`/`mean`/`median`/`p90`/`p95`/`max` rollups and `summary.graph_metrics` includes exact file/package cycle counts, cycle participant file counts, fan-out p90/max, condensed architectural package Ca/Ce/I coupling, SDP/clone counts, and Git co-change/hotspot counts):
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
   # mmm-ignore: complex-boolean-condition -- domain rule reads clearer inline
   ```
5. **Run the retention gate**:
   ```bash
   mmm verify . --verify-cmd "bundle exec rspec"
   ```
   - `decision: "ACCEPT"` with a baseline means tests pass, config/suppression/`--no-git` integrity held, zero new Correctness findings (`parse-error` / `ai-slop-stub`; non-Correctness severity overrides are evaluated through the 4-axis gate rather than bypassing it), and the asymmetric `State > Coupling > Complexity > Code` guardrail accepted the change (`pareto` or explicit `traded:*` rule).
   - `decision: "REJECT"` exits non-zero and prints a tail summary + targeted `--axis <axis>` next action(s) + full log path.

## Active Rules (Single Source of Truth)

| Rule ID | Layer | Axis | Severity | Description |
| :--- | :--- | :--- | :--- | :--- |
{rules_table}
"#
    )
}
