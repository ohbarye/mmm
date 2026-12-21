use clap::{Args, Parser, Subcommand, ValueEnum};
use mmm::analyzers::{compute_config_hash_hex, run_analysis, AnalysisOptions, AnalysisResult};
use mmm::config::{discover_and_load, MmmConfig};
use mmm::git::{collect_diff_scope, DiffScope};
use mmm::model::{
    rule_axis, rule_catalog_hash_hex, Axis, AxisDeltas, BaselineSnapshot, CheckReport,
    CodeAxisDelta, ComplexityAxisDelta, CouplingAxisDelta, Finding, Layer, MetricDelta, NextAction,
    Pagination, ParamSpec, Severity, StateAxisDelta, Summary, VerifyCommandResult, VerifyReport,
    BASELINE_SCHEMA_VERSION,
};
use mmm::output::{
    build_check_next_actions, generate_schema_json, generate_skill_markdown, render_check_human,
    render_check_json, render_check_jsonl, render_check_sarif, render_check_simple,
    render_verify_human, write_log_file, CheckActionFilters, TOOL_NAME, TOOL_VERSION,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Parser, Debug)]
#[command(
    name = "mmm",
    version,
    about = "Micro · Meso · Macro — Agent-First Code Quality & Modular Mirage Analyzer CLI (Ruby Prism + cccc-rb + Tree-sitter)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Jsonl,
    Sarif,
    Simple,
    Human,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum LayerArg {
    Micro,
    Meso,
    Macro,
    Syntax,
}

impl From<LayerArg> for Layer {
    fn from(v: LayerArg) -> Self {
        match v {
            LayerArg::Micro => Layer::Micro,
            LayerArg::Meso => Layer::Meso,
            LayerArg::Macro => Layer::Macro,
            LayerArg::Syntax => Layer::Syntax,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum AxisArg {
    State,
    Coupling,
    Complexity,
    Code,
    Correctness,
}

impl From<AxisArg> for Axis {
    fn from(v: AxisArg) -> Self {
        match v {
            AxisArg::State => Axis::State,
            AxisArg::Coupling => Axis::Coupling,
            AxisArg::Complexity => Axis::Complexity,
            AxisArg::Code => Axis::Code,
            AxisArg::Correctness => Axis::Correctness,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum SeverityArg {
    Info,
    Warning,
    Error,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(v: SeverityArg) -> Self {
        match v {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Warning => Severity::Warning,
            SeverityArg::Error => Severity::Error,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Args, Debug)]
struct CheckCliArgs {
    /// Target directory or source file
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Restrict analysis to specific languages (comma-separated: ruby,rb,ts,js,py,rs)
    #[arg(long, value_delimiter = ',')]
    lang: Vec<String>,

    /// Exclude specific languages (comma-separated)
    #[arg(long, value_delimiter = ',')]
    exclude_lang: Vec<String>,

    /// Exclude files matching glob pattern (repeatable, e.g. --exclude "spec/**")
    #[arg(long)]
    exclude: Vec<String>,

    /// Include test/spec/migration/seed files (excluded by default to focus on production debt)
    #[arg(long, default_value_t = false)]
    include_tests: bool,

    /// Intentionally isolated boundary glob (repeatable, e.g. --boundary "app/**/billing/**" --boundary "app/**/shipping/**")
    #[arg(long)]
    boundary: Vec<String>,

    /// Use explicit mmm.toml config file instead of auto-discovering
    #[arg(long)]
    config: Option<PathBuf>,

    /// Ignore mmm.toml / .mmm.toml config files
    #[arg(long, default_value_t = false)]
    no_config: bool,

    /// Restrict findings to git diff (working tree if no value given, or git ref like HEAD~1 / main)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    diff: Option<String>,

    /// Maximum findings per page (context-window protection)
    #[arg(long, default_value_t = 20)]
    limit: usize,

    /// Pagination offset
    #[arg(long, default_value_t = 0)]
    offset: usize,

    /// Filter findings by relative file substring
    #[arg(long)]
    file: Option<String>,

    /// Filter findings by function/symbol substring
    #[arg(long)]
    symbol: Option<String>,

    /// Filter findings by diagnostic layer
    #[arg(long, value_enum)]
    layer: Option<LayerArg>,

    /// Filter findings by optimization axis (State > Coupling > Complexity > Code, plus Correctness)
    #[arg(long, value_enum)]
    axis: Option<AxisArg>,

    /// Surrounding lines of source context to attach to each finding
    #[arg(short = 'C', long, default_value_t = 0)]
    context: usize,

    /// Output format (JSON is the Agent-First default)
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,

    /// Emit compact single-line JSON (lowest token overhead)
    #[arg(long, default_value_t = false)]
    compact: bool,

    /// Shorthand for --format human
    #[arg(long, default_value_t = false)]
    human: bool,

    /// Fail loudly (exit code 2) if any finding in scope meets or exceeds this severity
    #[arg(long, value_enum)]
    fail_on: Option<SeverityArg>,

    /// Set cognitive complexity threshold and fail loudly (exit 2) if any function exceeds it (cccc-style)
    #[arg(long)]
    max_cognitive: Option<usize>,

    /// Set cyclomatic complexity threshold and fail loudly (exit 2) if any function exceeds it (cccc-style)
    #[arg(long)]
    max_cyclomatic: Option<usize>,

    /// Include top-N most cognitively complex functions across files (cccc-style)
    #[arg(long)]
    top_cognitive: Option<usize>,

    /// Include top-N most cyclomatically complex functions across files (cccc-style)
    #[arg(long)]
    top_cyclomatic: Option<usize>,

    /// Enable content-hash parse cache (.mmm/cache.json) for faster repeat scans
    #[arg(long, default_value_t = false)]
    cache: bool,

    /// Disable cache even when enabled in mmm.toml
    #[arg(long, default_value_t = false)]
    no_cache: bool,

    /// Number of parallel worker threads (default: logical CPU count)
    #[arg(short = 'j', long)]
    jobs: Option<usize>,

    /// Disable Git co-change and churn history analysis
    #[arg(long, default_value_t = false)]
    no_git: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Analyze target directory or file across Micro, Meso, and Macro (Modular Mirage) layers
    Check(Box<CheckCliArgs>),

    /// Capture a baseline snapshot (.mmm/baseline.json) prior to autonomous refactoring
    Snapshot {
        /// Target directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Baseline output path (defaults to <target>/.mmm/baseline.json)
        #[arg(long)]
        out: Option<PathBuf>,

        /// Use explicit mmm.toml config file
        #[arg(long)]
        config: Option<PathBuf>,

        /// Ignore mmm.toml / .mmm.toml
        #[arg(long, default_value_t = false)]
        no_config: bool,

        /// Disable Git co-change and churn history analysis
        #[arg(long, default_value_t = false)]
        no_git: bool,
    },

    /// Retention gate: run --verify-cmd tests and re-score against baseline (rejects breakage & score gaming)
    Verify {
        /// Target directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Shell command that executes the test suite (must exit 0)
        #[arg(long)]
        verify_cmd: String,

        /// Path to baseline JSON (defaults to <target>/.mmm/baseline.json)
        #[arg(long)]
        baseline: Option<PathBuf>,

        /// Use explicit mmm.toml config file
        #[arg(long)]
        config: Option<PathBuf>,

        /// Ignore mmm.toml / .mmm.toml
        #[arg(long, default_value_t = false)]
        no_config: bool,

        /// Human-readable output instead of JSON
        #[arg(long, default_value_t = false)]
        human: bool,

        /// Disable Git co-change and churn history analysis
        #[arg(long, default_value_t = false)]
        no_git: bool,
    },

    /// Emit self-describing CLI and rule schema as JSON
    Schema,

    /// Generate an always-in-sync Agent SKILL.md from this CLI binary
    Skill,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check(c) => run_check(CheckArgs {
            path: c.path,
            lang: c.lang,
            exclude_lang: c.exclude_lang,
            exclude: c.exclude,
            include_tests: c.include_tests,
            boundary: c.boundary,
            config: c.config,
            no_config: c.no_config,
            diff: c.diff,
            limit: c.limit,
            offset: c.offset,
            file: c.file,
            symbol: c.symbol,
            layer: c.layer.map(Into::into),
            axis: c.axis.map(Into::into),
            context: c.context,
            format: if c.human { OutputFormat::Human } else { c.format },
            compact: c.compact,
            fail_on: c.fail_on.map(Into::into),
            max_cognitive: c.max_cognitive,
            max_cyclomatic: c.max_cyclomatic,
            top_cognitive: c.top_cognitive,
            top_cyclomatic: c.top_cyclomatic,
            cache: c.cache,
            no_cache: c.no_cache,
            jobs: c.jobs,
            use_git: !c.no_git,
        }),
        Commands::Snapshot {
            path,
            out,
            config,
            no_config,
            no_git,
        } => run_snapshot(path, out, config, no_config, !no_git),
        Commands::Verify {
            path,
            verify_cmd,
            baseline,
            config,
            no_config,
            human,
            no_git,
        } => run_verify(path, verify_cmd, baseline, config, no_config, human, !no_git),
        Commands::Schema => {
            println!(
                "{}",
                serde_json::to_string_pretty(&generate_schema_json()).unwrap_or_else(|_| "{}".into())
            );
            ExitCode::SUCCESS
        }
        Commands::Skill => {
            print!("{}", generate_skill_markdown());
            ExitCode::SUCCESS
        }
    }
}

struct CheckArgs {
    path: PathBuf,
    lang: Vec<String>,
    exclude_lang: Vec<String>,
    exclude: Vec<String>,
    include_tests: bool,
    boundary: Vec<String>,
    config: Option<PathBuf>,
    no_config: bool,
    diff: Option<String>,
    limit: usize,
    offset: usize,
    file: Option<String>,
    symbol: Option<String>,
    layer: Option<Layer>,
    axis: Option<Axis>,
    context: usize,
    format: OutputFormat,
    compact: bool,
    fail_on: Option<Severity>,
    max_cognitive: Option<usize>,
    max_cyclomatic: Option<usize>,
    top_cognitive: Option<usize>,
    top_cyclomatic: Option<usize>,
    cache: bool,
    no_cache: bool,
    jobs: Option<usize>,
    use_git: bool,
}

struct CheckGateEval {
    has_parse_errors: bool,
    cog_exceeded: bool,
    cyc_exceeded: bool,
    severity_exceeded: bool,
    fail_on_count: usize,
    effective_fail_on: Option<Severity>,
}

impl CheckGateEval {
    fn failed(&self) -> bool {
        self.has_parse_errors || self.cog_exceeded || self.cyc_exceeded || self.severity_exceeded
    }
}

fn resolve_base_dir(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    }
}

fn merge_check_config(cfg: &mut MmmConfig, args: &CheckArgs) {
    if !args.lang.is_empty() {
        cfg.languages = args.lang.clone();
    }
    if !args.exclude_lang.is_empty() {
        cfg.exclude_languages.extend(args.exclude_lang.iter().cloned());
    }
    if !args.exclude.is_empty() {
        cfg.exclude.extend(args.exclude.iter().cloned());
    }
    if args.include_tests {
        cfg.include_tests = true;
    }
    if !args.boundary.is_empty() {
        cfg.isolated_boundaries.extend(args.boundary.iter().cloned());
    }
    if let Some(j) = args.jobs {
        cfg.jobs = j;
    }
    if let Some(mc) = args.max_cognitive {
        cfg.thresholds.max_cognitive = mc;
    }
    if let Some(mcy) = args.max_cyclomatic {
        cfg.thresholds.max_cyclomatic = mcy;
    }
}

fn resolve_cache_path(path: &Path, use_cache: bool) -> Option<PathBuf> {
    if use_cache {
        Some(resolve_base_dir(path).join(".mmm").join("cache.json"))
    } else {
        None
    }
}

fn resolve_diff_scope(path: &Path, diff: Option<&str>) -> Result<Option<DiffScope>, String> {
    let Some(base_ref) = diff else {
        return Ok(None);
    };
    let base_opt = if base_ref.is_empty() {
        None
    } else {
        Some(base_ref)
    };
    collect_diff_scope(path, base_opt).map(Some)
}

fn build_pagination(
    all_filtered: &[Finding],
    offset: usize,
    limit: usize,
) -> (Vec<Finding>, Pagination) {
    let total = all_filtered.len();
    let effective_limit = limit.max(1);
    let page_findings: Vec<_> = all_filtered
        .iter()
        .skip(offset)
        .take(effective_limit)
        .cloned()
        .collect();
    let returned = page_findings.len();
    let has_more = offset + returned < total;

    let summary_hint = if total == 0 {
        "Showing 0 of 0 findings.".to_string()
    } else if has_more {
        format!(
            "Showing {returned} of {total} findings (offset {offset}); pass --offset {} to retrieve the next page.",
            offset + returned
        )
    } else {
        format!("Showing {returned} of {total} findings (offset {offset}, end of list).")
    };

    (
        page_findings,
        Pagination {
            total,
            returned,
            offset,
            limit: effective_limit,
            has_more,
            summary_hint,
        },
    )
}

fn evaluate_check_gates(
    result: &AnalysisResult,
    max_cognitive: Option<usize>,
    max_cyclomatic: Option<usize>,
    effective_fail_on: Option<Severity>,
) -> CheckGateEval {
    let cog_exceeded = max_cognitive
        .map(|max| result.max_cognitive_observed > max)
        .unwrap_or(false);
    let cyc_exceeded = max_cyclomatic
        .map(|max| result.max_cyclomatic_observed > max)
        .unwrap_or(false);
    let fail_on_count = effective_fail_on
        .map(|min_sev| {
            result
                .filtered_findings
                .iter()
                .filter(|f| f.severity.rank() >= min_sev.rank())
                .count()
        })
        .unwrap_or(0);
    CheckGateEval {
        has_parse_errors: result.summary.parse_errors > 0,
        cog_exceeded,
        cyc_exceeded,
        severity_exceeded: fail_on_count > 0,
        fail_on_count,
        effective_fail_on,
    }
}

fn write_check_fail_log(findings: &[Finding]) -> Option<String> {
    // Keep `mmm check` 100% read-only on the target repo by writing fail logs to system temp dir
    let full_dump = serde_json::to_string_pretty(findings).unwrap_or_default();
    let tmp_base = std::env::temp_dir().join("mmm-check");
    write_log_file(&tmp_base, "check", &full_dump)
        .ok()
        .map(|lp| lp.to_string_lossy().to_string())
}

fn emit_check_report(report: &CheckReport, format: OutputFormat, compact: bool) {
    match format {
        OutputFormat::Json => println!("{}", render_check_json(report, compact)),
        OutputFormat::Jsonl => println!("{}", render_check_jsonl(report)),
        OutputFormat::Sarif => println!("{}", render_check_sarif(report)),
        OutputFormat::Simple => print!("{}", render_check_simple(report)),
        OutputFormat::Human => print!("{}", render_check_human(report)),
    }
}

fn emit_check_gate_failure(
    report: &CheckReport,
    result: &AnalysisResult,
    max_cognitive: Option<usize>,
    max_cyclomatic: Option<usize>,
    eval: &CheckGateEval,
    log_path: Option<&str>,
) {
    let mut fail_reasons = Vec::new();
    if eval.has_parse_errors {
        fail_reasons.push(format!("parse_errors={}", report.summary.parse_errors));
    }
    if eval.cog_exceeded {
        fail_reasons.push(format!(
            "max_cognitive={}>{}",
            result.max_cognitive_observed,
            max_cognitive.unwrap_or(0)
        ));
    }
    if eval.cyc_exceeded {
        fail_reasons.push(format!(
            "max_cyclomatic={}>{}",
            result.max_cyclomatic_observed,
            max_cyclomatic.unwrap_or(0)
        ));
    }
    if eval.severity_exceeded {
        let sev_label = format!("{:?}", eval.effective_fail_on.unwrap_or(Severity::Error))
            .to_ascii_lowercase();
        fail_reasons.push(format!(
            "severity>={sev_label} (count={})",
            eval.fail_on_count
        ));
    }
    eprintln!(
        "MMM_FAIL: {} | status={} | findings={} (error={}, warning={}) | log={}",
        fail_reasons.join(", "),
        report.summary.status,
        report.summary.total_findings,
        report.summary.by_severity.get("error").copied().unwrap_or(0),
        report
            .summary
            .by_severity
            .get("warning")
            .copied()
            .unwrap_or(0),
        log_path.unwrap_or("none")
    );
}

fn assemble_check_report(
    args: &CheckArgs,
    target_str: String,
    config_path: Option<PathBuf>,
    result: &AnalysisResult,
    log_path: Option<String>,
) -> CheckReport {
    let (page_findings, pagination) =
        build_pagination(&result.filtered_findings, args.offset, args.limit);
    let action_filters = CheckActionFilters {
        diff_base: args.diff.as_deref(),
        axis: args.axis.map(|a| a.as_str()),
        layer: args.layer.map(|l| l.as_str()),
        file: args.file.as_deref(),
        symbol: args.symbol.as_deref(),
    };
    let next_actions = build_check_next_actions(
        &target_str,
        &result.summary,
        &pagination,
        &page_findings,
        &action_filters,
    );
    CheckReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        target: target_str,
        config_path: config_path.map(|p| p.to_string_lossy().to_string()),
        diff_base: args
            .diff
            .as_deref()
            .map(|d| if d.is_empty() { "WORKING_TREE".into() } else { d.to_string() }),
        summary: result.summary.clone(),
        pagination,
        findings: page_findings,
        top_functions: result.top_functions.clone(),
        next_actions,
        log_path,
    }
}

fn run_check(args: CheckArgs) -> ExitCode {
    let target_str = args.path.to_string_lossy().to_string();

    let loaded_cfg = match discover_and_load(&args.path, args.config.as_deref(), args.no_config) {
        Ok(c) => c,
        Err(err) => {
            emit_cli_error(&err, "Fix syntax errors in mmm.toml or pass --no-config.");
            return ExitCode::from(1);
        }
    };

    let mut cfg = loaded_cfg.config;
    merge_check_config(&mut cfg, &args);
    let effective_fail_on = args.fail_on.or(cfg.thresholds.fail_on);
    let cache_path = resolve_cache_path(&args.path, (args.cache || cfg.cache) && !args.no_cache);

    let diff_scope = match resolve_diff_scope(&args.path, args.diff.as_deref()) {
        Ok(ds) => ds,
        Err(err) => {
            emit_cli_error(&err, "Run inside a git repository or omit --diff.");
            return ExitCode::from(1);
        }
    };

    let opts = AnalysisOptions {
        config: cfg,
        use_git_history: args.use_git,
        diff_scope,
        context_lines: args.context,
        filter_file: args.file.clone(),
        filter_symbol: args.symbol.clone(),
        filter_layer: args.layer,
        filter_axis: args.axis,
        cache_path,
        top_cognitive: args.top_cognitive,
        top_cyclomatic: args.top_cyclomatic,
    };

    let result = match run_analysis(&args.path, &opts) {
        Ok(r) => r,
        Err(err) => {
            emit_cli_error(&err, "Verify target path, --lang names, and --exclude globs.");
            return ExitCode::from(1);
        }
    };

    let gate_eval = evaluate_check_gates(
        &result,
        args.max_cognitive,
        args.max_cyclomatic,
        effective_fail_on,
    );
    let log_path = if gate_eval.failed() {
        write_check_fail_log(&result.filtered_findings)
    } else {
        None
    };

    let report = assemble_check_report(&args, target_str, loaded_cfg.path, &result, log_path.clone());
    emit_check_report(&report, args.format, args.compact);

    if gate_eval.failed() {
        emit_check_gate_failure(
            &report,
            &result,
            args.max_cognitive,
            args.max_cyclomatic,
            &gate_eval,
            log_path.as_deref(),
        );
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

fn default_analysis_options(config: MmmConfig, use_git_history: bool) -> AnalysisOptions {
    AnalysisOptions {
        config,
        use_git_history,
        diff_scope: None,
        context_lines: 0,
        filter_file: None,
        filter_symbol: None,
        filter_layer: None,
        filter_axis: None,
        cache_path: None,
        top_cognitive: None,
        top_cyclomatic: None,
    }
}

fn finding_fingerprint(f: &Finding) -> String {
    format!(
        "{}:{}:{}",
        f.rule_id,
        f.location.file,
        f.location.symbol.as_deref().unwrap_or("*")
    )
}

fn build_baseline_snapshot(
    path: &Path,
    cfg: &MmmConfig,
    result: &AnalysisResult,
    use_git: bool,
) -> BaselineSnapshot {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fingerprints: Vec<String> = result.all_findings.iter().map(finding_fingerprint).collect();

    BaselineSnapshot {
        schema_version: BASELINE_SCHEMA_VERSION,
        created_at_epoch_s: now_s,
        target: path.to_string_lossy().to_string(),
        config_hash: Some(compute_config_hash_hex(cfg)),
        rule_catalog_hash: Some(rule_catalog_hash_hex()),
        use_git: Some(use_git),
        files_analyzed: result.summary.files_analyzed,
        suppressed_findings: result.summary.suppressed_findings,
        total_findings: result.summary.total_findings,
        by_layer: result.summary.by_layer.clone(),
        by_axis: result.summary.by_axis.clone(),
        by_severity: result.summary.by_severity.clone(),
        function_metrics: result.summary.function_metrics.clone(),
        graph_metrics: result.summary.graph_metrics.clone(),
        state_metrics: Some(result.summary.state_metrics.clone()),
        finding_fingerprints: fingerprints,
    }
}

fn run_snapshot(
    path: PathBuf,
    out: Option<PathBuf>,
    config: Option<PathBuf>,
    no_config: bool,
    use_git: bool,
) -> ExitCode {
    let loaded_cfg = match discover_and_load(&path, config.as_deref(), no_config) {
        Ok(c) => c,
        Err(err) => {
            emit_cli_error(&err, "Fix syntax errors in mmm.toml or pass --no-config.");
            return ExitCode::from(1);
        }
    };

    let cfg_clone = loaded_cfg.config.clone();
    let opts = default_analysis_options(loaded_cfg.config, use_git);
    let result = match run_analysis(&path, &opts) {
        Ok(r) => r,
        Err(err) => {
            emit_cli_error(&err, "Check that the target path exists.");
            return ExitCode::from(1);
        }
    };

    let out_path = out.unwrap_or_else(|| resolve_base_dir(&path).join(".mmm").join("baseline.json"));
    if let Some(parent) = out_path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        emit_cli_error(
            &format!("failed to create {}: {e}", parent.display()),
            "Check permissions.",
        );
        return ExitCode::from(1);
    }

    let snapshot = build_baseline_snapshot(&path, &cfg_clone, &result, use_git);
    let serialized = serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".into());
    if let Err(e) = fs::write(&out_path, &serialized) {
        emit_cli_error(
            &format!("failed to write baseline {}: {e}", out_path.display()),
            "Check disk permissions.",
        );
        return ExitCode::from(1);
    }

    let target_str = path.to_string_lossy().to_string();
    let payload = json!({
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "status": "baseline_saved",
        "baseline_path": out_path.to_string_lossy(),
        "schema_version": snapshot.schema_version,
        "total_findings": snapshot.total_findings,
        "by_layer": snapshot.by_layer,
        "by_axis": snapshot.by_axis,
        "by_severity": snapshot.by_severity,
        "function_metrics": snapshot.function_metrics,
        "graph_metrics": snapshot.graph_metrics,
        "state_metrics": snapshot.state_metrics,
        "next_actions": [
            {
                "id": "verify_after_edits",
                "command": format!("mmm verify {target_str} --verify-cmd \"<test-command>\""),
                "reason": "After refactoring, execute the retention gate to confirm tests pass and exact State > Coupling > Complexity > Code deltas did not regress."
            }
        ]
    });
    println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
    ExitCode::SUCCESS
}

fn layer_count(map: &BTreeMap<String, usize>, key: &str) -> isize {
    map.get(key).copied().unwrap_or(0) as isize
}

fn err_crit_count(map: &BTreeMap<String, usize>) -> isize {
    (map.get("error").copied().unwrap_or(0) + map.get("critical").copied().unwrap_or(0)) as isize
}

fn load_baseline_snapshot(path: &Path) -> Result<Option<BaselineSnapshot>, String> {
    match fs::read_to_string(path) {
        Ok(txt) => serde_json::from_str::<BaselineSnapshot>(&txt)
            .map(Some)
            .map_err(|e| format!("failed to parse baseline JSON '{}': {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read baseline '{}': {e}", path.display())),
    }
}

fn execute_verify_command(base_dir: &Path, verify_cmd: &str) -> VerifyCommandResult {
    let started = Instant::now();
    let cmd_out = Command::new("sh")
        .arg("-c")
        .arg(verify_cmd)
        .current_dir(base_dir)
        .output();
    let duration_ms = started.elapsed().as_millis();

    let (exit_code, passed, full_output, tail_output) = match cmd_out {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.stderr.is_empty() {
                if !combined.ends_with('\n') && !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            let all_lines: Vec<String> = combined.lines().map(str::to_string).collect();
            let tail_start = all_lines.len().saturating_sub(15);
            (code, out.status.success(), combined, all_lines[tail_start..].to_vec())
        }
        Err(e) => {
            let msg = format!("failed to spawn verify-cmd: {e}");
            (-1, false, msg.clone(), vec![msg])
        }
    };

    let log_path = write_log_file(
        base_dir,
        "verify",
        &format!("$ {verify_cmd}\nexit_code={exit_code}\n---\n{full_output}\n"),
    )
    .map(|p| p.to_string_lossy().to_string())
    .unwrap_or_else(|_| "unavailable".into());

    VerifyCommandResult {
        command: verify_cmd.to_string(),
        exit_code,
        passed,
        duration_ms,
        tail_output,
        log_path,
    }
}

fn static_complexity_count_from_fps(fps: &[String]) -> isize {
    fps.iter()
        .filter(|fp| {
            let r = fp.split(':').next().unwrap_or("");
            rule_axis(r) == Axis::Complexity && !r.starts_with("git-")
        })
        .count() as isize
}

fn static_complexity_count_from_summary(s: &Summary) -> isize {
    s.by_rule
        .iter()
        .filter(|(r, _)| rule_axis(r) == Axis::Complexity && !r.starts_with("git-"))
        .map(|(_, &c)| c)
        .sum::<usize>() as isize
}

fn baseline_axis_count(b: &BaselineSnapshot, axis: Axis) -> isize {
    if b.schema_version >= 2 {
        return layer_count(&b.by_axis, axis.as_str());
    }
    b.finding_fingerprints
        .iter()
        .filter(|fp| rule_axis(fp.split(':').next().unwrap_or("")) == axis)
        .count() as isize
}

fn compute_coupling_delta(s: &Summary, b: &BaselineSnapshot, has_v3: bool) -> CouplingAxisDelta {
    CouplingAxisDelta {
        cross_layer_cycles: s.graph_metrics.cross_layer_cycles as isize
            - b.graph_metrics.cross_layer_cycles as isize,
        cross_layer_cycle_files: if has_v3 {
            s.graph_metrics.cross_layer_cycle_files as isize
                - b.graph_metrics.cross_layer_cycle_files as isize
        } else {
            0
        },
        dependency_cycles: s.graph_metrics.dependency_cycles as isize
            - b.graph_metrics.dependency_cycles as isize,
        dependency_cycle_files: if has_v3 {
            s.graph_metrics.dependency_cycle_files as isize
                - b.graph_metrics.dependency_cycle_files as isize
        } else {
            0
        },
        package_cycles_count: s.graph_metrics.package_cycles_count as isize
            - b.graph_metrics.package_cycles_count as isize,
        package_cycle_packages: if has_v3 {
            s.graph_metrics.package_cycle_packages as isize
                - b.graph_metrics.package_cycle_packages as isize
        } else {
            0
        },
        sdp_violations: s.graph_metrics.sdp_violations as isize
            - b.graph_metrics.sdp_violations as isize,
        internal_edges: s.graph_metrics.internal_edges as isize
            - b.graph_metrics.internal_edges as isize,
        max_fan_out: if has_v3 {
            s.graph_metrics.max_fan_out as isize - b.graph_metrics.max_fan_out as isize
        } else {
            0
        },
    }
}

fn compute_axis_deltas(s: &Summary, b: &BaselineSnapshot) -> AxisDeltas {
    let has_v3 = b.schema_version >= 3;
    let has_v4 = b.schema_version >= 4;
    // Distinguish v1 (state_metrics == None: unknown) from v2+ with 0 Ruby files (applicable == false)
    // where newly adding Ruby shared/instance state MUST be detected as a State regression.
    let state = match &b.state_metrics {
        Some(bs) if bs.applicable || s.state_metrics.applicable => Some(StateAxisDelta {
            shared_write_sites: s.state_metrics.shared_write_sites as isize
                - bs.shared_write_sites as isize,
            class_level_write_sites: s.state_metrics.class_level_write_sites as isize
                - bs.class_level_write_sites as isize,
            cross_file_ivar_couplings: if has_v4 {
                s.state_metrics.cross_file_ivar_couplings as isize
                    - bs.cross_file_ivar_couplings as isize
            } else {
                0
            },
            post_construction_mutation_sites: s.state_metrics.post_construction_mutation_sites
                as isize
                - bs.post_construction_mutation_sites as isize,
            cross_method_flow_fields: s.state_metrics.cross_method_flow_fields as isize
                - bs.cross_method_flow_fields as isize,
            max_cross_method_fields_per_class: if has_v3 {
                s.state_metrics.max_cross_method_fields_per_class as isize
                    - bs.max_cross_method_fields_per_class as isize
            } else {
                0
            },
        }),
        _ => None,
    };
    let coupling = compute_coupling_delta(s, b, has_v3);
    let b_branch_sum = if b.schema_version >= 2 {
        b.function_metrics.cyclomatic_branch_sum as isize
    } else {
        b.function_metrics.cyclomatic_complexity.sum as isize
    };
    let s_branch_sum = if b.schema_version >= 2 {
        s.function_metrics.cyclomatic_branch_sum as isize
    } else {
        s.function_metrics.cyclomatic_complexity.sum as isize
    };
    let complexity = ComplexityAxisDelta {
        complexity_findings: static_complexity_count_from_summary(s)
            - static_complexity_count_from_fps(&b.finding_fingerprints),
        cognitive_max: s.function_metrics.cognitive_complexity.max as isize
            - b.function_metrics.cognitive_complexity.max as isize,
        cyclomatic_max: s.function_metrics.cyclomatic_complexity.max as isize
            - b.function_metrics.cyclomatic_complexity.max as isize,
        cognitive_sum: s.function_metrics.cognitive_complexity.sum as isize
            - b.function_metrics.cognitive_complexity.sum as isize,
        cyclomatic_branch_sum: s_branch_sum - b_branch_sum,
    };
    let code = CodeAxisDelta {
        clone_clusters: s.graph_metrics.clone_clusters as isize
            - b.graph_metrics.clone_clusters as isize,
        cloned_functions: s.graph_metrics.cloned_functions as isize
            - b.graph_metrics.cloned_functions as isize,
        effective_lines_sum: s.function_metrics.effective_lines.sum as isize
            - b.function_metrics.effective_lines.sum as isize,
        code_findings: layer_count(&s.by_axis, "code") - baseline_axis_count(b, Axis::Code),
    };
    AxisDeltas {
        state,
        coupling,
        complexity,
        code,
        suppressed_findings: s.suppressed_findings as isize - b.suppressed_findings as isize,
    }
}

fn compute_metric_delta(s: &Summary, b: &BaselineSnapshot) -> MetricDelta {
    MetricDelta {
        total_findings: s.total_findings as isize - b.total_findings as isize,
        micro_findings: layer_count(&s.by_layer, "micro") - layer_count(&b.by_layer, "micro"),
        meso_findings: layer_count(&s.by_layer, "meso") - layer_count(&b.by_layer, "meso"),
        macro_findings: layer_count(&s.by_layer, "macro") - layer_count(&b.by_layer, "macro"),
        error_or_critical_findings: err_crit_count(&s.by_severity) - err_crit_count(&b.by_severity),
        cognitive_sum: s.function_metrics.cognitive_complexity.sum as isize
            - b.function_metrics.cognitive_complexity.sum as isize,
        cognitive_max: s.function_metrics.cognitive_complexity.max as isize
            - b.function_metrics.cognitive_complexity.max as isize,
        cyclomatic_sum: s.function_metrics.cyclomatic_complexity.sum as isize
            - b.function_metrics.cyclomatic_complexity.sum as isize,
        cyclomatic_max: s.function_metrics.cyclomatic_complexity.max as isize
            - b.function_metrics.cyclomatic_complexity.max as isize,
        dependency_cycles: s.graph_metrics.dependency_cycles as isize
            - b.graph_metrics.dependency_cycles as isize,
        cross_layer_cycles: s.graph_metrics.cross_layer_cycles as isize
            - b.graph_metrics.cross_layer_cycles as isize,
        sdp_violations: s.graph_metrics.sdp_violations as isize
            - b.graph_metrics.sdp_violations as isize,
        clone_clusters: s.graph_metrics.clone_clusters as isize
            - b.graph_metrics.clone_clusters as isize,
        cloned_functions: s.graph_metrics.cloned_functions as isize
            - b.graph_metrics.cloned_functions as isize,
        axes: Some(compute_axis_deltas(s, b)),
    }
}

/// Counts:
/// 1) new Correctness findings (`rule:file:symbol` multiset excess)
/// 2) new static Complexity findings by `(rule_id, symbol)` so moving an existing complex
///    method across files is not penalized while introducing a brand-new complex method is caught
///    even if another method was simplified in the same edit.
fn count_new_guarded_findings(
    baseline_fps: &[String],
    current_findings: &[Finding],
) -> (usize, usize) {
    let mut base_corr: BTreeMap<&str, usize> = BTreeMap::new();
    let mut base_comp_sym: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for fp in baseline_fps {
        let mut parts = fp.splitn(3, ':');
        let rule_id = parts.next().unwrap_or("");
        let _file = parts.next().unwrap_or("");
        let sym = parts.next().unwrap_or("*");
        match rule_axis(rule_id) {
            Axis::Correctness => *base_corr.entry(fp.as_str()).or_insert(0) += 1,
            Axis::Complexity if !rule_id.starts_with("git-") => {
                *base_comp_sym.entry((rule_id, sym)).or_insert(0) += 1;
            }
            _ => {}
        }
    }

    let mut cur_corr: BTreeMap<String, usize> = BTreeMap::new();
    let mut cur_comp_sym: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for f in current_findings {
        match f.axis {
            Axis::Correctness => *cur_corr.entry(finding_fingerprint(f)).or_insert(0) += 1,
            Axis::Complexity if !f.rule_id.starts_with("git-") => {
                let sym = f.location.symbol.as_deref().unwrap_or("*");
                *cur_comp_sym.entry((f.rule_id.as_str(), sym)).or_insert(0) += 1;
            }
            _ => {}
        }
    }

    let new_correctness = cur_corr
        .iter()
        .map(|(fp, &n)| n.saturating_sub(base_corr.get(fp.as_str()).copied().unwrap_or(0)))
        .sum();
    let new_complexity_symbols = cur_comp_sym
        .iter()
        .map(|(key, &n)| n.saturating_sub(base_comp_sym.get(key).copied().unwrap_or(0)))
        .sum();
    (new_correctness, new_complexity_symbols)
}

fn pareto_status(vals: &[isize]) -> (bool, bool) {
    let any_pos = vals.iter().any(|&v| v > 0);
    let any_neg = vals.iter().any(|&v| v < 0);
    (!any_pos && any_neg, any_pos)
}

struct DeltaDecision {
    accepted: bool,
    mirage: bool,
    rule: String,
}

fn check_baseline_integrity(
    b: &BaselineSnapshot,
    cur_config_hash: &str,
    cur_use_git: bool,
    axes: &AxisDeltas,
    reasons: &mut Vec<String>,
) -> bool {
    if let Some(ref bh) = b.config_hash
        && bh != cur_config_hash
    {
        reasons.push(
            "Integrity check failed: mmm configuration changed since baseline snapshot. Re-run `mmm snapshot` after intentional config changes.".into(),
        );
        return false;
    }
    if let Some(bg) = b.use_git
        && bg != cur_use_git
    {
        reasons.push(
            "Integrity check failed: --no-git flag differs from baseline snapshot. Use matching git mode or re-run `mmm snapshot`.".into(),
        );
        return false;
    }
    if axes.suppressed_findings > 0 {
        reasons.push(format!(
            "Integrity check failed: inline suppressions increased by {:+}. Refusing to accept suppression-based debt reduction.",
            axes.suppressed_findings
        ));
        return false;
    }
    if b.state_metrics.is_none() {
        reasons.push(
            "Baseline predates state metrics (schema v1); State axis and v3 graph metrics (cycle_files, cross_layer_cycle_files, max_fan_out) are omitted. Run `mmm snapshot` to upgrade baseline.".into(),
        );
    } else if b.schema_version < BASELINE_SCHEMA_VERSION {
        reasons.push(format!(
            "Baseline uses schema v{} (< v{}); newer metrics (e.g. cross_file_ivar_couplings on v4, cycle_files/max_fan_out/max_cross_method_fields_per_class on v3) are omitted for older schemas. Run `mmm snapshot` to upgrade baseline.",
            b.schema_version, BASELINE_SCHEMA_VERSION
        ));
    }
    true
}

/// Intra-State visibility hierarchy grounded in Ractor shareability & Wulf & Shaw (1973):
/// `shared > class_level > cross_file_instance > single_file_instance`.
/// Demoting wider-scope state to narrower-scope state is an improvement ONLY when downstream
/// increases are bounded by the demoted count (conservation bound); proliferating state is rejected.
fn evaluate_state_axis(st: &StateAxisDelta) -> (bool, bool) {
    let instance_deltas = [
        st.post_construction_mutation_sites,
        st.cross_method_flow_fields,
        st.max_cross_method_fields_per_class,
    ];
    let tiers: [(isize, &[isize]); 3] = [
        (
            st.shared_write_sites,
            &[
                st.class_level_write_sites,
                st.cross_file_ivar_couplings,
                st.post_construction_mutation_sites,
                st.cross_method_flow_fields,
                st.max_cross_method_fields_per_class,
            ],
        ),
        (
            st.class_level_write_sites,
            &[
                st.cross_file_ivar_couplings,
                st.post_construction_mutation_sites,
                st.cross_method_flow_fields,
                st.max_cross_method_fields_per_class,
            ],
        ),
        (st.cross_file_ivar_couplings, &instance_deltas),
    ];
    for (tier_delta, downstream) in tiers {
        if tier_delta > 0 {
            return (false, true);
        }
        if tier_delta < 0 {
            let k = -tier_delta;
            let bounded = downstream.iter().all(|&d| d <= k);
            return if bounded { (true, false) } else { (false, true) };
        }
    }
    pareto_status(&instance_deltas)
}

/// Intra-Coupling hierarchy:
/// Tier 1a: structural cycles measured by participating file/package counts (v3+) so merging
///   two SCCs (same-layer or cross-layer) into one larger SCC can never look like progress.
/// Tier 1b: SDP violations (an SDP drop only counts as Coupling improvement when Tier 2 does not
///   regress, preventing gaming by adding outgoing edges to raise Instability above threshold).
/// Tier 2: acyclic dependency density (`internal_edges` always; `max_fan_out` on v3+).
fn evaluate_coupling_axis(cp: &CouplingAxisDelta, has_v3: bool) -> (bool, bool) {
    let xlayer_metric = if has_v3 {
        cp.cross_layer_cycle_files
    } else {
        cp.cross_layer_cycles
    };
    let cycle_metric = if has_v3 {
        cp.dependency_cycle_files
    } else {
        cp.dependency_cycles
    };
    let pkg_cycle_metric = if has_v3 {
        cp.package_cycle_packages
    } else {
        cp.package_cycles_count
    };
    let (cycle_imp, cycle_reg) = pareto_status(&[xlayer_metric, cycle_metric, pkg_cycle_metric]);
    let sdp_imp = cp.sdp_violations < 0;
    let sdp_reg = cp.sdp_violations > 0;
    let (t2_imp, t2_reg) = if has_v3 {
        pareto_status(&[cp.internal_edges, cp.max_fan_out])
    } else {
        pareto_status(&[cp.internal_edges])
    };

    let improved = (cycle_imp && !sdp_reg)
        || (!cycle_reg && sdp_imp && !t2_reg)
        || (!cycle_reg && !sdp_reg && t2_imp);
    let regressed = cycle_reg || sdp_reg || (!cycle_imp && t2_reg);
    (improved, regressed)
}

struct AxisEvalFlags {
    state_improved: bool,
    state_regressed: bool,
    coupling_improved: bool,
    coupling_regressed: bool,
    cycles_regressed: bool,
    complexity_improved: bool,
    complexity_regressed: bool,
    code_improved: bool,
    code_regressed: bool,
    clone_regressed: bool,
    local_improved: bool,
}

impl AxisEvalFlags {
    fn from_deltas(d: &MetricDelta, axes: &AxisDeltas, has_v3: bool) -> Self {
        let (state_improved, state_regressed) = axes
            .state
            .as_ref()
            .map(evaluate_state_axis)
            .unwrap_or((false, false));
        let (coupling_improved, coupling_regressed) =
            evaluate_coupling_axis(&axes.coupling, has_v3);
        let xlayer_metric = if has_v3 {
            axes.coupling.cross_layer_cycle_files
        } else {
            axes.coupling.cross_layer_cycles
        };
        let cycle_metric = if has_v3 {
            axes.coupling.dependency_cycle_files
        } else {
            axes.coupling.dependency_cycles
        };
        let pkg_cycle_metric = if has_v3 {
            axes.coupling.package_cycle_packages
        } else {
            axes.coupling.package_cycles_count
        };
        let cycles_regressed = xlayer_metric > 0 || cycle_metric > 0 || pkg_cycle_metric > 0;
        let (complexity_improved, complexity_regressed) = pareto_status(&[
            axes.complexity.complexity_findings,
            axes.complexity.cognitive_max,
            axes.complexity.cyclomatic_max,
            axes.complexity.cognitive_sum,
            axes.complexity.cyclomatic_branch_sum,
        ]);
        let (code_improved, code_regressed) = pareto_status(&[
            axes.code.clone_clusters,
            axes.code.cloned_functions,
            axes.code.effective_lines_sum,
            axes.code.code_findings,
        ]);
        let local_improved = d.micro_findings < 0
            || d.meso_findings < 0
            || d.cognitive_sum < 0
            || d.cyclomatic_sum < 0;
        let clone_regressed = axes.code.clone_clusters > 0 || axes.code.cloned_functions > 0;
        Self {
            state_improved,
            state_regressed,
            coupling_improved,
            coupling_regressed,
            cycles_regressed,
            complexity_improved,
            complexity_regressed,
            code_improved,
            code_regressed,
            clone_regressed,
            local_improved,
        }
    }

    /// True only when a lower-priority axis improved at the expense of a higher-priority axis
    /// (State > Coupling > Complexity > Code). Code clones never count as a higher axis.
    fn is_modular_mirage(&self) -> bool {
        let below_state =
            self.coupling_improved || self.complexity_improved || self.code_improved || self.local_improved;
        let below_coupling = self.complexity_improved || self.code_improved || self.local_improved;
        (below_state && self.state_regressed)
            || (below_coupling && self.coupling_regressed)
            || (self.code_improved && self.complexity_regressed)
    }
}

fn complexity_within_threshold_bound(
    s: &Summary,
    axes: &AxisDeltas,
    new_complexity_symbols: usize,
    cfg: &MmmConfig,
) -> bool {
    let cog_ok = s.function_metrics.cognitive_complexity.max <= cfg.thresholds.max_cognitive
        || axes.complexity.cognitive_max <= 0;
    let cyc_ok = s.function_metrics.cyclomatic_complexity.max <= cfg.thresholds.max_cyclomatic
        || axes.complexity.cyclomatic_max <= 0;
    axes.complexity.complexity_findings <= 0 && new_complexity_symbols == 0 && cog_ok && cyc_ok
}

fn evaluate_state_tradeoff(
    axes: &AxisDeltas,
    flags: &AxisEvalFlags,
    complexity_ok: bool,
    new_complexity_symbols: usize,
    reasons: &mut Vec<String>,
) -> DeltaDecision {
    if !flags.cycles_regressed && complexity_ok {
        let rule = if flags.coupling_regressed {
            reasons.push(format!(
                "Accepted State-priority trade-off (State > Coupling > Complexity > Code): State strictly improved; allowed acyclic coupling/code shift (edges {:+}, max_fan_out {:+}, sdp {:+}, lines {:+}, clones {:+}).",
                axes.coupling.internal_edges,
                axes.coupling.max_fan_out,
                axes.coupling.sdp_violations,
                axes.code.effective_lines_sum,
                axes.code.clone_clusters
            ));
            "traded:state->coupling,complexity,code"
        } else {
            reasons.push(format!(
                "Accepted State-priority trade-off (State > Coupling > Complexity > Code): State strictly improved while Complexity stayed within thresholds (lines {:+}, clones {:+}).",
                axes.code.effective_lines_sum, axes.code.clone_clusters
            ));
            "traded:state->complexity,code"
        };
        return DeltaDecision {
            accepted: true,
            mirage: false,
            rule: rule.into(),
        };
    }
    let rule = match (flags.cycles_regressed, !complexity_ok) {
        (true, true) => "rejected:state_tradeoff_cycle_and_complexity",
        (true, false) => "rejected:state_tradeoff_cycle",
        _ => "rejected:state_tradeoff_complexity",
    };
    reasons.push(format!(
        "State improved, but guardrail rejected unbounded side effects: cycles_regressed={}, complexity_within_bound={} (cog_max {:+}, cyc_max {:+}, complexity_findings {:+}, new_complex_symbols={}).",
        flags.cycles_regressed,
        complexity_ok,
        axes.complexity.cognitive_max,
        axes.complexity.cyclomatic_max,
        axes.complexity.complexity_findings,
        new_complexity_symbols
    ));
    DeltaDecision {
        accepted: false,
        mirage: false,
        rule: rule.into(),
    }
}

fn evaluate_complexity_and_code_axes(
    axes: &AxisDeltas,
    flags: &AxisEvalFlags,
    mirage: bool,
    reasons: &mut Vec<String>,
) -> DeltaDecision {
    if flags.complexity_regressed {
        reasons.push(format!(
            "Complexity axis regressed without State/Coupling improvement (findings {:+}, cog_max {:+}, cyc_max {:+}, cog_sum {:+}, cyc_branches {:+}).",
            axes.complexity.complexity_findings,
            axes.complexity.cognitive_max,
            axes.complexity.cyclomatic_max,
            axes.complexity.cognitive_sum,
            axes.complexity.cyclomatic_branch_sum
        ));
        return DeltaDecision {
            accepted: false,
            mirage,
            rule: "rejected:complexity_regression".into(),
        };
    }
    if flags.complexity_improved {
        reasons.push(format!(
            "Accepted Complexity-priority trade-off (State > Coupling > Complexity > Code): Complexity strictly improved without State/Coupling regression; allowed Code/duplication increase (lines {:+}, clone_clusters {:+}, cloned_functions {:+}).",
            axes.code.effective_lines_sum,
            axes.code.clone_clusters,
            axes.code.cloned_functions
        ));
        return DeltaDecision {
            accepted: true,
            mirage: false,
            rule: "traded:complexity->code".into(),
        };
    }
    if flags.clone_regressed {
        reasons.push(format!(
            "Code clone regression without State/Coupling/Complexity improvement: clone_clusters {:+}, cloned_functions {:+}.",
            axes.code.clone_clusters, axes.code.cloned_functions
        ));
        return DeltaDecision {
            accepted: false,
            mirage: false,
            rule: "rejected:clone_regression".into(),
        };
    }
    reasons.push(format!(
        "Code axis regressed without higher-axis improvement (lines {:+}, code_findings {:+}).",
        axes.code.effective_lines_sum, axes.code.code_findings
    ));
    DeltaDecision {
        accepted: false,
        mirage: false,
        rule: "rejected:code_regression".into(),
    }
}

fn evaluate_lower_axes_after_state(
    axes: &AxisDeltas,
    flags: &AxisEvalFlags,
    complexity_ok: bool,
    mirage: bool,
    reasons: &mut Vec<String>,
) -> DeltaDecision {
    if flags.coupling_regressed {
        reasons.push(format!(
            "Coupling axis regressed without State improvement (cycles {:+}, cycle_files {:+}, cross_layer {:+}, sdp {:+}, edges {:+}, max_fan_out {:+}).",
            axes.coupling.dependency_cycles,
            axes.coupling.dependency_cycle_files,
            axes.coupling.cross_layer_cycles,
            axes.coupling.sdp_violations,
            axes.coupling.internal_edges,
            axes.coupling.max_fan_out
        ));
        return DeltaDecision {
            accepted: false,
            mirage,
            rule: "rejected:coupling_regression".into(),
        };
    }
    if flags.coupling_improved {
        if complexity_ok {
            reasons.push(format!(
                "Accepted Coupling-priority trade-off (State > Coupling > Complexity > Code): Coupling strictly improved while Complexity stayed within thresholds (cog_sum {:+}, lines {:+}, clones {:+}).",
                axes.complexity.cognitive_sum,
                axes.code.effective_lines_sum,
                axes.code.clone_clusters
            ));
            return DeltaDecision {
                accepted: true,
                mirage: false,
                rule: "traded:coupling->complexity,code".into(),
            };
        }
        reasons.push(format!(
            "Coupling improved, but Complexity exceeded threshold guardrails (cog_max {:+}, cyc_max {:+}, complexity_findings {:+}).",
            axes.complexity.cognitive_max,
            axes.complexity.cyclomatic_max,
            axes.complexity.complexity_findings
        ));
        return DeltaDecision {
            accepted: false,
            mirage: false,
            rule: "rejected:unbounded_regression".into(),
        };
    }
    evaluate_complexity_and_code_axes(axes, flags, mirage, reasons)
}

struct VerifyGateContext<'a> {
    cfg: &'a MmmConfig,
    cur_config_hash: &'a str,
    cur_use_git: bool,
}

fn evaluate_baseline_delta(
    s: &Summary,
    b: &BaselineSnapshot,
    d: &MetricDelta,
    current_findings: &[Finding],
    ctx: &VerifyGateContext<'_>,
    reasons: &mut Vec<String>,
) -> DeltaDecision {
    let Some(axes) = d.axes.as_ref() else {
        return DeltaDecision {
            accepted: true,
            mirage: false,
            rule: "pareto".into(),
        };
    };
    if !check_baseline_integrity(b, ctx.cur_config_hash, ctx.cur_use_git, axes, reasons) {
        return DeltaDecision {
            accepted: false,
            mirage: false,
            rule: "rejected:integrity".into(),
        };
    }

    let has_v3 = b.schema_version >= 3;
    let (new_correctness, new_complexity_symbols) =
        count_new_guarded_findings(&b.finding_fingerprints, current_findings);
    let flags = AxisEvalFlags::from_deltas(d, axes, has_v3);
    let mirage = flags.is_modular_mirage();

    if new_correctness > 0 {
        reasons.push(format!(
            "Hard gate failed: {} new correctness finding(s) (parse-error / ai-slop-stub).",
            new_correctness
        ));
        return DeltaDecision {
            accepted: false,
            mirage,
            rule: "rejected:hard_gate".into(),
        };
    }
    if !flags.state_regressed
        && !flags.coupling_regressed
        && !flags.complexity_regressed
        && !flags.code_regressed
        && new_complexity_symbols == 0
    {
        return DeltaDecision {
            accepted: true,
            mirage: false,
            rule: "pareto".into(),
        };
    }
    if flags.state_regressed {
        reasons.push(
            "State axis regressed; State is the highest priority axis and cannot be traded for lower-axis reductions.".into(),
        );
        return DeltaDecision {
            accepted: false,
            mirage,
            rule: "rejected:state_regression".into(),
        };
    }

    let complexity_ok = complexity_within_threshold_bound(s, axes, new_complexity_symbols, ctx.cfg);
    if flags.state_improved {
        return evaluate_state_tradeoff(
            axes,
            &flags,
            complexity_ok,
            new_complexity_symbols,
            reasons,
        );
    }
    if !flags.coupling_regressed && !flags.coupling_improved && new_complexity_symbols > 0 {
        reasons.push(format!(
            "Complexity axis introduced {new_complexity_symbols} new threshold-exceeding symbol(s) without State/Coupling improvement."
        ));
        return DeltaDecision {
            accepted: false,
            mirage,
            rule: "rejected:complexity_regression".into(),
        };
    }
    evaluate_lower_axes_after_state(axes, &flags, complexity_ok, mirage, reasons)
}

fn build_verify_next_actions(
    accepted: bool,
    test_passed: bool,
    decision_rule: &str,
    legacy_baseline: bool,
    total_findings: usize,
    target_str: &str,
    log_path: &str,
) -> Vec<NextAction> {
    let mut next_actions = Vec::new();
    if accepted {
        next_actions.push(NextAction {
            id: "update_baseline".into(),
            command: format!("mmm snapshot {target_str}"),
            reason: "Promote accepted state as the new baseline for the next iteration.".into(),
            params: BTreeMap::new(),
        });
        if total_findings > 0 {
            next_actions.push(NextAction {
                id: "next_refactor_target".into(),
                command: format!("mmm check {target_str} --limit 10"),
                reason: "Pick the next highest-priority finding (ordered State > Coupling > Complexity > Code) to improve.".into(),
                params: BTreeMap::new(),
            });
        }
        return next_actions;
    }
    if !test_passed {
        let mut params = BTreeMap::new();
        params.insert(
            "log_path".into(),
            ParamSpec {
                value: Some(json!(log_path)),
                default: None,
                r#enum: vec![],
                description: "Path to full test failure output".into(),
            },
        );
        next_actions.push(NextAction {
            id: "inspect_test_failure".into(),
            command: format!("cat {log_path}"),
            reason: "Read full test failure log, fix the regression, and re-run mmm verify.".into(),
            params,
        });
        return next_actions;
    }
    if decision_rule == "rejected:integrity" {
        next_actions.push(NextAction {
            id: "refresh_baseline_after_config_change".into(),
            command: format!("mmm snapshot {target_str}"),
            reason: "Re-capture baseline only if config/--no-git changes were intentional, or remove added inline suppressions.".into(),
            params: BTreeMap::new(),
        });
        return next_actions;
    }
    let axes: &[&str] = match decision_rule {
        "rejected:state_regression" => &["state"],
        "rejected:coupling_regression" | "rejected:state_tradeoff_cycle" => &["coupling"],
        "rejected:state_tradeoff_cycle_and_complexity" => &["coupling", "complexity"],
        "rejected:complexity_regression"
        | "rejected:unbounded_regression"
        | "rejected:state_tradeoff_complexity" => &["complexity"],
        "rejected:clone_regression" | "rejected:code_regression" => &["code"],
        _ => &["correctness"],
    };
    for &axis in axes {
        next_actions.push(NextAction {
            id: format!("inspect_{axis}_regression"),
            command: format!("mmm check {target_str} --axis {axis}"),
            reason: format!(
                "Inspect {axis}-axis findings related to '{decision_rule}' before re-verifying."
            ),
            params: BTreeMap::new(),
        });
    }
    if legacy_baseline {
        next_actions.push(NextAction {
            id: "upgrade_baseline_schema".into(),
            command: format!("mmm snapshot {target_str}"),
            reason: "Baseline uses a pre-v3 schema; re-snapshot once ready to enable full v3 coupling/state metrics.".into(),
            params: BTreeMap::new(),
        });
    }
    next_actions
}

struct VerifyOutcome {
    accepted: bool,
    decision_rule: String,
    mirage_regression_detected: bool,
    reasons: Vec<String>,
    delta: Option<MetricDelta>,
}

fn evaluate_verify_outcome(
    test_gate: &VerifyCommandResult,
    analysis: &AnalysisResult,
    baseline_snap: Option<&BaselineSnapshot>,
    baseline_path: &Path,
    ctx: &VerifyGateContext<'_>,
) -> VerifyOutcome {
    let summary = &analysis.summary;
    let mut reasons = Vec::new();
    let mut accepted = true;
    let mut decision_rule = "test_and_syntax_only".to_string();
    let mut mirage_regression_detected = false;

    if !test_gate.passed {
        accepted = false;
        decision_rule = "rejected:hard_gate".into();
        reasons.push(format!(
            "Test gate failed (exit code {}); revert or fix failing tests before continuing.",
            test_gate.exit_code
        ));
    }
    if summary.parse_errors > 0 {
        accepted = false;
        decision_rule = "rejected:hard_gate".into();
        reasons.push(format!(
            "Syntax errors detected in {} file(s); refusing to accept broken syntax.",
            summary.parse_errors
        ));
    }

    let delta = baseline_snap.map(|b| {
        let d = compute_metric_delta(summary, b);
        let eval = evaluate_baseline_delta(
            summary,
            b,
            &d,
            &analysis.all_findings,
            ctx,
            &mut reasons,
        );
        if accepted {
            decision_rule = eval.rule;
        }
        if !eval.accepted {
            accepted = false;
        }
        if eval.mirage {
            mirage_regression_detected = true;
        }
        d
    });

    if baseline_snap.is_none() {
        reasons.push(format!(
            "No baseline found at '{}'; evaluated test gate and syntax gate only (4-axis deltas not evaluated). Run `mmm snapshot` to enable exact-delta gating.",
            baseline_path.display()
        ));
    } else {
        if !summary.state_metrics.applicable {
            reasons.push(
                "Scope note: in-memory State axis is unmeasured for non-Ruby files (evaluated Coupling, Complexity, and Code only); DB/persistent state is out of scope.".into(),
            );
        }
        if accepted {
            reasons.push("Tests passed and asymmetric State > Coupling > Complexity > Code guardrail accepted the change (DB/persistent state is out of scope).".into());
        }
    }

    VerifyOutcome {
        accepted,
        decision_rule,
        mirage_regression_detected,
        reasons,
        delta,
    }
}

fn format_verify_tail_summary(
    decision: &str,
    decision_rule: &str,
    test_exit: i32,
    summary: &Summary,
    log_path: &str,
) -> String {
    format!(
        "MMM_VERIFY_{decision}: rule={decision_rule} test_exit={test_exit} findings={} (micro={} meso={} macro={}) cycles={} clones={} log={log_path}",
        summary.total_findings,
        layer_count(&summary.by_layer, "micro"),
        layer_count(&summary.by_layer, "meso"),
        layer_count(&summary.by_layer, "macro"),
        summary.graph_metrics.dependency_cycles,
        summary.graph_metrics.clone_clusters,
    )
}

fn emit_verify_report(report: &VerifyReport, human: bool, accepted: bool) -> ExitCode {
    if human {
        print!("{}", render_verify_human(report));
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
        );
    }
    if !accepted {
        eprintln!("{}", report.tail_summary);
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

fn assemble_verify_report(
    path: &Path,
    outcome: VerifyOutcome,
    test_gate: VerifyCommandResult,
    analysis: AnalysisResult,
    baseline_snap: Option<BaselineSnapshot>,
) -> VerifyReport {
    let decision = if outcome.accepted { "ACCEPT" } else { "REJECT" }.to_string();
    let target_str = path.to_string_lossy().to_string();
    let log_path = test_gate.log_path.clone();
    let legacy_baseline = baseline_snap
        .as_ref()
        .is_some_and(|b| b.schema_version < BASELINE_SCHEMA_VERSION);
    let next_actions = build_verify_next_actions(
        outcome.accepted,
        test_gate.passed,
        &outcome.decision_rule,
        legacy_baseline,
        analysis.summary.total_findings,
        &target_str,
        &log_path,
    );
    let tail_summary = format_verify_tail_summary(
        &decision,
        &outcome.decision_rule,
        test_gate.exit_code,
        &analysis.summary,
        &log_path,
    );
    let remaining_findings = analysis.summary.total_findings;
    VerifyReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        decision,
        decision_rule: Some(outcome.decision_rule),
        reasons: outcome.reasons,
        modular_mirage_regression_detected: outcome.mirage_regression_detected,
        test_gate,
        current_summary: analysis.summary,
        baseline: baseline_snap,
        delta: outcome.delta,
        remaining_findings,
        next_actions,
        tail_summary,
    }
}

fn run_verify(
    path: PathBuf,
    verify_cmd: String,
    baseline: Option<PathBuf>,
    config: Option<PathBuf>,
    no_config: bool,
    human: bool,
    use_git: bool,
) -> ExitCode {
    let base_dir = resolve_base_dir(&path);
    let loaded_cfg = match discover_and_load(&path, config.as_deref(), no_config) {
        Ok(c) => c,
        Err(err) => {
            emit_cli_error(&err, "Fix syntax errors in mmm.toml or pass --no-config.");
            return ExitCode::from(1);
        }
    };

    let cur_config_hash = compute_config_hash_hex(&loaded_cfg.config);
    let baseline_path = baseline.unwrap_or_else(|| base_dir.join(".mmm").join("baseline.json"));
    let baseline_snap = match load_baseline_snapshot(&baseline_path) {
        Ok(snap) => snap,
        Err(err) => {
            emit_cli_error(
                &err,
                "Regenerate the baseline file with `mmm snapshot` or fix the JSON syntax.",
            );
            return ExitCode::from(1);
        }
    };

    let cfg_ref = loaded_cfg.config.clone();
    let test_gate = execute_verify_command(&base_dir, &verify_cmd);
    let opts = default_analysis_options(loaded_cfg.config, use_git);
    let analysis = match run_analysis(&path, &opts) {
        Ok(r) => r,
        Err(err) => {
            emit_cli_error(&err, "Check target directory.");
            return ExitCode::from(1);
        }
    };

    let gate_ctx = VerifyGateContext {
        cfg: &cfg_ref,
        cur_config_hash: &cur_config_hash,
        cur_use_git: use_git,
    };
    let outcome = evaluate_verify_outcome(
        &test_gate,
        &analysis,
        baseline_snap.as_ref(),
        &baseline_path,
        &gate_ctx,
    );
    let accepted = outcome.accepted;
    let report = assemble_verify_report(&path, outcome, test_gate, analysis, baseline_snap);
    emit_verify_report(&report, human, accepted)
}

fn emit_cli_error(message: &str, fix: &str) {
    let err_json = json!({
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "status": "error",
        "error": message,
        "fix": fix,
        "next_actions": [
            {
                "id": "inspect_schema",
                "command": "mmm schema",
                "reason": "Inspect valid commands, flags, and enums."
            }
        ]
    });
    println!("{}", serde_json::to_string_pretty(&err_json).unwrap_or_default());
    eprintln!("MMM_ERROR: {message} | fix: {fix}");
}
