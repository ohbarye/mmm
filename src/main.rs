use clap::{Args, Parser, Subcommand, ValueEnum};
use mmm::analyzers::{run_analysis, AnalysisOptions, AnalysisResult};
use mmm::config::{discover_and_load, MmmConfig};
use mmm::git::{collect_diff_scope, DiffScope};
use mmm::model::{
    BaselineSnapshot, CheckReport, Finding, Layer, MetricDelta, NextAction, Pagination, ParamSpec,
    Severity, Summary, VerifyCommandResult, VerifyReport,
};
use mmm::output::{
    build_check_next_actions, generate_schema_json, generate_skill_markdown, render_check_human,
    render_check_json, render_check_jsonl, render_check_sarif, render_check_simple,
    render_verify_human, write_log_file, TOOL_NAME, TOOL_VERSION,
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
        filter_file: args.file,
        filter_symbol: args.symbol,
        filter_layer: args.layer,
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

    let (page_findings, pagination) =
        build_pagination(&result.filtered_findings, args.offset, args.limit);
    let next_actions = build_check_next_actions(
        &target_str,
        &result.summary,
        &pagination,
        &page_findings,
        args.diff.as_deref(),
    );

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

    let report = CheckReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        target: target_str,
        config_path: loaded_cfg.path.map(|p| p.to_string_lossy().to_string()),
        diff_base: args
            .diff
            .map(|d| if d.is_empty() { "WORKING_TREE".into() } else { d }),
        summary: result.summary.clone(),
        pagination,
        findings: page_findings,
        top_functions: result.top_functions.clone(),
        next_actions,
        log_path: log_path.clone(),
    };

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
        cache_path: None,
        top_cognitive: None,
        top_cyclomatic: None,
    }
}

fn build_baseline_snapshot(path: &Path, result: &AnalysisResult) -> BaselineSnapshot {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fingerprints: Vec<String> = result
        .all_findings
        .iter()
        .map(|f| {
            format!(
                "{}:{}:{}",
                f.rule_id,
                f.location.file,
                f.location.symbol.as_deref().unwrap_or("*")
            )
        })
        .collect();

    BaselineSnapshot {
        created_at_epoch_s: now_s,
        target: path.to_string_lossy().to_string(),
        total_findings: result.summary.total_findings,
        by_layer: result.summary.by_layer.clone(),
        by_severity: result.summary.by_severity.clone(),
        function_metrics: result.summary.function_metrics.clone(),
        graph_metrics: result.summary.graph_metrics.clone(),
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

    let snapshot = build_baseline_snapshot(&path, &result);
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
        "total_findings": snapshot.total_findings,
        "by_layer": snapshot.by_layer,
        "by_severity": snapshot.by_severity,
        "function_metrics": snapshot.function_metrics,
        "graph_metrics": snapshot.graph_metrics,
        "next_actions": [
            {
                "id": "verify_after_edits",
                "command": format!("mmm verify {target_str} --verify-cmd \"<test-command>\""),
                "reason": "After refactoring, execute the retention gate to confirm tests pass and exact metric/finding deltas did not regress."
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
    }
}

fn evaluate_baseline_delta(
    s: &Summary,
    b: &BaselineSnapshot,
    d: &MetricDelta,
    reasons: &mut Vec<String>,
) -> (bool, bool) {
    let local_improved =
        d.micro_findings < 0 || d.meso_findings < 0 || d.cognitive_sum < 0 || d.cyclomatic_sum < 0;
    let macro_regressed =
        d.macro_findings > 0 || d.dependency_cycles > 0 || d.sdp_violations > 0 || d.clone_clusters > 0;

    if local_improved && macro_regressed {
        reasons.push(format!(
            "Modular Mirage regression detected: local metrics improved (micro {:+}, meso {:+}, cognitive_sum {:+}) while macro structural findings increased (macro {:+}, cycles {:+}, sdp {:+}, clone_clusters {:+}).",
            d.micro_findings,
            d.meso_findings,
            d.cognitive_sum,
            d.macro_findings,
            d.dependency_cycles,
            d.sdp_violations,
            d.clone_clusters
        ));
        return (false, true);
    }
    if d.error_or_critical_findings > 0 {
        reasons.push(format!(
            "Error/critical findings increased by {:+} (baseline {} -> current {}).",
            d.error_or_critical_findings,
            err_crit_count(&b.by_severity),
            err_crit_count(&s.by_severity),
        ));
        return (false, false);
    }
    if macro_regressed {
        reasons.push(format!(
            "Macro structural findings regressed (macro {:+}, cycles {:+}, sdp {:+}, clone_clusters {:+}).",
            d.macro_findings, d.dependency_cycles, d.sdp_violations, d.clone_clusters
        ));
        return (false, false);
    }
    if d.total_findings > 0 {
        reasons.push(format!(
            "Total findings increased by {:+} (baseline {} -> current {}).",
            d.total_findings, b.total_findings, s.total_findings
        ));
        return (false, false);
    }
    (true, false)
}

fn build_verify_next_actions(
    accepted: bool,
    test_passed: bool,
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
                reason: "Pick the next highest-severity finding to improve.".into(),
                params: BTreeMap::new(),
            });
        }
    } else if !test_passed {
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
    } else {
        next_actions.push(NextAction {
            id: "inspect_macro_regression".into(),
            command: format!("mmm check {target_str} --layer macro"),
            reason: "Inspect newly introduced cross-file Modular Mirage findings before re-verifying.".into(),
            params: BTreeMap::new(),
        });
    }
    next_actions
}

struct VerifyOutcome {
    accepted: bool,
    mirage_regression_detected: bool,
    reasons: Vec<String>,
    delta: Option<MetricDelta>,
}

fn evaluate_verify_outcome(
    test_gate: &VerifyCommandResult,
    summary: &Summary,
    baseline_snap: Option<&BaselineSnapshot>,
    baseline_path: &Path,
) -> VerifyOutcome {
    let mut reasons = Vec::new();
    let mut accepted = true;
    let mut mirage_regression_detected = false;

    if !test_gate.passed {
        accepted = false;
        reasons.push(format!(
            "Test gate failed (exit code {}); revert or fix failing tests before continuing.",
            test_gate.exit_code
        ));
    }
    if summary.parse_errors > 0 {
        accepted = false;
        reasons.push(format!(
            "Syntax errors detected in {} file(s); refusing to accept broken syntax.",
            summary.parse_errors
        ));
    }

    let delta = baseline_snap.map(|b| {
        let d = compute_metric_delta(summary, b);
        let (delta_ok, mirage) = evaluate_baseline_delta(summary, b, &d, &mut reasons);
        if !delta_ok {
            accepted = false;
        }
        if mirage {
            mirage_regression_detected = true;
        }
        d
    });

    if baseline_snap.is_none() {
        reasons.push(format!(
            "No baseline found at '{}'; evaluated test gate and syntax gate only. Run `mmm snapshot` to enable exact-delta gating.",
            baseline_path.display()
        ));
    } else if accepted {
        reasons.push("Tests passed and exact metric/finding counts held or improved without Modular Mirage regression.".into());
    }

    VerifyOutcome {
        accepted,
        mirage_regression_detected,
        reasons,
        delta,
    }
}

fn format_verify_tail_summary(
    decision: &str,
    test_exit: i32,
    summary: &Summary,
    log_path: &str,
) -> String {
    format!(
        "MMM_VERIFY_{decision}: test_exit={test_exit} findings={} (micro={} meso={} macro={}) cycles={} clones={} log={log_path}",
        summary.total_findings,
        layer_count(&summary.by_layer, "micro"),
        layer_count(&summary.by_layer, "meso"),
        layer_count(&summary.by_layer, "macro"),
        summary.graph_metrics.dependency_cycles,
        summary.graph_metrics.clone_clusters,
    )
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

    let test_gate = execute_verify_command(&base_dir, &verify_cmd);
    let opts = default_analysis_options(loaded_cfg.config, use_git);
    let analysis = match run_analysis(&path, &opts) {
        Ok(r) => r,
        Err(err) => {
            emit_cli_error(&err, "Check target directory.");
            return ExitCode::from(1);
        }
    };

    let baseline_path = baseline.unwrap_or_else(|| base_dir.join(".mmm").join("baseline.json"));
    let baseline_snap: Option<BaselineSnapshot> = fs::read_to_string(&baseline_path)
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok());

    let outcome = evaluate_verify_outcome(
        &test_gate,
        &analysis.summary,
        baseline_snap.as_ref(),
        &baseline_path,
    );
    let decision = if outcome.accepted { "ACCEPT" } else { "REJECT" }.to_string();
    let target_str = path.to_string_lossy().to_string();
    let log_path = test_gate.log_path.clone();
    let next_actions = build_verify_next_actions(
        outcome.accepted,
        test_gate.passed,
        analysis.summary.total_findings,
        &target_str,
        &log_path,
    );
    let tail_summary = format_verify_tail_summary(
        &decision,
        test_gate.exit_code,
        &analysis.summary,
        &log_path,
    );

    let remaining_findings = analysis.summary.total_findings;
    let report = VerifyReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        decision,
        reasons: outcome.reasons,
        modular_mirage_regression_detected: outcome.mirage_regression_detected,
        test_gate,
        current_summary: analysis.summary,
        baseline: baseline_snap,
        delta: outcome.delta,
        remaining_findings,
        next_actions,
        tail_summary: tail_summary.clone(),
    };

    if human {
        print!("{}", render_verify_human(&report));
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
    }

    if !outcome.accepted {
        eprintln!("{tail_summary}");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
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
