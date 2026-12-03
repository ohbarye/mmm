use clap::{Args, Parser, Subcommand, ValueEnum};
use mmm::analyzers::{run_analysis, AnalysisOptions};
use mmm::config::discover_and_load;
use mmm::git::collect_diff_scope;
use mmm::model::{
    BaselineSnapshot, CheckReport, Layer, MetricDelta, NextAction, Pagination, ParamSpec, Severity,
    VerifyCommandResult, VerifyReport,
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
    /// Analyze target directory or file across Micro, Meso, Macro (Modular Mirage), and custom AST rules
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
    if !args.lang.is_empty() {
        cfg.languages = args.lang;
    }
    if !args.exclude_lang.is_empty() {
        cfg.exclude_languages.extend(args.exclude_lang);
    }
    if !args.exclude.is_empty() {
        cfg.exclude.extend(args.exclude);
    }
    if args.include_tests {
        cfg.include_tests = true;
    }
    if !args.boundary.is_empty() {
        cfg.isolated_boundaries.extend(args.boundary);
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
    let effective_fail_on = args.fail_on.or(cfg.thresholds.fail_on);

    let use_cache = (args.cache || cfg.cache) && !args.no_cache;
    let cache_path = if use_cache {
        let base_dir = if args.path.is_dir() {
            args.path.clone()
        } else {
            args.path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
        };
        Some(base_dir.join(".mmm").join("cache.json"))
    } else {
        None
    };

    let diff_scope = match &args.diff {
        Some(base_ref) => {
            let base_opt = if base_ref.is_empty() {
                None
            } else {
                Some(base_ref.as_str())
            };
            match collect_diff_scope(&args.path, base_opt) {
                Ok(ds) => Some(ds),
                Err(err) => {
                    emit_cli_error(&err, "Run inside a git repository or omit --diff.");
                    return ExitCode::from(1);
                }
            }
        }
        None => None,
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

    let total = result.filtered_findings.len();
    let effective_limit = args.limit.max(1);
    let page_findings: Vec<_> = result
        .filtered_findings
        .iter()
        .skip(args.offset)
        .take(effective_limit)
        .cloned()
        .collect();
    let returned = page_findings.len();
    let has_more = args.offset + returned < total;

    let summary_hint = if total == 0 {
        "Showing 0 of 0 findings.".to_string()
    } else if has_more {
        format!(
            "Showing {returned} of {total} findings (offset {}); pass --offset {} to retrieve the next page.",
            args.offset,
            args.offset + returned
        )
    } else {
        format!(
            "Showing {returned} of {total} findings (offset {}, end of list).",
            args.offset
        )
    };

    let pagination = Pagination {
        total,
        returned,
        offset: args.offset,
        limit: effective_limit,
        has_more,
        summary_hint,
    };

    let next_actions = build_check_next_actions(
        &target_str,
        &result.summary,
        &pagination,
        &page_findings,
        args.diff.as_deref(),
    );

    let cog_exceeded = args
        .max_cognitive
        .map(|max| result.max_cognitive_observed > max)
        .unwrap_or(false);
    let cyc_exceeded = args
        .max_cyclomatic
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
    let severity_exceeded = fail_on_count > 0;
    let has_parse_errors = result.summary.parse_errors > 0;
    let failed_gate = has_parse_errors || cog_exceeded || cyc_exceeded || severity_exceeded;

    let mut log_path = None;
    if failed_gate {
        // Keep `mmm check` 100% read-only on the target repo by writing fail logs to system temp dir
        let full_dump = serde_json::to_string_pretty(&result.filtered_findings).unwrap_or_default();
        let tmp_base = std::env::temp_dir().join("mmm-check");
        if let Ok(lp) = write_log_file(&tmp_base, "check", &full_dump) {
            log_path = Some(lp.to_string_lossy().to_string());
        }
    }

    let report = CheckReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        target: target_str,
        config_path: loaded_cfg.path.map(|p| p.to_string_lossy().to_string()),
        diff_base: args
            .diff
            .map(|d| if d.is_empty() { "WORKING_TREE".into() } else { d }),
        summary: result.summary,
        pagination,
        findings: page_findings,
        top_functions: result.top_functions,
        next_actions,
        log_path: log_path.clone(),
    };

    match args.format {
        OutputFormat::Json => println!("{}", render_check_json(&report, args.compact)),
        OutputFormat::Jsonl => println!("{}", render_check_jsonl(&report)),
        OutputFormat::Sarif => println!("{}", render_check_sarif(&report)),
        OutputFormat::Simple => print!("{}", render_check_simple(&report)),
        OutputFormat::Human => print!("{}", render_check_human(&report)),
    }

    if failed_gate {
        let mut fail_reasons = Vec::new();
        if has_parse_errors {
            fail_reasons.push(format!("parse_errors={}", report.summary.parse_errors));
        }
        if cog_exceeded {
            fail_reasons.push(format!(
                "max_cognitive={}>{}",
                result.max_cognitive_observed,
                args.max_cognitive.unwrap_or(0)
            ));
        }
        if cyc_exceeded {
            fail_reasons.push(format!(
                "max_cyclomatic={}>{}",
                result.max_cyclomatic_observed,
                args.max_cyclomatic.unwrap_or(0)
            ));
        }
        if severity_exceeded {
            let sev_label = format!("{:?}", effective_fail_on.unwrap_or(Severity::Error))
                .to_ascii_lowercase();
            fail_reasons.push(format!("severity>={sev_label} (count={fail_on_count})"));
        }
        eprintln!(
            "MMM_FAIL: {} | status={} | findings={} (error={}, warning={}) | log={}",
            fail_reasons.join(", "),
            report.summary.status,
            report.summary.total_findings,
            report.summary.by_severity.get("error").copied().unwrap_or(0),
            report.summary.by_severity.get("warning").copied().unwrap_or(0),
            log_path.unwrap_or_else(|| "none".into())
        );
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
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

    let opts = AnalysisOptions {
        config: loaded_cfg.config,
        use_git_history: use_git,
        diff_scope: None,
        context_lines: 0,
        filter_file: None,
        filter_symbol: None,
        filter_layer: None,
        cache_path: None,
        top_cognitive: None,
        top_cyclomatic: None,
    };

    let result = match run_analysis(&path, &opts) {
        Ok(r) => r,
        Err(err) => {
            emit_cli_error(&err, "Check that the target path exists.");
            return ExitCode::from(1);
        }
    };

    let out_path = out.unwrap_or_else(|| {
        let base = if path.is_dir() {
            path.as_path()
        } else {
            path.parent().unwrap_or_else(|| Path::new("."))
        };
        base.join(".mmm").join("baseline.json")
    });

    if let Some(parent) = out_path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        emit_cli_error(
            &format!("failed to create {}: {e}", parent.display()),
            "Check permissions.",
        );
        return ExitCode::from(1);
    }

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

    let snapshot = BaselineSnapshot {
        created_at_epoch_s: now_s,
        target: path.to_string_lossy().to_string(),
        total_findings: result.summary.total_findings,
        by_layer: result.summary.by_layer.clone(),
        by_severity: result.summary.by_severity.clone(),
        function_metrics: result.summary.function_metrics.clone(),
        graph_metrics: result.summary.graph_metrics.clone(),
        finding_fingerprints: fingerprints,
    };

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

fn run_verify(
    path: PathBuf,
    verify_cmd: String,
    baseline: Option<PathBuf>,
    config: Option<PathBuf>,
    no_config: bool,
    human: bool,
    use_git: bool,
) -> ExitCode {
    let base_dir = if path.is_dir() {
        path.clone()
    } else {
        path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    };

    let loaded_cfg = match discover_and_load(&path, config.as_deref(), no_config) {
        Ok(c) => c,
        Err(err) => {
            emit_cli_error(&err, "Fix syntax errors in mmm.toml or pass --no-config.");
            return ExitCode::from(1);
        }
    };

    let started = Instant::now();
    let cmd_out = Command::new("sh")
        .arg("-c")
        .arg(&verify_cmd)
        .current_dir(&base_dir)
        .output();

    let duration_ms = started.elapsed().as_millis();

    let (exit_code, passed, full_output, tail_output) = match cmd_out {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let mut combined = String::new();
            combined.push_str(&String::from_utf8_lossy(&out.stdout));
            if !out.stderr.is_empty() {
                if !combined.ends_with('\n') && !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            let all_lines: Vec<String> = combined.lines().map(str::to_string).collect();
            let tail_start = all_lines.len().saturating_sub(15);
            let tail = all_lines[tail_start..].to_vec();
            (code, out.status.success(), combined, tail)
        }
        Err(e) => {
            let msg = format!("failed to spawn verify-cmd: {e}");
            (-1, false, msg.clone(), vec![msg])
        }
    };

    let log_path = write_log_file(
        &base_dir,
        "verify",
        &format!("$ {verify_cmd}\nexit_code={exit_code}\n---\n{full_output}\n"),
    )
    .map(|p| p.to_string_lossy().to_string())
    .unwrap_or_else(|_| "unavailable".into());

    let test_gate = VerifyCommandResult {
        command: verify_cmd.clone(),
        exit_code,
        passed,
        duration_ms,
        tail_output,
        log_path: log_path.clone(),
    };

    let opts = AnalysisOptions {
        config: loaded_cfg.config,
        use_git_history: use_git,
        diff_scope: None,
        context_lines: 0,
        filter_file: None,
        filter_symbol: None,
        filter_layer: None,
        cache_path: None,
        top_cognitive: None,
        top_cyclomatic: None,
    };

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

    if analysis.summary.parse_errors > 0 {
        accepted = false;
        reasons.push(format!(
            "Syntax errors detected in {} file(s); refusing to accept broken syntax.",
            analysis.summary.parse_errors
        ));
    }

    let layer_count = |map: &BTreeMap<String, usize>, k: &str| -> isize {
        map.get(k).copied().unwrap_or(0) as isize
    };
    let err_crit_count = |map: &BTreeMap<String, usize>| -> isize {
        (map.get("error").copied().unwrap_or(0) + map.get("critical").copied().unwrap_or(0)) as isize
    };

    let delta = baseline_snap.as_ref().map(|b| {
        let s = &analysis.summary;
        let d_total = s.total_findings as isize - b.total_findings as isize;
        let d_micro = layer_count(&s.by_layer, "micro") - layer_count(&b.by_layer, "micro");
        let d_meso = layer_count(&s.by_layer, "meso") - layer_count(&b.by_layer, "meso");
        let d_macro = layer_count(&s.by_layer, "macro") - layer_count(&b.by_layer, "macro");
        let d_err_crit = err_crit_count(&s.by_severity) - err_crit_count(&b.by_severity);
        let d_cog_sum = s.function_metrics.cognitive_complexity.sum as isize
            - b.function_metrics.cognitive_complexity.sum as isize;
        let d_cog_max = s.function_metrics.cognitive_complexity.max as isize
            - b.function_metrics.cognitive_complexity.max as isize;
        let d_cyc_sum = s.function_metrics.cyclomatic_complexity.sum as isize
            - b.function_metrics.cyclomatic_complexity.sum as isize;
        let d_cyc_max = s.function_metrics.cyclomatic_complexity.max as isize
            - b.function_metrics.cyclomatic_complexity.max as isize;
        let d_cycles = s.graph_metrics.dependency_cycles as isize
            - b.graph_metrics.dependency_cycles as isize;
        let d_cross_cycles = s.graph_metrics.cross_layer_cycles as isize
            - b.graph_metrics.cross_layer_cycles as isize;
        let d_sdp = s.graph_metrics.sdp_violations as isize
            - b.graph_metrics.sdp_violations as isize;
        let d_clones = s.graph_metrics.clone_clusters as isize
            - b.graph_metrics.clone_clusters as isize;
        let d_cloned_fns = s.graph_metrics.cloned_functions as isize
            - b.graph_metrics.cloned_functions as isize;

        let local_improved = d_micro < 0 || d_meso < 0 || d_cog_sum < 0 || d_cyc_sum < 0;
        let macro_regressed =
            d_macro > 0 || d_cycles > 0 || d_sdp > 0 || d_clones > 0;

        if local_improved && macro_regressed {
            mirage_regression_detected = true;
            accepted = false;
            reasons.push(format!(
                "Modular Mirage regression detected: local metrics improved (micro {:+}, meso {:+}, cognitive_sum {:+}) while macro structural findings increased (macro {:+}, cycles {:+}, sdp {:+}, clone_clusters {:+}).",
                d_micro, d_meso, d_cog_sum, d_macro, d_cycles, d_sdp, d_clones
            ));
        } else if d_err_crit > 0 {
            accepted = false;
            reasons.push(format!(
                "Error/critical findings increased by {:+} (baseline {} -> current {}).",
                d_err_crit,
                err_crit_count(&b.by_severity),
                err_crit_count(&s.by_severity),
            ));
        } else if macro_regressed {
            accepted = false;
            reasons.push(format!(
                "Macro structural findings regressed (macro {:+}, cycles {:+}, sdp {:+}, clone_clusters {:+}).",
                d_macro, d_cycles, d_sdp, d_clones
            ));
        } else if d_total > 0 {
            accepted = false;
            reasons.push(format!(
                "Total findings increased by {:+} (baseline {} -> current {}).",
                d_total, b.total_findings, s.total_findings
            ));
        }

        MetricDelta {
            total_findings: d_total,
            micro_findings: d_micro,
            meso_findings: d_meso,
            macro_findings: d_macro,
            error_or_critical_findings: d_err_crit,
            cognitive_sum: d_cog_sum,
            cognitive_max: d_cog_max,
            cyclomatic_sum: d_cyc_sum,
            cyclomatic_max: d_cyc_max,
            dependency_cycles: d_cycles,
            cross_layer_cycles: d_cross_cycles,
            sdp_violations: d_sdp,
            clone_clusters: d_clones,
            cloned_functions: d_cloned_fns,
        }
    });

    if baseline_snap.is_none() {
        reasons.push(format!(
            "No baseline found at '{}'; evaluated test gate and syntax gate only. Run `mmm snapshot` to enable exact-delta gating.",
            baseline_path.display()
        ));
    } else if accepted {
        reasons.push("Tests passed and exact metric/finding counts held or improved without Modular Mirage regression.".into());
    }

    let decision = if accepted { "ACCEPT" } else { "REJECT" }.to_string();
    let target_str = path.to_string_lossy().to_string();

    let mut next_actions = Vec::new();
    if accepted {
        next_actions.push(NextAction {
            id: "update_baseline".into(),
            command: format!("mmm snapshot {target_str}"),
            reason: "Promote accepted state as the new baseline for the next iteration.".into(),
            params: BTreeMap::new(),
        });
        if analysis.summary.total_findings > 0 {
            next_actions.push(NextAction {
                id: "next_refactor_target".into(),
                command: format!("mmm check {target_str} --limit 10"),
                reason: "Pick the next highest-severity finding to improve.".into(),
                params: BTreeMap::new(),
            });
        }
    } else if !test_gate.passed {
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

    let tail_summary = format!(
        "MMM_VERIFY_{}: test_exit={} findings={} (micro={} meso={} macro={}) cycles={} clones={} log={}",
        decision,
        test_gate.exit_code,
        analysis.summary.total_findings,
        layer_count(&analysis.summary.by_layer, "micro"),
        layer_count(&analysis.summary.by_layer, "meso"),
        layer_count(&analysis.summary.by_layer, "macro"),
        analysis.summary.graph_metrics.dependency_cycles,
        analysis.summary.graph_metrics.clone_clusters,
        log_path
    );

    let remaining_findings = analysis.summary.total_findings;
    let report = VerifyReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        decision: decision.clone(),
        reasons,
        modular_mirage_regression_detected: mirage_regression_detected,
        test_gate,
        current_summary: analysis.summary,
        baseline: baseline_snap,
        delta,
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

    if !accepted {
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
