pub mod macro_layer;
pub mod meso;
pub mod micro;
pub mod state;

use crate::cache::{hash_str, AnalysisCache, CachedFileAnalysis, CachedFunctionCloneInfo};
use crate::config::MmmConfig;
use crate::git::{collect_git_history, DiffScope};
use crate::model::{
    Axis, ContextLine, DiffSummary, Distribution, Finding, FunctionMetrics, FunctionMetricsSummary,
    GraphMetricsSummary, Layer, Location, Severity, StateMetricsSummary, Summary,
};
use crate::uast::{parse_file, SourceLang};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use rayon::prelude::*;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    pub config: MmmConfig,
    pub use_git_history: bool,
    pub diff_scope: Option<DiffScope>,
    pub context_lines: usize,
    pub filter_file: Option<String>,
    pub filter_symbol: Option<String>,
    pub filter_layer: Option<Layer>,
    pub filter_axis: Option<Axis>,
    pub cache_path: Option<PathBuf>,
    pub top_cognitive: Option<usize>,
    pub top_cyclomatic: Option<usize>,
}

pub struct AnalysisResult {
    pub summary: Summary,
    pub all_findings: Vec<Finding>,
    pub filtered_findings: Vec<Finding>,
    pub top_functions: Vec<FunctionMetrics>,
    pub max_cognitive_observed: usize,
    pub max_cyclomatic_observed: usize,
}

struct DiscoveredFile {
    rel_path: String,
    abs_path: String,
    lang: SourceLang,
    source: String,
    content_hash: u64,
}

const IGNORED_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".git",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    ".mmm",
    "vendor",
    ".bundle",
];

fn discover_source_files(
    canonical: &Path,
    opts: &AnalysisOptions,
    allowed_langs: &HashSet<SourceLang>,
    exclude_globs: &GlobSet,
) -> Result<(Vec<DiscoveredFile>, HashMap<String, String>), String> {
    let mut discovered = Vec::new();
    let mut file_sources: HashMap<String, String> = HashMap::new();

    if canonical.is_file() {
        if let Some(lang) = SourceLang::from_path(canonical)
            && allowed_langs.contains(&lang)
        {
            let source = fs::read_to_string(canonical)
                .map_err(|e| format!("failed to read {}: {e}", canonical.display()))?;
            let rel = canonical
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string();
            let ch = hash_str(&source);
            file_sources.insert(rel.clone(), source.clone());
            discovered.push(DiscoveredFile {
                rel_path: rel,
                abs_path: canonical.to_string_lossy().to_string(),
                lang,
                source,
                content_hash: ch,
            });
        }
        return Ok((discovered, file_sources));
    }

    let walker = WalkBuilder::new(canonical)
        .hidden(true)
        .git_ignore(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_str().unwrap_or("");
            !IGNORED_DIRS.contains(&name)
        })
        .build();

    for dent in walker.flatten() {
        let path = dent.path();
        if !path.is_file() {
            continue;
        }
        let Some(lang) = SourceLang::from_path(path) else { continue };
        if !allowed_langs.contains(&lang) {
            continue;
        }
        let rel = path
            .strip_prefix(canonical)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if (!opts.config.include_tests && is_default_excluded_non_prod(&rel)) || exclude_globs.is_match(&rel) {
            continue;
        }
        let Ok(source) = fs::read_to_string(path) else { continue };
        let ch = hash_str(&source);
        file_sources.insert(rel.clone(), source.clone());
        discovered.push(DiscoveredFile {
            rel_path: rel,
            abs_path: path.to_string_lossy().to_string(),
            lang,
            source,
            content_hash: ch,
        });
    }

    discovered.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok((discovered, file_sources))
}

fn build_parse_error_finding(uf: &crate::uast::UFile) -> Finding {
    let first_err = uf.error_lines.first().copied().unwrap_or(1);
    let mut metrics = BTreeMap::new();
    metrics.insert("error_lines".into(), json!(uf.error_lines));
    Finding {
        id: format!("syntax-{}", uf.rel_path),
        rule_id: "parse-error".into(),
        layer: Layer::Syntax,
        axis: Axis::Correctness,
        severity: Severity::Critical,
        message: format!(
            "Parser ({}) detected syntax errors in '{}' (lines {:?}); refusing to score as clean code.",
            if uf.lang == SourceLang::Ruby { "ruby-prism" } else { "tree-sitter" },
            uf.rel_path,
            uf.error_lines
        ),
        fix_hint: format!(
            "Fix syntax error around line {} in '{}' and re-run mmm check.",
            first_err, uf.rel_path
        ),
        location: Location {
            file: uf.rel_path.clone(),
            start_line: first_err,
            end_line: first_err,
            symbol: None,
        },
        related_locations: Vec::new(),
        metrics,
        context: Vec::new(),
        in_diff: false,
    }
}

fn analyze_discovered_file(
    df: &DiscoveredFile,
    opts: &AnalysisOptions,
    config_hash: u64,
    prev_cache: &AnalysisCache,
    cache_hits: &AtomicUsize,
) -> Option<CachedFileAnalysis> {
    if opts.cache_path.is_some()
        && let Some(entry) = prev_cache.entries.get(&df.rel_path)
        && entry.content_hash == df.content_hash
        && entry.config_hash == config_hash
    {
        cache_hits.fetch_add(1, Ordering::Relaxed);
        return Some(entry.clone());
    }

    let uf = parse_file(
        df.rel_path.clone(),
        df.abs_path.clone(),
        df.lang,
        df.source.clone(),
    )
    .ok()?;

    let mut per_file_findings = Vec::new();
    if uf.has_syntax_error {
        per_file_findings.push(build_parse_error_finding(&uf));
    }

    let (micro_findings, function_metrics) =
        micro::analyze_file_micro(&uf, &opts.config.thresholds);
    per_file_findings.extend(micro_findings);
    per_file_findings.extend(meso::analyze_file_meso(&uf, &opts.config.thresholds));

    let clone_candidates: Vec<CachedFunctionCloneInfo> = uf
        .functions
        .iter()
        .map(|f| CachedFunctionCloneInfo {
            name: f.name.clone(),
            start_line: f.span.start_line,
            end_line: f.span.end_line,
            effective_lines: f.effective_lines,
            ast_node_count: f.ast_node_count,
            has_control_flow: f.has_control_flow,
            normalized_hash: f.normalized_hash,
            shingles: macro_layer::build_shingles_vec(&f.body_fingerprint_tokens),
        })
        .collect();

    Some(CachedFileAnalysis {
        content_hash: df.content_hash,
        config_hash,
        rel_path: uf.rel_path,
        lang: uf.lang,
        line_count: uf.line_count,
        has_syntax_error: uf.has_syntax_error,
        error_lines: uf.error_lines,
        imports: uf.imports,
        suppressions: uf.suppressions,
        functions_count: uf.functions.len(),
        first_function_name: uf.functions.first().map(|f| f.name.clone()),
        clone_candidates,
        function_metrics,
        per_file_findings,
        defined_types: uf.defined_types,
        superclasses: uf.superclasses,
        superclass_imports: uf.superclass_imports,
        mixin_imports: uf.mixin_imports,
        is_module_only: uf.is_module_only,
        state_facts: uf.state_facts,
    })
}

fn run_parallel_file_analysis(
    discovered: &[DiscoveredFile],
    opts: &AnalysisOptions,
    config_hash: u64,
    prev_cache: &AnalysisCache,
    cache_hits: &AtomicUsize,
) -> Result<Vec<CachedFileAnalysis>, String> {
    let analyze_one = |df: &DiscoveredFile| {
        analyze_discovered_file(df, opts, config_hash, prev_cache, cache_hits)
    };
    let mut analyzed: Vec<CachedFileAnalysis> = if opts.config.jobs > 0 {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(opts.config.jobs)
            .build()
            .map_err(|e| format!("failed to build thread pool: {e}"))?;
        pool.install(|| discovered.par_iter().filter_map(analyze_one).collect())
    } else {
        discovered.par_iter().filter_map(analyze_one).collect()
    };
    analyzed.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(analyzed)
}

fn apply_suppressions_and_overrides(
    raw_findings: Vec<Finding>,
    supp_by_file: &HashMap<&str, &[crate::uast::Suppression]>,
    config: &MmmConfig,
) -> (Vec<Finding>, usize) {
    let mut suppressed = 0usize;
    let mut out = Vec::with_capacity(raw_findings.len());
    for mut f in raw_findings {
        if f.layer != Layer::Syntax {
            if let Some(supps) = supp_by_file.get(f.location.file.as_str())
                && supps.iter().any(|s| s.matches(f.location.start_line, &f.rule_id))
            {
                suppressed += 1;
                continue;
            }
            let Some(eff_sev) = config.resolve_rule_severity(&f.rule_id, f.severity) else {
                suppressed += 1;
                continue;
            };
            f.severity = eff_sev;
        }
        out.push(f);
    }
    (out, suppressed)
}

fn mark_diff_and_sort_findings(
    all_findings: &mut [Finding],
    diff_scope: Option<&DiffScope>,
    file_sources: &HashMap<String, String>,
    context_lines: usize,
) {
    if let Some(diff) = diff_scope {
        for f in all_findings.iter_mut() {
            let main_hit = diff.contains_span(&f.location.file, f.location.start_line, f.location.end_line)
                || (f.layer == Layer::Macro && diff.touches_file(&f.location.file));
            let rel_hit = f.related_locations.iter().any(|rl| diff.touches_file(&rl.file));
            f.in_diff = main_hit || rel_hit;
        }
    }

    // Sort by (in_diff, axis_priority [Correctness > State > Coupling > Complexity > Code],
    // severity, layer, rule_id) so higher-priority axes always surface first while raw metrics
    // with incompatible units are only compared within the same rule.
    all_findings.sort_by(|a, b| {
        b.in_diff
            .cmp(&a.in_diff)
            .then_with(|| b.axis.priority().cmp(&a.axis.priority()))
            .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
            .then_with(|| b.layer.priority().cmp(&a.layer.priority()))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| {
                primary_metric_sort_key(b)
                    .partial_cmp(&primary_metric_sort_key(a))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
    });

    if context_lines > 0 {
        for f in all_findings.iter_mut() {
            if let Some(src) = file_sources.get(&f.location.file) {
                f.context = slice_context(src, f.location.start_line, f.location.end_line, context_lines);
            }
        }
    }
}

fn matches_finding_filters(f: &Finding, opts: &AnalysisOptions) -> bool {
    if opts.diff_scope.is_some() && !f.in_diff {
        return false;
    }
    if opts.filter_layer.is_some_and(|layer| f.layer != layer) {
        return false;
    }
    if opts.filter_axis.is_some_and(|axis| f.axis != axis) {
        return false;
    }
    if let Some(file_pat) = &opts.filter_file {
        let main_match = f.location.file.contains(file_pat.as_str());
        let rel_match = f.related_locations.iter().any(|r| r.file.contains(file_pat.as_str()));
        if !main_match && !rel_match {
            return false;
        }
    }
    if let Some(sym_pat) = &opts.filter_symbol {
        let sym_match = f
            .location
            .symbol
            .as_deref()
            .is_some_and(|s| s.contains(sym_pat.as_str()));
        if !sym_match {
            return false;
        }
    }
    true
}

fn select_top_functions(
    mut all_fn_metrics: Vec<FunctionMetrics>,
    top_cognitive: Option<usize>,
    top_cyclomatic: Option<usize>,
) -> Vec<FunctionMetrics> {
    if let Some(n) = top_cognitive {
        all_fn_metrics.sort_by(|a, b| {
            b.cognitive
                .cmp(&a.cognitive)
                .then_with(|| b.cyclomatic.cmp(&a.cyclomatic))
                .then_with(|| a.file.cmp(&b.file))
        });
        all_fn_metrics.truncate(n);
        all_fn_metrics
    } else if let Some(n) = top_cyclomatic {
        all_fn_metrics.sort_by(|a, b| {
            b.cyclomatic
                .cmp(&a.cyclomatic)
                .then_with(|| b.cognitive.cmp(&a.cognitive))
                .then_with(|| a.file.cmp(&b.file))
        });
        all_fn_metrics.truncate(n);
        all_fn_metrics
    } else {
        Vec::new()
    }
}

fn compute_diff_summary(all_findings: &[Finding]) -> DiffSummary {
    let mut by_layer: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut count = 0usize;
    for f in all_findings.iter().filter(|f| f.in_diff) {
        count += 1;
        *by_layer.entry(f.layer.as_str().to_string()).or_insert(0) += 1;
        let sev_key = format!("{:?}", f.severity).to_ascii_lowercase();
        *by_severity.entry(sev_key).or_insert(0) += 1;
    }
    DiffSummary {
        findings_in_diff: count,
        by_layer,
        by_severity,
    }
}

struct PerFileRollup<'a> {
    raw_findings: Vec<Finding>,
    all_fn_metrics: Vec<FunctionMetrics>,
    parse_errors: usize,
    total_functions: usize,
    supp_by_file: HashMap<&'a str, &'a [crate::uast::Suppression]>,
}

fn collect_per_file_rollup<'a>(
    analyzed_files: &'a [CachedFileAnalysis],
    inheritance: &macro_layer::InheritanceIndex,
) -> PerFileRollup<'a> {
    let mut raw_findings = Vec::new();
    let mut all_fn_metrics = Vec::new();
    let mut parse_errors = 0usize;
    let mut total_functions = 0usize;
    let mut supp_by_file = HashMap::new();

    for af in analyzed_files {
        total_functions += af.functions_count;
        parse_errors += usize::from(af.has_syntax_error);
        supp_by_file.insert(af.rel_path.as_str(), af.suppressions.as_slice());
        all_fn_metrics.extend(af.function_metrics.clone());
        let is_inherited_base = inheritance.is_inherited_or_mixed_in(&af.rel_path);
        for f in &af.per_file_findings {
            let skip_abstract = is_inherited_base
                && f.rule_id == "ai-slop-stub"
                && f.metrics.get("abstract_candidate") == Some(&json!(true));
            if !skip_abstract {
                raw_findings.push(f.clone());
            }
        }
    }

    PerFileRollup {
        raw_findings,
        all_fn_metrics,
        parse_errors,
        total_functions,
        supp_by_file,
    }
}

pub fn compute_config_hash(cfg: &MmmConfig) -> u64 {
    let payload = json!({
        "languages": cfg.languages,
        "exclude_languages": cfg.exclude_languages,
        "exclude": cfg.exclude,
        "include_tests": cfg.include_tests,
        "isolated_boundaries": cfg.isolated_boundaries,
        "thresholds": cfg.thresholds,
        "rules": cfg.rules,
    });
    hash_str(&payload.to_string())
}

pub fn compute_config_hash_hex(cfg: &MmmConfig) -> String {
    format!("{:016x}", compute_config_hash(cfg))
}

struct FindingTallies {
    by_layer: BTreeMap<String, usize>,
    by_axis: BTreeMap<String, usize>,
    by_severity: BTreeMap<String, usize>,
    by_rule: BTreeMap<String, usize>,
}

fn tally_finding_buckets(findings: &[Finding]) -> FindingTallies {
    let mut by_layer = BTreeMap::new();
    let mut by_axis = BTreeMap::new();
    let mut by_severity = BTreeMap::new();
    let mut by_rule = BTreeMap::new();
    for f in findings {
        *by_layer.entry(f.layer.as_str().to_string()).or_insert(0) += 1;
        *by_axis.entry(f.axis.as_str().to_string()).or_insert(0) += 1;
        let sev_key = format!("{:?}", f.severity).to_ascii_lowercase();
        *by_severity.entry(sev_key).or_insert(0) += 1;
        *by_rule.entry(f.rule_id.clone()).or_insert(0) += 1;
    }
    FindingTallies {
        by_layer,
        by_axis,
        by_severity,
        by_rule,
    }
}

fn save_analysis_cache(cache_path: Option<&Path>, analyzed_files: &[CachedFileAnalysis]) {
    let Some(cp) = cache_path else {
        return;
    };
    let mut new_cache = AnalysisCache::default();
    for f in analyzed_files {
        new_cache.entries.insert(f.rel_path.clone(), f.clone());
    }
    let _ = new_cache.save(cp);
}

struct SummaryCounters {
    files_analyzed: usize,
    functions_analyzed: usize,
    parse_errors: usize,
    suppressed_findings: usize,
    cache_hits: usize,
    has_diff_scope: bool,
}

fn build_analysis_summary(
    counters: SummaryCounters,
    all_findings: &[Finding],
    filtered_findings: &[Finding],
    function_metrics: FunctionMetricsSummary,
    graph_metrics: GraphMetricsSummary,
    state_metrics: StateMetricsSummary,
) -> Summary {
    let tallies = tally_finding_buckets(filtered_findings);
    let diff = counters
        .has_diff_scope
        .then(|| compute_diff_summary(all_findings));
    let status = if counters.parse_errors > 0 {
        "syntax_error"
    } else if filtered_findings.is_empty() {
        "clean"
    } else {
        "issues_found"
    }
    .to_string();

    Summary {
        files_analyzed: counters.files_analyzed,
        functions_analyzed: counters.functions_analyzed,
        parse_errors: counters.parse_errors,
        suppressed_findings: counters.suppressed_findings,
        cache_hits: counters.cache_hits,
        total_findings: filtered_findings.len(),
        by_layer: tallies.by_layer,
        by_axis: tallies.by_axis,
        by_severity: tallies.by_severity,
        by_rule: tallies.by_rule,
        function_metrics,
        graph_metrics,
        state_metrics,
        diff,
        status,
    }
}

pub fn run_analysis(target: &Path, opts: &AnalysisOptions) -> Result<AnalysisResult, String> {
    let canonical = fs::canonicalize(target)
        .map_err(|e| format!("failed to access target '{}': {e}", target.display()))?;
    let allowed_langs = resolve_allowed_languages(&opts.config)?;
    let exclude_globs = build_exclude_globs(&opts.config.exclude)?;
    let (discovered, file_sources) =
        discover_source_files(&canonical, opts, &allowed_langs, &exclude_globs)?;

    let config_hash = compute_config_hash(&opts.config);
    let prev_cache = opts
        .cache_path
        .as_deref()
        .map(AnalysisCache::load)
        .unwrap_or_default();
    let cache_hits_counter = AtomicUsize::new(0);
    let analyzed_files = run_parallel_file_analysis(
        &discovered,
        opts,
        config_hash,
        &prev_cache,
        &cache_hits_counter,
    )?;
    save_analysis_cache(opts.cache_path.as_deref(), &analyzed_files);

    let ruby_sources: Vec<(&str, &str)> = discovered
        .iter()
        .filter(|df| df.lang == SourceLang::Ruby)
        .map(|df| (df.rel_path.as_str(), df.source.as_str()))
        .collect();
    let rubydex_facts =
        crate::rubydex_adapter::analyze_ruby_workspace(&ruby_sources, opts.config.jobs);

    let inheritance = macro_layer::build_inheritance_index(&analyzed_files, &rubydex_facts);
    let mut rollup = collect_per_file_rollup(&analyzed_files, &inheritance);

    let git_signals = (opts.use_git_history && canonical.is_dir())
        .then(|| collect_git_history(&canonical, 500))
        .flatten();
    let mut macro_out = macro_layer::analyze_macro(
        &analyzed_files,
        &opts.config.thresholds,
        &opts.config.isolated_boundaries,
        git_signals.as_ref(),
        &inheritance,
        &rubydex_facts,
    );
    rollup.raw_findings.extend(std::mem::take(&mut macro_out.findings));

    let state_out = state::analyze_state(&analyzed_files, &rubydex_facts);
    rollup.raw_findings.extend(state_out.findings);

    let (mut all_findings, suppressed_findings) =
        apply_suppressions_and_overrides(rollup.raw_findings, &rollup.supp_by_file, &opts.config);
    mark_diff_and_sort_findings(
        &mut all_findings,
        opts.diff_scope.as_ref(),
        &file_sources,
        opts.context_lines,
    );

    let graph_metrics = compute_graph_metrics(&all_findings, macro_out);
    let filtered_findings: Vec<Finding> = all_findings
        .iter()
        .filter(|f| matches_finding_filters(f, opts))
        .cloned()
        .collect();

    let function_metrics = compute_function_metrics_summary(&rollup.all_fn_metrics);
    let max_cognitive_observed = function_metrics.cognitive_complexity.max;
    let max_cyclomatic_observed = function_metrics.cyclomatic_complexity.max;
    let top_functions = select_top_functions(
        rollup.all_fn_metrics,
        opts.top_cognitive,
        opts.top_cyclomatic,
    );
    let summary = build_analysis_summary(
        SummaryCounters {
            files_analyzed: analyzed_files.len(),
            functions_analyzed: rollup.total_functions,
            parse_errors: rollup.parse_errors,
            suppressed_findings,
            cache_hits: cache_hits_counter.load(Ordering::Relaxed),
            has_diff_scope: opts.diff_scope.is_some(),
        },
        &all_findings,
        &filtered_findings,
        function_metrics,
        graph_metrics,
        state_out.summary,
    );

    Ok(AnalysisResult {
        summary,
        all_findings,
        filtered_findings,
        top_functions,
        max_cognitive_observed,
        max_cyclomatic_observed,
    })
}

fn resolve_allowed_languages(cfg: &MmmConfig) -> Result<HashSet<SourceLang>, String> {
    let mut set: HashSet<SourceLang> = if cfg.languages.is_empty() {
        SourceLang::ALL.iter().copied().collect()
    } else {
        let mut s = HashSet::new();
        for name in &cfg.languages {
            let lang = SourceLang::from_name_or_alias(name).ok_or_else(|| {
                format!(
                    "unknown language '{}' (supported: ruby/rb, typescript/ts, tsx, javascript/js, python/py, rust/rs)",
                    name
                )
            })?;
            s.insert(lang);
        }
        s
    };

    for excl in &cfg.exclude_languages {
        let lang = SourceLang::from_name_or_alias(excl)
            .ok_or_else(|| format!("unknown excluded language '{}'", excl))?;
        set.remove(&lang);
    }

    Ok(set)
}

fn build_exclude_globs(patterns: &[String]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|e| format!("invalid --exclude glob '{pat}': {e}"))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build exclude globset: {e}"))
}

fn is_default_excluded_non_prod(rel: &str) -> bool {
    rel.starts_with("spec/")
        || rel.starts_with("test/")
        || rel.starts_with("tests/")
        || rel.starts_with("db/migrate/")
        || rel.starts_with("db/schemata/")
        || rel == "db/schema.rb"
        || rel == "db/seeds.rb"
        || rel.ends_with(".schema.rb")
        || rel.contains("/spec/")
        || rel.contains("/__tests__/")
        || rel.ends_with("_spec.rb")
        || rel.ends_with("_test.rb")
        || rel.ends_with(".spec.ts")
        || rel.ends_with(".test.ts")
        || rel.ends_with(".spec.tsx")
        || rel.ends_with(".test.tsx")
        || rel.ends_with(".spec.js")
        || rel.ends_with(".test.js")
}

/// Purely objective tie-breaker for ordering findings of the same severity:
/// reads the finding's own primary measured metric without inventing a synthetic score.
fn primary_metric_sort_key(f: &Finding) -> f64 {
    for key in [
        "cognitive_complexity",
        "cyclomatic_complexity",
        "branch_count",
        "effective_lines",
        "cluster_size",
        "cross_method_flow_fields",
        "write_sites",
        "recent_commits",
        "count",
    ] {
        if let Some(v) = f.metrics.get(key).and_then(|v| v.as_f64()) {
            return v;
        }
    }
    if let (Some(dst_i), Some(src_i)) = (
        f.metrics.get("target_instability").and_then(|v| v.as_f64()),
        f.metrics.get("source_instability").and_then(|v| v.as_f64()),
    ) {
        return dst_i - src_i;
    }
    if let Some(v) = f
        .metrics
        .get("jaccard")
        .or_else(|| f.metrics.get("coupling_ratio"))
        .or_else(|| f.metrics.get("churn_ratio"))
        .and_then(|v| v.as_f64())
    {
        return v;
    }
    0.0
}

fn compute_graph_metrics(
    findings: &[Finding],
    macro_out: macro_layer::MacroAnalysisOutput,
) -> GraphMetricsSummary {
    let package_cycles_count = macro_out.package_cycles.len();
    let package_cycle_packages: usize = macro_out
        .package_cycles
        .iter()
        .map(|pc| pc.packages.len())
        .sum();
    let mut gm = GraphMetricsSummary {
        internal_edges: macro_out.internal_edges,
        max_fan_out: macro_out.max_fan_out,
        p90_fan_out: macro_out.p90_fan_out,
        package_cycles_count,
        package_cycle_packages,
        package_cycles: macro_out.package_cycles,
        packages: macro_out.packages,
        ..GraphMetricsSummary::default()
    };
    for f in findings {
        match f.rule_id.as_str() {
            "dependency-cycle" => {
                let clen = f
                    .metrics
                    .get("cycle_length")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2) as usize;
                gm.dependency_cycles += 1;
                gm.dependency_cycle_files += clen;
                if f.metrics.get("cross_layer").and_then(|v| v.as_bool()) == Some(true) {
                    gm.cross_layer_cycles += 1;
                    gm.cross_layer_cycle_files += clen;
                }
            }
            "unstable-dependency" => {
                gm.sdp_violations += 1;
            }
            "cross-file-duplicate-ast" => {
                gm.clone_clusters += 1;
                gm.cloned_functions += f
                    .metrics
                    .get("cluster_size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2) as usize;
            }
            "git-cochange-coupling" => {
                gm.cochange_pairs += 1;
            }
            "git-short-term-churn" => {
                gm.churn_hotspots += 1;
            }
            _ => {}
        }
    }
    gm
}

fn compute_function_metrics_summary(metrics: &[FunctionMetrics]) -> FunctionMetricsSummary {
    let mut cog: Vec<usize> = metrics.iter().map(|m| m.cognitive).collect();
    let mut cyc: Vec<usize> = metrics.iter().map(|m| m.cyclomatic).collect();
    let cyclomatic_branch_sum: usize = metrics.iter().map(|m| m.cyclomatic.saturating_sub(1)).sum();
    let mut nest: Vec<usize> = metrics.iter().map(|m| m.max_nesting).collect();
    let mut lines: Vec<usize> = metrics.iter().map(|m| m.effective_lines).collect();
    FunctionMetricsSummary {
        cognitive_complexity: compute_distribution(&mut cog),
        cyclomatic_complexity: compute_distribution(&mut cyc),
        cyclomatic_branch_sum,
        nesting_depth: compute_distribution(&mut nest),
        effective_lines: compute_distribution(&mut lines),
    }
}

fn compute_distribution(values: &mut [usize]) -> Distribution {
    if values.is_empty() {
        return Distribution::default();
    }
    values.sort_unstable();
    let n = values.len();
    let sum: usize = values.iter().sum();
    let mean = ((sum as f64 / n as f64) * 100.0).round() / 100.0;
    let pct = |p: usize| -> usize {
        // Nearest-rank percentile (1-indexed ceil(p/100 * N))
        let rank = (p * n).div_ceil(100).clamp(1, n);
        values[rank - 1]
    };
    Distribution {
        sum,
        mean,
        median: pct(50),
        p90: pct(90),
        p95: pct(95),
        max: values[n - 1],
    }
}

fn slice_context(source: &str, start_line: usize, end_line: usize, radius: usize) -> Vec<ContextLine> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let lo = start_line.saturating_sub(radius).max(1);
    let capped_end = end_line.min(start_line + 11);
    let hi = (capped_end + radius).min(lines.len());
    let mut out = Vec::new();
    for ln in lo..=hi {
        out.push(ContextLine {
            line: ln,
            text: lines[ln - 1].to_string(),
            highlight: ln >= start_line && ln <= capped_end,
        });
    }
    out
}
