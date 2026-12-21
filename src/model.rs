use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Axis {
    State,
    Coupling,
    #[default]
    Complexity,
    Code,
    Correctness,
}

impl Axis {
    pub fn as_str(&self) -> &'static str {
        match self {
            Axis::State => "state",
            Axis::Coupling => "coupling",
            Axis::Complexity => "complexity",
            Axis::Code => "code",
            Axis::Correctness => "correctness",
        }
    }

    pub fn priority(&self) -> u8 {
        match self {
            Axis::Correctness => 5,
            Axis::State => 4,
            Axis::Coupling => 3,
            Axis::Complexity => 2,
            Axis::Code => 1,
        }
    }
}

pub fn rule_axis(rule_id: &str) -> Axis {
    match rule_id {
        "mutable-instance-state" | "cross-file-mutable-state" | "shared-mutable-state" => {
            Axis::State
        }
        "dependency-cycle" | "unstable-dependency" | "git-cochange-coupling" => Axis::Coupling,
        "cognitive-complexity"
        | "cyclomatic-complexity"
        | "complex-boolean-condition"
        | "too-many-branches"
        | "git-short-term-churn" => Axis::Complexity,
        "long-method" | "cross-file-duplicate-ast" => Axis::Code,
        "parse-error" | "ai-slop-stub" => Axis::Correctness,
        _ => Axis::Complexity,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Micro,
    Meso,
    Macro,
    Syntax,
}

impl Layer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Layer::Micro => "micro",
            Layer::Meso => "meso",
            Layer::Macro => "macro",
            Layer::Syntax => "syntax",
        }
    }

    pub fn priority(&self) -> u8 {
        match self {
            Layer::Syntax => 4,
            Layer::Macro => 3,
            Layer::Micro => 2,
            Layer::Meso => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::Error => 3,
            Severity::Warning => 2,
            Severity::Info => 1,
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "note",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextLine {
    pub line: usize,
    pub text: String,
    pub highlight: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub layer: Layer,
    #[serde(default)]
    pub axis: Axis,
    pub severity: Severity,
    pub message: String,
    pub fix_hint: String,
    pub location: Location,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_locations: Vec<Location>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metrics: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<ContextLine>,
    #[serde(default)]
    pub in_diff: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionMetrics {
    pub file: String,
    pub language: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub effective_lines: usize,
    pub cognitive: usize,
    pub cyclomatic: usize,
    pub max_nesting: usize,
}

/// Exact order-statistic distribution over analyzed functions (zero heuristic weighting).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Distribution {
    pub sum: usize,
    pub mean: f64,
    pub median: usize,
    pub p90: usize,
    pub p95: usize,
    pub max: usize,
}

/// Function-level software engineering metric distributions:
/// - Cognitive Complexity (Campbell / SonarSource 2018; delegated to `cccc-rb` for Ruby)
/// - McCabe Cyclomatic Complexity V(G) (McCabe 1976; delegated to `cccc-rb` for Ruby)
/// - Control-flow nesting depth and effective non-comment lines
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionMetricsSummary {
    pub cognitive_complexity: Distribution,
    pub cyclomatic_complexity: Distribution,
    /// Sum of `max(V(G) - 1, 0)` across functions so pure helper extraction does not penalize branching totals.
    #[serde(default)]
    pub cyclomatic_branch_sum: usize,
    pub nesting_depth: Distribution,
    pub effective_lines: Distribution,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RailsStateMetrics {
    pub persistence_callback_registrations: usize,
}

/// Exact static state observation counts (zero heuristic weighting).
/// Distinguishes "measured and zero" (`applicable: true`) from "not measured for this language" (`applicable: false`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateMetricsSummary {
    pub applicable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measured_languages: Vec<String>,
    pub measured_files: usize,
    pub shared_write_sites: usize,
    pub class_level_write_sites: usize,
    #[serde(default)]
    pub cross_file_ivar_couplings: usize,
    pub post_construction_mutation_sites: usize,
    pub cross_method_flow_fields: usize,
    #[serde(default)]
    pub max_cross_method_fields_per_class: usize,
    #[serde(default)]
    pub p90_cross_method_fields_per_class: usize,
    pub stateful_classes: usize,
    pub accumulator_fields: usize,
    #[serde(default)]
    pub rails: RailsStateMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageEdgeSummary {
    pub from: String,
    pub to: String,
    pub edges: usize,
    /// Up to 3 concrete `"src_file -> dst_file"` edges for immediate cut-candidate inspection
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageMetrics {
    pub package: String,
    pub files: usize,
    /// Robert C. Martin Afferent Coupling: distinct external files depending on this package
    pub ca: usize,
    /// Robert C. Martin Efferent Coupling: distinct internal files depending on external packages
    pub ce: usize,
    /// Instability I = Ce / (Ca + Ce)
    pub instability: f64,
    /// Total incoming cross-package directed file edges
    pub incoming_edges: usize,
    /// Total outgoing cross-package directed file edges
    pub outgoing_edges: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageCycleSummary {
    pub packages: Vec<String>,
    /// Directed package-to-package edge counts inside this SCC, sorted ascending by edge count
    pub edge_counts: Vec<PackageEdgeSummary>,
}

/// Exact module-graph, clone-cluster, and Git co-change counts (zero heuristic weighting).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphMetricsSummary {
    /// Total resolved internal directed dependency edges |E|
    pub internal_edges: usize,
    /// Maximum outgoing internal dependency count (fan-out / CBO) on a single file
    #[serde(default)]
    pub max_fan_out: usize,
    /// 90th-percentile outgoing internal dependency count across files
    #[serde(default)]
    pub p90_fan_out: usize,
    /// Circular module dependencies detected (SCC count)
    pub dependency_cycles: usize,
    /// Total distinct files participating in non-trivial file SCCs (prevents SCC-merge gaming)
    #[serde(default)]
    pub dependency_cycle_files: usize,
    /// Cross-layer circular dependencies (SCC count; e.g. job <-> model)
    pub cross_layer_cycles: usize,
    /// Total distinct files participating in cross-layer SCCs (prevents cross-layer SCC-merge gaming)
    #[serde(default)]
    pub cross_layer_cycle_files: usize,
    /// Robert C. Martin Stable Dependencies Principle violations (I = Ce / (Ca + Ce))
    pub sdp_violations: usize,
    /// Cross-file Union-Find AST clone clusters (exact alpha-equivalent or Jaccard >= 0.85)
    pub clone_clusters: usize,
    /// Total functions participating in cross-file clone clusters
    pub cloned_functions: usize,
    /// Temporally coupled file pairs in recent Git history
    pub cochange_pairs: usize,
    /// High-churn x high-complexity hotspot files in recent Git history
    #[serde(default)]
    pub churn_hotspots: usize,
    /// Condensed architectural package SCCs of length >= 2
    #[serde(default)]
    pub package_cycles_count: usize,
    /// Total distinct packages participating in non-trivial condensed package SCCs
    #[serde(default)]
    pub package_cycle_packages: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_cycles: Vec<PackageCycleSummary>,
    /// Condensed architectural package coupling & Robert C. Martin instability metrics
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<PackageMetrics>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiffSummary {
    pub findings_in_diff: usize,
    pub by_layer: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub files_analyzed: usize,
    pub functions_analyzed: usize,
    pub parse_errors: usize,
    pub suppressed_findings: usize,
    pub cache_hits: usize,
    pub total_findings: usize,
    pub by_layer: BTreeMap<String, usize>,
    #[serde(default)]
    pub by_axis: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub by_rule: BTreeMap<String, usize>,
    pub function_metrics: FunctionMetricsSummary,
    pub graph_metrics: GraphMetricsSummary,
    #[serde(default)]
    pub state_metrics: StateMetricsSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffSummary>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pagination {
    pub total: usize,
    pub returned: usize,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
    pub summary_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub r#enum: Vec<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NextAction {
    pub id: String,
    pub command: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParamSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_base: Option<String>,
    pub summary: Summary,
    pub pagination: Pagination,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_functions: Vec<FunctionMetrics>,
    pub next_actions: Vec<NextAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
}

pub const BASELINE_SCHEMA_VERSION: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    #[serde(default)]
    pub schema_version: u32,
    pub created_at_epoch_s: u64,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_catalog_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_git: Option<bool>,
    #[serde(default)]
    pub files_analyzed: usize,
    #[serde(default)]
    pub suppressed_findings: usize,
    pub total_findings: usize,
    pub by_layer: BTreeMap<String, usize>,
    #[serde(default)]
    pub by_axis: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub function_metrics: FunctionMetricsSummary,
    pub graph_metrics: GraphMetricsSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_metrics: Option<StateMetricsSummary>,
    pub finding_fingerprints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateAxisDelta {
    pub shared_write_sites: isize,
    pub class_level_write_sites: isize,
    #[serde(default)]
    pub cross_file_ivar_couplings: isize,
    pub post_construction_mutation_sites: isize,
    pub cross_method_flow_fields: isize,
    #[serde(default)]
    pub max_cross_method_fields_per_class: isize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouplingAxisDelta {
    pub cross_layer_cycles: isize,
    #[serde(default)]
    pub cross_layer_cycle_files: isize,
    pub dependency_cycles: isize,
    #[serde(default)]
    pub dependency_cycle_files: isize,
    pub package_cycles_count: isize,
    #[serde(default)]
    pub package_cycle_packages: isize,
    pub sdp_violations: isize,
    #[serde(default)]
    pub internal_edges: isize,
    #[serde(default)]
    pub max_fan_out: isize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplexityAxisDelta {
    pub complexity_findings: isize,
    pub cognitive_max: isize,
    pub cyclomatic_max: isize,
    pub cognitive_sum: isize,
    pub cyclomatic_branch_sum: isize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeAxisDelta {
    pub clone_clusters: isize,
    pub cloned_functions: isize,
    pub effective_lines_sum: isize,
    pub code_findings: isize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxisDeltas {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<StateAxisDelta>,
    pub coupling: CouplingAxisDelta,
    pub complexity: ComplexityAxisDelta,
    pub code: CodeAxisDelta,
    pub suppressed_findings: isize,
}

/// Exact deltas between current analysis and baseline snapshot (no heuristic weights).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricDelta {
    pub total_findings: isize,
    pub micro_findings: isize,
    pub meso_findings: isize,
    pub macro_findings: isize,
    pub error_or_critical_findings: isize,
    pub cognitive_sum: isize,
    pub cognitive_max: isize,
    pub cyclomatic_sum: isize,
    pub cyclomatic_max: isize,
    pub dependency_cycles: isize,
    pub cross_layer_cycles: isize,
    pub sdp_violations: isize,
    pub clone_clusters: isize,
    pub cloned_functions: isize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub axes: Option<AxisDeltas>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyCommandResult {
    pub command: String,
    pub exit_code: i32,
    pub passed: bool,
    pub duration_ms: u128,
    pub tail_output: Vec<String>,
    pub log_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub tool: String,
    pub version: String,
    pub decision: String, // "ACCEPT" | "REJECT"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_rule: Option<String>,
    pub reasons: Vec<String>,
    pub modular_mirage_regression_detected: bool,
    pub test_gate: VerifyCommandResult,
    pub current_summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<MetricDelta>,
    pub remaining_findings: usize,
    pub next_actions: Vec<NextAction>,
    pub tail_summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub layer: &'static str,
    pub axis: &'static str,
    pub default_severity: &'static str,
    pub title: &'static str,
    pub evidence: &'static str,
    pub default_fix: &'static str,
}

pub fn rule_catalog_hash_hex() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    for r in rule_catalog() {
        r.id.hash(&mut h);
        r.layer.hash(&mut h);
        r.axis.hash(&mut h);
        r.default_severity.hash(&mut h);
    }
    format!("{:016x}", h.finish())
}

pub fn rule_catalog() -> Vec<RuleMeta> {
    vec![
        RuleMeta {
            id: "parse-error",
            layer: "syntax",
            axis: "correctness",
            default_severity: "critical",
            title: "Syntax error detected by parser (Ruby Prism / Tree-sitter)",
            evidence: "Broken syntax must never be scored as zero-complexity clean code.",
            default_fix: "Fix syntax errors before running structural refactoring.",
        },
        RuleMeta {
            id: "cognitive-complexity",
            layer: "micro",
            axis: "complexity",
            default_severity: "warning",
            title: "Elevated function cognitive complexity (Campbell / SonarSource; delegated to cccc-rb for Ruby)",
            evidence: "Nesting-weighted flow breaks with logical-run folding correlate with review time and comprehension difficulty.",
            default_fix: "Linearize branching flow and isolate cohesive sub-steps.",
        },
        RuleMeta {
            id: "cyclomatic-complexity",
            layer: "micro",
            axis: "complexity",
            default_severity: "warning",
            title: "Elevated McCabe cyclomatic complexity V(G) (delegated to cccc-rb for Ruby)",
            evidence: "McCabe (IEEE TSE 1976): high independent path count increases test cases required and branch oversight risk.",
            default_fix: "Split decision tables or decompose independent execution paths.",
        },
        RuleMeta {
            id: "complex-boolean-condition",
            layer: "micro",
            axis: "complexity",
            default_severity: "warning",
            title: "Complex or mixed-precedence boolean condition",
            evidence: "Gopstein et al. (ESEC/FSE 2017): mixed &&/|| precedence and multi-clause boolean chains raise reader backtracking.",
            default_fix: "Extract named boolean predicates or constants with explicit grouping.",
        },
        RuleMeta {
            id: "long-method",
            layer: "meso",
            axis: "code",
            default_severity: "warning",
            title: "Long Method procedural bloat (declarative data tables and heredocs excluded)",
            evidence: "arXiv:2605.02741: catches block-spanning procedural bloat that per-block complexity metrics fragment.",
            default_fix: "Extract cohesive domain sub-functions within the same module without scattering across unrelated files.",
        },
        RuleMeta {
            id: "too-many-branches",
            layer: "meso",
            axis: "complexity",
            default_severity: "warning",
            title: "Too Many Branches across method and nested blocks",
            evidence: "arXiv:2605.02741: catches branch-heavy methods even when branches are split across nested Ruby blocks.",
            default_fix: "Replace branching chains with a dispatch table, polymorphism, or cohesive private helpers.",
        },
        RuleMeta {
            id: "ai-slop-stub",
            layer: "meso",
            axis: "correctness",
            default_severity: "error",
            title: "Unfinished AST stub (todo!(), unimplemented!(), NotImplementedError outside abstract bases)",
            evidence: "AntiSlop taxonomy: AST-level placeholder stubs mask incomplete implementations during autonomous edits.",
            default_fix: "Complete the implementation or explicitly remove dead stub code.",
        },
        RuleMeta {
            id: "mutable-instance-state",
            layer: "meso",
            axis: "state",
            default_severity: "info",
            title: "Post-construction instance state mutation with cross-method flow (Ruby Prism)",
            evidence: "Moseley & Marks (Out of the Tar Pit, 2006) & Coblenz et al. (ICSE 2016): post-construction field writes and receiver mutations read across methods create temporal coupling and execution-order dependence.",
            default_fix: "Replace mutable instance scratchpad fields with explicit local variables, return values, or an immutable Data/Struct context passed between helpers.",
        },
        RuleMeta {
            id: "cross-file-mutable-state",
            layer: "macro",
            axis: "state",
            default_severity: "warning",
            title: "Cross-file implicit mutable @ivar coupling across mixins, inheritance, or reopened classes (Ruby Prism + Rubydex)",
            evidence: "Wulf & Shaw (1973) & Parnas (1972): sharing mutable @ivar slots across Concern/Host, Superclass/Subclass, or reopened-class file boundaries creates hidden state contracts that cannot be reasoned about locally.",
            default_fix: "Eliminate cross-file @ivar sharing by passing explicit arguments/return values or isolating mutable state behind a single-class interface.",
        },
        RuleMeta {
            id: "shared-mutable-state",
            layer: "macro",
            axis: "state",
            default_severity: "warning",
            title: "Process/class/fiber-shared mutable state (Ruby Prism / Ractor shareability criterion)",
            evidence: "Wulf & Shaw (1973) & Ruby Ractor shareability semantics: mutable globals, class variables, class-level ivars, thread/fiber stores, and mutable constants break isolation and concurrency reasoning.",
            default_fix: "Eliminate shared mutable state by passing explicit dependencies/contexts or isolating state behind a dedicated immutable/external boundary.",
        },
        RuleMeta {
            id: "cross-file-duplicate-ast",
            layer: "macro",
            axis: "code",
            default_severity: "warning",
            title: "Cross-file normalized AST clone cluster",
            evidence: "Bayardo et al. (WWW 2007) exact Prefix-Filtered Jaccard + Union-Find clustering detects duplicated logic across files.",
            default_fix: "Extract into a shared module ONLY if doing so does not increase State, Coupling, or Complexity (prefer duplication over the wrong abstraction); otherwise keep duplication or configure --boundary.",
        },
        RuleMeta {
            id: "unstable-dependency",
            layer: "macro",
            axis: "coupling",
            default_severity: "warning",
            title: "Modular Mirage: Unstable Dependency (Robert C. Martin SDP violation)",
            evidence: "Robert C. Martin (ASD 2002): stable core modules (low I = Ce/(Ca+Ce)) depending on volatile modules amplify ripple edits.",
            default_fix: "Invert the dependency behind a stable interface or relocate shared logic to a stable core.",
        },
        RuleMeta {
            id: "dependency-cycle",
            layer: "macro",
            axis: "coupling",
            default_severity: "error",
            title: "Modular Mirage: Circular module dependency via Tarjan SCC (Rails layer-aware; model-only SCCs downgraded to info)",
            evidence: "Strongly connected components of length >= 2 (Tarjan 1972) indicate entangled responsibilities across files.",
            default_fix: "Break the cycle by inverting cross-layer edges or extracting shared domain contracts.",
        },
        RuleMeta {
            id: "git-cochange-coupling",
            layer: "macro",
            axis: "coupling",
            default_severity: "warning",
            title: "Temporal Coupling: Statistically dependent Git co-change pair (Jaccard >= 0.5, Lift >= 2.0)",
            evidence: "Evolution Radar / Agrawal et al. (SIGMOD 1993): symmetric Jaccard + Lift over non-merge rename-tracked history isolates genuine temporal coupling.",
            default_fix: "Co-locate the coupled responsibilities or introduce a clear contract separating them.",
        },
        RuleMeta {
            id: "git-short-term-churn",
            layer: "macro",
            axis: "complexity",
            default_severity: "info",
            title: "Change-Complexity Hotspot: High recent Git churn intersecting elevated code complexity",
            evidence: "Nagappan & Ball (ICSE 2005) / Tornhill: files combining top-decile commit churn with elevated Cognitive/Cyclomatic complexity carry the highest maintenance risk.",
            default_fix: "Prioritize refactoring the most complex functions in this frequently modified file and add targeted tests.",
        },
    ]
}
