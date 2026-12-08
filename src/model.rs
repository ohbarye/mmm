use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
    pub nesting_depth: Distribution,
    pub effective_lines: Distribution,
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
    /// Circular module dependencies detected
    pub dependency_cycles: usize,
    /// Cross-layer circular dependencies (e.g. job <-> model)
    pub cross_layer_cycles: usize,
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
    pub by_severity: BTreeMap<String, usize>,
    pub by_rule: BTreeMap<String, usize>,
    pub function_metrics: FunctionMetricsSummary,
    pub graph_metrics: GraphMetricsSummary,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub created_at_epoch_s: u64,
    pub target: String,
    pub total_findings: usize,
    pub by_layer: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub function_metrics: FunctionMetricsSummary,
    pub graph_metrics: GraphMetricsSummary,
    pub finding_fingerprints: Vec<String>,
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
    pub default_severity: &'static str,
    pub title: &'static str,
    pub evidence: &'static str,
    pub default_fix: &'static str,
}

pub fn rule_catalog() -> Vec<RuleMeta> {
    vec![
        RuleMeta {
            id: "parse-error",
            layer: "syntax",
            default_severity: "critical",
            title: "Syntax error detected by parser (Ruby Prism / Tree-sitter)",
            evidence: "Broken syntax must never be scored as zero-complexity clean code.",
            default_fix: "Fix syntax errors before running structural refactoring.",
        },
        RuleMeta {
            id: "nested-ternary",
            layer: "micro",
            default_severity: "warning",
            title: "Atom of Confusion: Nested ternary / conditional expression",
            evidence: "Gopstein et al. (FSE 2017): nested conditionals sharply increase misunderstanding rates.",
            default_fix: "Replace nested ternary with explicit if/else or a match/case helper.",
        },
        RuleMeta {
            id: "assignment-in-condition",
            layer: "micro",
            default_severity: "error",
            title: "Atom of Confusion: Assignment inside condition expression",
            evidence: "Gopstein et al. (FSE 2017): assignment-as-value causes high misreading rates.",
            default_fix: "Hoist the assignment to a separate statement before the condition.",
        },
        RuleMeta {
            id: "complex-boolean-condition",
            layer: "micro",
            default_severity: "warning",
            title: "Atom of Confusion: Complex or mixed boolean expression",
            evidence: "Mixed &&/|| (or Ruby and/or) precedence and double negations raise reader backtracking.",
            default_fix: "Extract named boolean predicates with explicit grouping.",
        },
        RuleMeta {
            id: "ruby-precedence-logic",
            layer: "micro",
            default_severity: "warning",
            title: "Ruby Atom of Confusion: Low-precedence `and`/`or` mixed with assignment or `&&`/`||`",
            evidence: "Ruby `and`/`or` bind looser than `=`, causing subtle control-flow and value bugs.",
            default_fix: "Use `&&`/`||` for boolean expressions and reserve `and`/`or` (or explicit `if`) for control flow.",
        },
        RuleMeta {
            id: "omitted-braces",
            layer: "micro",
            default_severity: "warning",
            title: "Atom of Confusion: Omitted block braces on control flow",
            evidence: "Gopstein et al. (FSE 2017): omitted braces induce scope misinterpretation.",
            default_fix: "Wrap the control-flow body in explicit braces {}.",
        },
        RuleMeta {
            id: "cryptic-identifier",
            layer: "micro",
            default_severity: "info",
            title: "High cognitive load: Cryptic or generic identifier",
            evidence: "fNIRS & eye-tracking studies link poor naming to elevated cognitive load.",
            default_fix: "Rename identifier to reflect domain intent.",
        },
        RuleMeta {
            id: "deep-nesting",
            layer: "micro",
            default_severity: "warning",
            title: "Non-linear reading order: Deep control-flow nesting",
            evidence: "Eye-tracking studies link nesting depth >= 4 to regressive saccades.",
            default_fix: "Flatten with guard clauses (early returns) or extract a cohesive helper.",
        },
        RuleMeta {
            id: "cognitive-complexity",
            layer: "micro",
            default_severity: "warning",
            title: "Elevated function cognitive complexity (Sonar / cccc logical-run folding)",
            evidence: "Weighted nesting and flow breaks correlate with review time and missed bugs.",
            default_fix: "Linearize branching flow and isolate cohesive sub-steps.",
        },
        RuleMeta {
            id: "cyclomatic-complexity",
            layer: "micro",
            default_severity: "warning",
            title: "Elevated McCabe cyclomatic complexity",
            evidence: "High independent path count increases test cases required and branch oversight risk.",
            default_fix: "Split decision tables or decompose independent execution paths.",
        },
        RuleMeta {
            id: "long-method",
            layer: "meso",
            default_severity: "warning",
            title: "Machine Signature: Long Method procedural bloat",
            evidence: "arXiv:2605.02741: capable LLMs disproportionately produce long procedural functions.",
            default_fix: "Extract cohesive domain sub-functions without scattering across unrelated files.",
        },
        RuleMeta {
            id: "too-many-branches",
            layer: "meso",
            default_severity: "warning",
            title: "Machine Signature: Too Many Branches",
            evidence: "arXiv:2605.02741: multi-file AI systems degrade via excessive branching.",
            default_fix: "Replace branching chains with a dispatch table, polymorphism, or strategy map.",
        },
        RuleMeta {
            id: "ai-slop-stub",
            layer: "meso",
            default_severity: "error",
            title: "Unfinished AI stub or deferral placeholder",
            evidence: "AntiSlop taxonomy: placeholder stubs and 'for now' deferrals mask incomplete code.",
            default_fix: "Complete the implementation or explicitly remove dead stub code.",
        },
        RuleMeta {
            id: "cross-file-duplicate-ast",
            layer: "macro",
            default_severity: "error",
            title: "Modular Mirage: Cross-file normalized AST clone",
            evidence: "GitClear 2025 & arXiv:2605.02741: AI copy-paste duplication rises across files.",
            default_fix: "Consolidate duplicated logic into a single shared module and import it.",
        },
        RuleMeta {
            id: "unstable-dependency",
            layer: "macro",
            default_severity: "warning",
            title: "Modular Mirage: Unstable Dependency (SDP violation)",
            evidence: "arXiv:2605.02741: stable core modules depending on volatile modules amplify ripple edits.",
            default_fix: "Invert the dependency behind a stable interface or move shared types to a stable core.",
        },
        RuleMeta {
            id: "dependency-cycle",
            layer: "macro",
            default_severity: "error",
            title: "Modular Mirage: Circular module dependency via Tarjan SCC (Rails layer-aware; model-only SCCs downgraded to info)",
            evidence: "Strongly connected components of length >= 2 (Tarjan 1972) indicate entangled responsibilities across files.",
            default_fix: "Break the cycle by inverting cross-layer edges or extracting shared domain contracts.",
        },
        RuleMeta {
            id: "scattered-functionality",
            layer: "macro",
            default_severity: "warning",
            title: "Modular Mirage: Scattered micro-fragment module",
            evidence: "arXiv:2605.02741: artificial file splitting scatters closely related logic and raises verification tax.",
            default_fix: "Consolidate tightly coupled micro-modules into one cohesive module.",
        },
        RuleMeta {
            id: "git-cochange-coupling",
            layer: "macro",
            default_severity: "warning",
            title: "Temporal Coupling: Statistically dependent Git co-change pair (Jaccard >= 0.5, Lift >= 2.0)",
            evidence: "Evolution Radar / Agrawal et al. (1993): symmetric Jaccard + Lift over non-merge rename-tracked history isolates genuine temporal coupling.",
            default_fix: "Co-locate the coupled responsibilities or introduce a clear contract separating them.",
        },
        RuleMeta {
            id: "git-short-term-churn",
            layer: "macro",
            default_severity: "info",
            title: "Change-Complexity Hotspot: High recent Git churn intersecting elevated code complexity",
            evidence: "Nagappan & Ball (ICSE 2005) / Tornhill: files combining top-decile commit churn with elevated Cognitive/Cyclomatic complexity carry the highest maintenance risk.",
            default_fix: "Prioritize refactoring the most complex functions in this frequently modified file and add targeted tests.",
        },
    ]
}
