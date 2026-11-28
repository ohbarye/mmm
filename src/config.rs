use crate::model::{Layer, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Project configuration loaded from `mmm.toml` or `.mmm.toml`
/// (auto-discovered by walking up ancestor directories, inspired by `moznion/cccc` & `ast-grep`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MmmConfig {
    /// Restrict analysis to these languages (canonical names or aliases, e.g. ["ruby", "ts"])
    pub languages: Vec<String>,
    /// Exclude these languages
    pub exclude_languages: Vec<String>,
    /// File globs to exclude (e.g. ["spec/**", "**/*_test.rb", "db/schema.rb"])
    pub exclude: Vec<String>,
    /// Include test/spec/migration/seed files (default false: focus on production code debt)
    pub include_tests: bool,
    /// Intentionally isolated domain boundaries (e.g. ["app/**/billing/**", "app/**/shipping/**"]).
    /// Clones that strictly span separate isolated boundaries are not flagged for consolidation.
    pub isolated_boundaries: Vec<String>,
    /// Parallel worker threads (0 = logical CPU count)
    pub jobs: usize,
    /// Enable content-hash parse cache (.mmm/cache.json)
    pub cache: bool,
    /// Threshold settings (modeled after cccc.toml)
    pub thresholds: ThresholdConfig,
    /// Per-rule severity overrides: "off" | "info" | "warning" | "error" | "critical"
    /// (inspired by ast-grep rule severity tuning)
    pub rules: BTreeMap<String, String>,
    /// Declarative custom AST structural rules (inspired by ast-grep relational rules: inside / has / pattern)
    pub custom_rules: Vec<CustomRuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdConfig {
    pub max_cognitive: usize,
    pub max_cyclomatic: usize,
    pub max_nesting: usize,
    pub long_method_lines: usize,
    pub too_many_branches: usize,
    pub min_clone_ast_nodes: usize,
    pub min_clone_lines: usize,
    pub max_score: Option<f64>,
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            max_cognitive: 15,
            max_cyclomatic: 12,
            max_nesting: 4,
            long_method_lines: 50,
            too_many_branches: 8,
            min_clone_ast_nodes: 25,
            min_clone_lines: 8,
            max_score: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRuleConfig {
    pub id: String,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default = "default_custom_layer")]
    pub layer: Layer,
    #[serde(default = "default_custom_severity")]
    pub severity: Severity,
    /// Tree-sitter CST node kind (e.g. "rescue_modifier", "call") or UAST kind (e.g. "CallExpr")
    pub node_kind: String,
    /// Relational matcher (ast-grep style): match only if an ancestor has this node_kind
    #[serde(default)]
    pub inside: Option<String>,
    /// Relational matcher (ast-grep style): match only if a descendant has this node_kind
    #[serde(default)]
    pub has: Option<String>,
    /// Optional substring pattern matched against the node's source text
    #[serde(default)]
    pub pattern: Option<String>,
    pub message: String,
    #[serde(default = "default_custom_fix")]
    pub fix_hint: String,
}

fn default_custom_layer() -> Layer {
    Layer::Micro
}

fn default_custom_severity() -> Severity {
    Severity::Warning
}

fn default_custom_fix() -> String {
    "Refactor the matched construct according to project custom rule guidelines.".to_string()
}

impl Default for MmmConfig {
    fn default() -> Self {
        Self {
            languages: Vec::new(),
            exclude_languages: Vec::new(),
            exclude: Vec::new(),
            include_tests: false,
            isolated_boundaries: Vec::new(),
            jobs: 0,
            cache: false,
            thresholds: ThresholdConfig::default(),
            rules: BTreeMap::new(),
            custom_rules: Vec::new(),
        }
    }
}

impl MmmConfig {
    /// Resolve effective severity for a rule ID; returns None if overridden to "off".
    pub fn resolve_rule_severity(&self, rule_id: &str, default: Severity) -> Option<Severity> {
        let Some(override_str) = self.rules.get(rule_id) else {
            return Some(default);
        };
        match override_str.trim().to_ascii_lowercase().as_str() {
            "off" | "disable" | "disabled" | "none" => None,
            "info" | "note" | "hint" => Some(Severity::Info),
            "warning" | "warn" => Some(Severity::Warning),
            "error" => Some(Severity::Error),
            "critical" => Some(Severity::Critical),
            _ => Some(default),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: MmmConfig,
    pub path: Option<PathBuf>,
}

/// Walk upward from `start_dir` looking for `mmm.toml` or `.mmm.toml`.
pub fn discover_and_load(
    start_path: &Path,
    explicit_path: Option<&Path>,
    no_config: bool,
) -> Result<LoadedConfig, String> {
    if no_config {
        return Ok(LoadedConfig {
            config: MmmConfig::default(),
            path: None,
        });
    }

    if let Some(p) = explicit_path {
        let txt = fs::read_to_string(p)
            .map_err(|e| format!("failed to read config '{}': {e}", p.display()))?;
        let cfg: MmmConfig =
            toml::from_str(&txt).map_err(|e| format!("invalid TOML in '{}': {e}", p.display()))?;
        return Ok(LoadedConfig {
            config: cfg,
            path: Some(p.to_path_buf()),
        });
    }

    let start_dir = if start_path.is_dir() {
        start_path.to_path_buf()
    } else {
        start_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    };

    let mut cur = fs::canonicalize(&start_dir).unwrap_or(start_dir);
    loop {
        for name in ["mmm.toml", ".mmm.toml"] {
            let cand = cur.join(name);
            if cand.is_file() {
                let txt = fs::read_to_string(&cand)
                    .map_err(|e| format!("failed to read config '{}': {e}", cand.display()))?;
                let cfg: MmmConfig = toml::from_str(&txt)
                    .map_err(|e| format!("invalid TOML in '{}': {e}", cand.display()))?;
                return Ok(LoadedConfig {
                    config: cfg,
                    path: Some(cand),
                });
            }
        }
        if !cur.pop() {
            break;
        }
    }

    Ok(LoadedConfig {
        config: MmmConfig::default(),
        path: None,
    })
}
