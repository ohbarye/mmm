use crate::analyzers::state::FileStateFacts;
use crate::model::{Finding, FunctionMetrics};
use crate::uast::{SourceLang, Suppression, UImport};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::Path;

const CACHE_SCHEMA_VERSION: u32 = 10;

/// Lightweight cached summary of a single parsed file (inspired by `moznion/cccc --cache`).
/// Keeps macro cross-file analysis accurate without re-running Tree-sitter on unchanged files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFunctionCloneInfo {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub effective_lines: usize,
    pub ast_node_count: usize,
    pub has_control_flow: bool,
    pub normalized_hash: u64,
    pub shingles: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileAnalysis {
    pub content_hash: u64,
    pub config_hash: u64,
    pub rel_path: String,
    pub lang: SourceLang,
    pub line_count: usize,
    pub has_syntax_error: bool,
    pub error_lines: Vec<usize>,
    pub imports: Vec<UImport>,
    pub suppressions: Vec<Suppression>,
    pub functions_count: usize,
    pub first_function_name: Option<String>,
    pub clone_candidates: Vec<CachedFunctionCloneInfo>,
    pub function_metrics: Vec<FunctionMetrics>,
    pub per_file_findings: Vec<Finding>,
    #[serde(default)]
    pub defined_types: Vec<String>,
    #[serde(default)]
    pub superclasses: Vec<String>,
    #[serde(default)]
    pub superclass_imports: Vec<String>,
    #[serde(default)]
    pub mixin_imports: Vec<String>,
    #[serde(default)]
    pub is_module_only: bool,
    #[serde(default)]
    pub state_facts: FileStateFacts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisCache {
    pub schema_version: u32,
    pub entries: BTreeMap<String, CachedFileAnalysis>,
}

impl Default for AnalysisCache {
    fn default() -> Self {
        Self {
            schema_version: CACHE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

impl AnalysisCache {
    pub fn load(path: &Path) -> Self {
        let Ok(txt) = fs::read_to_string(path) else {
            return Self::default();
        };
        match serde_json::from_str::<Self>(&txt) {
            Ok(c) if c.schema_version == CACHE_SCHEMA_VERSION => c,
            _ => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create cache dir {}: {e}", parent.display()))?;
        }
        let serialized = serde_json::to_string(self)
            .map_err(|e| format!("failed to serialize cache: {e}"))?;
        fs::write(path, serialized)
            .map_err(|e| format!("failed to write cache {}: {e}", path.display()))
    }
}

pub fn hash_str(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}
