use crate::cache::CachedFileAnalysis;
use crate::config::ThresholdConfig;
use crate::git::GitHistorySignals;
use crate::model::{
    Finding, Layer, Location, PackageCycleSummary, PackageEdgeSummary, PackageMetrics, Severity,
};
use crate::uast::SourceLang;
use globset::{Glob, GlobMatcher};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path};

pub struct InheritanceIndex {
    /// Files that are subclassed by at least one other file, mapped to their subclass files.
    pub subclasses_of_file: HashMap<String, HashSet<String>>,
    /// Files that are mixed in (`include`/`extend`/`prepend`) by at least one other file.
    pub mixin_consumers_of_file: HashMap<String, HashSet<String>>,
    /// Number of files inheriting from each raw superclass leaf name (e.g. `BaseHandler` -> 5).
    pub raw_superclass_counts: HashMap<String, usize>,
    /// Files explicitly mixed in (`include`/`extend`/`prepend`) by a given source file.
    pub mixins_used_by_file: HashMap<String, HashSet<String>>,
}

impl InheritanceIndex {
    pub fn is_inherited_or_mixed_in(&self, rel_path: &str) -> bool {
        self.subclasses_of_file
            .get(rel_path)
            .is_some_and(|s| !s.is_empty())
            || self
                .mixin_consumers_of_file
                .get(rel_path)
                .is_some_and(|s| !s.is_empty())
    }

    pub fn is_subclass_of(&self, child_path: &str, parent_path: &str) -> bool {
        self.subclasses_of_file
            .get(parent_path)
            .is_some_and(|subs| subs.contains(child_path))
    }

    pub fn mixes_in(&self, src_path: &str, mixin_path: &str) -> bool {
        self.mixins_used_by_file
            .get(src_path)
            .is_some_and(|ms| ms.contains(mixin_path))
    }

    pub fn is_polymorphic_subclass(&self, file: &CachedFileAnalysis) -> bool {
        if file.superclasses.is_empty() {
            return false;
        }
        // If any superclass resolves to a file with >= 2 subclasses in the repo, this is polymorphic OOP.
        for (parent, subs) in &self.subclasses_of_file {
            if subs.contains(&file.rel_path) && subs.len() >= 2 && parent != &file.rel_path {
                return true;
            }
        }
        // Or if multiple files share the same raw superclass name (e.g. `< BaseHandler`, `< BaseAdapter`).
        for raw_sup in &file.superclasses {
            let leaf = raw_sup.trim().rsplit("::").next().unwrap_or(raw_sup).trim();
            if self.raw_superclass_counts.get(leaf).copied().unwrap_or(0) >= 2 {
                return true;
            }
            if is_polymorphic_base_name(leaf) {
                return true;
            }
        }
        false
    }
}

pub fn build_inheritance_index(files: &[CachedFileAnalysis]) -> InheritanceIndex {
    let all_paths: HashSet<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    let stem_index = build_stem_index(files);

    let mut subclasses_of_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut mixin_consumers_of_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut raw_superclass_counts: HashMap<String, usize> = HashMap::new();
    let mut mixins_used_by_file: HashMap<String, HashSet<String>> = HashMap::new();

    for f in files {
        let mut seen_raw_supers: HashSet<&str> = HashSet::new();
        for raw_sup in &f.superclasses {
            let leaf = raw_sup.trim().rsplit("::").next().unwrap_or(raw_sup).trim();
            if !leaf.is_empty() && seen_raw_supers.insert(leaf) {
                *raw_superclass_counts.entry(leaf.to_string()).or_insert(0) += 1;
            }
        }
        for spec in &f.superclass_imports {
            if let Some(target) = resolve_import(f.lang, &f.rel_path, spec, &all_paths, &stem_index)
                && target != f.rel_path {
                    subclasses_of_file
                        .entry(target)
                        .or_default()
                        .insert(f.rel_path.clone());
                }
        }
        for spec in &f.mixin_imports {
            if let Some(target) = resolve_import(f.lang, &f.rel_path, spec, &all_paths, &stem_index)
                && target != f.rel_path {
                    mixin_consumers_of_file
                        .entry(target.clone())
                        .or_default()
                        .insert(f.rel_path.clone());
                    mixins_used_by_file
                        .entry(f.rel_path.clone())
                        .or_default()
                        .insert(target);
                }
        }
    }

    InheritanceIndex {
        subclasses_of_file,
        mixin_consumers_of_file,
        raw_superclass_counts,
        mixins_used_by_file,
    }
}

pub struct MacroAnalysisOutput {
    pub findings: Vec<Finding>,
    pub internal_edges: usize,
    pub packages: Vec<PackageMetrics>,
    pub package_cycles: Vec<PackageCycleSummary>,
}

pub fn analyze_macro(
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    isolated_boundaries: &[String],
    git_signals: Option<&GitHistorySignals>,
    inheritance: &InheritanceIndex,
) -> MacroAnalysisOutput {
    let mut findings = Vec::new();
    let mut seq = 0usize;

    let boundary_matchers: Vec<GlobMatcher> = isolated_boundaries
        .iter()
        .filter_map(|p| Glob::new(p).ok().map(|g| g.compile_matcher()))
        .collect();

    // 1. Cross-file Normalized AST Clone Detection (Union-Find clustered, boundary-aware)
    detect_cross_file_clones(files, thresholds, &boundary_matchers, &mut seq, &mut findings);

    // 2. Module Dependency Graph: Unstable Dependency, Dependency Cycles, Scattered Micro-Fragments
    let graph = build_dependency_graph(files);
    let internal_edges: usize = graph.outgoing.values().map(BTreeSet::len).sum();
    detect_dependency_smells(files, &graph, inheritance, &mut seq, &mut findings);

    // 2d. Condensed Architectural Package Graph (Robert C. Martin Ca/Ce/I + package-level Tarjan SCCs)
    let (packages, package_cycles) =
        compute_package_graph(files, &graph, isolated_boundaries, &boundary_matchers);

    // 3. Git Temporal Coupling (Co-change with Jaccard+Lift & Churn x Complexity Hotspots)
    if let Some(git) = git_signals {
        let known_files: HashSet<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        detect_git_coupling(git, files, thresholds, &known_files, &mut seq, &mut findings);
    }

    MacroAnalysisOutput {
        findings,
        internal_edges,
        packages,
        package_cycles,
    }
}

struct FuncRef<'a> {
    file: &'a CachedFileAnalysis,
    name: &'a str,
    start_line: usize,
    end_line: usize,
    effective_lines: usize,
    ast_node_count: usize,
    hash: u64,
    shingles: &'a [u64],
}

pub fn build_shingles_vec(tokens: &[String]) -> Vec<u64> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut set = BTreeSet::new();
    if tokens.len() < 4 {
        return Vec::new();
    }
    for win in tokens.windows(4) {
        let mut h = DefaultHasher::new();
        win.hash(&mut h);
        set.insert(h.finish());
    }
    set.into_iter().collect()
}

/// Exact Jaccard similarity on sorted ascending `u64` shingle slices in O(|A| + |B|) with zero allocations.
fn jaccard_sorted(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j, mut inter) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = (a.len() + b.len() - inter) as f64;
    if union <= 0.0 { 0.0 } else { inter as f64 / union }
}

fn is_boilerplate_constructor(name: &str, has_control_flow: bool) -> bool {
    !has_control_flow && matches!(name, "initialize" | "constructor" | "__init__" | "new")
}

fn uf_find(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

fn uf_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

fn boundary_index(path: &str, matchers: &[GlobMatcher]) -> Option<usize> {
    matchers.iter().position(|m| m.is_match(path))
}

const JACCARD_THRESHOLD: f64 = 0.85;

fn detect_cross_file_clones(
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    boundary_matchers: &[GlobMatcher],
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let mut candidates: Vec<FuncRef<'_>> = Vec::new();
    for file in files {
        for f in &file.clone_candidates {
            if is_boilerplate_constructor(&f.name, f.has_control_flow) {
                continue;
            }
            if f.ast_node_count >= thresholds.min_clone_ast_nodes
                && f.effective_lines >= thresholds.min_clone_lines
            {
                candidates.push(FuncRef {
                    file,
                    name: &f.name,
                    start_line: f.start_line,
                    end_line: f.end_line,
                    effective_lines: f.effective_lines,
                    ast_node_count: f.ast_node_count,
                    hash: f.normalized_hash,
                    shingles: f.shingles.as_slice(),
                });
            }
        }
    }

    if candidates.len() < 2 {
        return;
    }

    // Union-Find clustering eliminates O(k^2) pairwise spam when k files share a clone family.
    let mut parent: Vec<usize> = (0..candidates.len()).collect();
    let mut best_sim_for_node: Vec<f64> = vec![0.0; candidates.len()];
    let mut exact_edge_for_node: Vec<bool> = vec![false; candidates.len()];

    // Pass 1: O(N) exact alpha-renamed hash buckets
    let mut exact_buckets: HashMap<(SourceLang, u64), Vec<usize>> = HashMap::new();
    for (idx, c) in candidates.iter().enumerate() {
        exact_buckets.entry((c.file.lang, c.hash)).or_default().push(idx);
    }
    for members in exact_buckets.values() {
        if members.len() < 2 {
            continue;
        }
        // Only union pairs across distinct files
        let distinct_files: HashSet<&str> = members
            .iter()
            .map(|&idx| candidates[idx].file.rel_path.as_str())
            .collect();
        if distinct_files.len() < 2 {
            continue;
        }
        let first = members[0];
        for &m in members {
            uf_union(&mut parent, first, m);
            best_sim_for_node[m] = 1.0;
            exact_edge_for_node[m] = true;
        }
    }

    // Pass 2: Exact Prefix-Filtered Shingle Inverted Index (Bayardo et al., WWW 2007).
    // For Jaccard(A, B) >= t (t = 0.85), |A ∩ B| >= ceil(t * |A|), so sorted shingle sets A and B
    // MUST share at least one shingle in their prefixes of length p(A) = |A| - ceil(t * |A|) + 1.
    // This guarantees 100% identical results to exhaustive O(N^2) comparison while pruning >99% of pairs.
    let mut prefix_index: HashMap<(SourceLang, u64), Vec<usize>> = HashMap::new();
    for (idx, c) in candidates.iter().enumerate() {
        let len = c.shingles.len();
        if len == 0 {
            continue;
        }
        let min_overlap = (len as f64 * JACCARD_THRESHOLD).ceil() as usize;
        let prefix_len = (len - min_overlap + 1).min(len);
        for &shingle in &c.shingles[..prefix_len] {
            prefix_index
                .entry((c.file.lang, shingle))
                .or_default()
                .push(idx);
        }
    }

    let mut visited_stamp: Vec<usize> = vec![0; candidates.len()];
    for i in 0..candidates.len() {
        let a = &candidates[i];
        let len_a = a.shingles.len();
        if len_a == 0 {
            continue;
        }
        let min_overlap = (len_a as f64 * JACCARD_THRESHOLD).ceil() as usize;
        let prefix_len = (len_a - min_overlap + 1).min(len_a);
        let stamp = i + 1;

        for &shingle in &a.shingles[..prefix_len] {
            let Some(bucket) = prefix_index.get(&(a.file.lang, shingle)) else {
                continue;
            };
            for &j in bucket {
                if j <= i || visited_stamp[j] == stamp {
                    continue;
                }
                visited_stamp[j] = stamp;

                let b = &candidates[j];
                if a.file.rel_path == b.file.rel_path || a.hash == b.hash {
                    continue;
                }
                let min_nodes = a.ast_node_count.min(b.ast_node_count) as f64;
                let max_nodes = a.ast_node_count.max(b.ast_node_count) as f64;
                if min_nodes / max_nodes < 0.72 {
                    continue;
                }
                // Quick cardinality upper-bound filter: J(A,B) <= min(|A|,|B|) / max(|A|,|B|)
                let min_sh = len_a.min(b.shingles.len()) as f64;
                let max_sh = len_a.max(b.shingles.len()) as f64;
                if min_sh / max_sh < JACCARD_THRESHOLD {
                    continue;
                }
                let sim = jaccard_sorted(a.shingles, b.shingles);
                if sim >= JACCARD_THRESHOLD {
                    uf_union(&mut parent, i, j);
                    if sim > best_sim_for_node[i] {
                        best_sim_for_node[i] = sim;
                    }
                    if sim > best_sim_for_node[j] {
                        best_sim_for_node[j] = sim;
                    }
                }
            }
        }
    }

    let mut clusters: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..candidates.len() {
        let root = uf_find(&mut parent, idx);
        clusters.entry(root).or_default().push(idx);
    }

    for (_root, members) in clusters {
        // Must span at least 2 distinct files
        let distinct_files: HashSet<&str> = members
            .iter()
            .map(|&i| candidates[i].file.rel_path.as_str())
            .collect();
        if distinct_files.len() < 2 {
            continue;
        }

        // If isolated_boundaries are configured and every file in the cluster belongs to a distinct
        // isolated boundary (e.g. `billing/` vs `shipping/`), respect the intentional separation.
        if !boundary_matchers.is_empty() {
            let mut per_boundary: HashMap<Option<usize>, usize> = HashMap::new();
            for &f in &distinct_files {
                *per_boundary.entry(boundary_index(f, boundary_matchers)).or_insert(0) += 1;
            }
            let all_isolated_singletons = per_boundary
                .iter()
                .all(|(b_idx, &count)| b_idx.is_some() && count == 1);
            if all_isolated_singletons {
                continue;
            }
        }

        let primary = &candidates[members[0]];
        let peers: Vec<&FuncRef<'_>> = members[1..].iter().map(|&i| &candidates[i]).collect();
        let similarity = members
            .iter()
            .map(|&i| best_sim_for_node[i])
            .fold(0.0_f64, f64::max);
        let is_exact = members.iter().any(|&i| exact_edge_for_node[i]);

        *seq += 1;
        let sev = if is_exact || similarity >= 0.92 {
            Severity::Error
        } else {
            Severity::Warning
        };
        let mut metrics = BTreeMap::new();
        metrics.insert("similarity".into(), json!((similarity * 100.0).round() / 100.0));
        metrics.insert("exact_alpha_clone".into(), json!(is_exact));
        metrics.insert("cluster_size".into(), json!(members.len()));
        metrics.insert("distinct_files".into(), json!(distinct_files.len()));
        metrics.insert("ast_nodes".into(), json!(primary.ast_node_count));
        metrics.insert("lines".into(), json!(primary.effective_lines));

        let peer_summary = if peers.len() == 1 {
            format!(
                "'{}' ({}:{})",
                peers[0].name, peers[0].file.rel_path, peers[0].start_line
            )
        } else {
            format!(
                "'{}' ({}:{}) and {} other location(s)",
                peers[0].name,
                peers[0].file.rel_path,
                peers[0].start_line,
                peers.len() - 1
            )
        };

        let related_locations: Vec<Location> = peers
            .iter()
            .take(5)
            .map(|p| Location {
                file: p.file.rel_path.clone(),
                start_line: p.start_line,
                end_line: p.end_line,
                symbol: Some(p.name.to_string()),
            })
            .collect();

        findings.push(Finding {
            id: format!("macro-clone-{}", *seq),
            rule_id: "cross-file-duplicate-ast".into(),
            layer: Layer::Macro,
            severity: sev,
            message: format!(
                "Modular Mirage (clone cluster of {}): '{}' ({}:{}) and {} share {:.0}% normalized AST structure across {} files.",
                members.len(),
                primary.name,
                primary.file.rel_path,
                primary.start_line,
                peer_summary,
                similarity * 100.0,
                distinct_files.len()
            ),
            fix_hint: format!(
                "Extract the duplicated logic shared across {} files (starting with '{}' and '{}') into a single canonical shared module/concern.",
                distinct_files.len(),
                primary.file.rel_path,
                peers[0].file.rel_path
            ),
            location: Location {
                file: primary.file.rel_path.clone(),
                start_line: primary.start_line,
                end_line: primary.end_line,
                symbol: Some(primary.name.to_string()),
            },
            related_locations,
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }
}

struct DepGraph {
    outgoing: BTreeMap<String, BTreeSet<String>>,
    incoming: BTreeMap<String, BTreeSet<String>>,
    edge_line: HashMap<(String, String), usize>,
}

fn build_dependency_graph(files: &[CachedFileAnalysis]) -> DepGraph {
    let all_paths: HashSet<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    let stem_index = build_stem_index(files);

    let mut outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut incoming: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edge_line: HashMap<(String, String), usize> = HashMap::new();

    for f in files {
        outgoing.entry(f.rel_path.clone()).or_default();
        incoming.entry(f.rel_path.clone()).or_default();
    }

    for f in files {
        for imp in &f.imports {
            if let Some(target) = resolve_import(f.lang, &f.rel_path, &imp.raw_specifier, &all_paths, &stem_index)
                && target != f.rel_path {
                    outgoing.entry(f.rel_path.clone()).or_default().insert(target.clone());
                    incoming.entry(target.clone()).or_default().insert(f.rel_path.clone());
                    edge_line.entry((f.rel_path.clone(), target)).or_insert(imp.line);
                }
        }
    }

    DepGraph {
        outgoing,
        incoming,
        edge_line,
    }
}

fn build_stem_index(files: &[CachedFileAnalysis]) -> HashMap<String, Vec<String>> {
    let mut idx: HashMap<String, Vec<String>> = HashMap::new();
    for f in files {
        let p = Path::new(&f.rel_path);
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            idx.entry(stem.to_string()).or_default().push(f.rel_path.clone());
        }
    }
    idx
}

fn resolve_import(
    lang: SourceLang,
    from_rel: &str,
    spec: &str,
    all_paths: &HashSet<String>,
    stem_index: &HashMap<String, Vec<String>>,
) -> Option<String> {
    let from_dir = Path::new(from_rel).parent().unwrap_or_else(|| Path::new(""));
    let exts = ["rb", "ts", "tsx", "js", "jsx", "mts", "mjs", "py", "rs"];

    // Relative import (`./foo`, `../bar`, Ruby `require_relative`)
    if (spec.starts_with('.') && !spec.starts_with("..")) || spec.starts_with("../") {
        let cleaned = spec
            .trim_end_matches(".rb")
            .trim_end_matches(".js")
            .trim_end_matches(".ts");
        let base = normalize_rel_path(&from_dir.join(cleaned));
        if all_paths.contains(&base) {
            return Some(base);
        }
        for ext in exts {
            let cand = format!("{base}.{ext}");
            if all_paths.contains(&cand) {
                return Some(cand);
            }
            let idx_cand = format!("{base}/index.{ext}");
            if all_paths.contains(&idx_cand) {
                return Some(idx_cand);
            }
        }
    }

    // Ruby Zeitwerk constant reference (`zeitwerk:billing/invoice/calculator`) or `require "foo/bar"`
    if lang == SourceLang::Ruby {
        let is_zeitwerk = spec.starts_with("zeitwerk:");
        let cleaned = spec
            .strip_prefix("zeitwerk:")
            .unwrap_or(spec)
            .trim_end_matches(".rb");

        // Exact Rails autoload root resolution
        for cand in [
            format!("{cleaned}.rb"),
            format!("lib/{cleaned}.rb"),
            format!("app/{cleaned}.rb"),
            format!("app/lib/{cleaned}.rb"),
            format!("app/models/{cleaned}.rb"),
            format!("app/services/{cleaned}.rb"),
            format!("app/forms/{cleaned}.rb"),
            format!("app/jobs/{cleaned}.rb"),
            format!("app/components/{cleaned}.rb"),
            format!("app/controllers/{cleaned}.rb"),
            format!("app/mailers/{cleaned}.rb"),
            format!("app/helpers/{cleaned}.rb"),
            format!("app/tasks/{cleaned}.rb"),
            format!("app/serializers/{cleaned}.rb"),
            format!("app/validators/{cleaned}.rb"),
            format!("app/notifiers/{cleaned}.rb"),
            format!("app/policies/{cleaned}.rb"),
            format!("app/presenters/{cleaned}.rb"),
            format!("app/concerns/{cleaned}.rb"),
            format!("app/models/concerns/{cleaned}.rb"),
            format!("app/controllers/concerns/{cleaned}.rb"),
            normalize_rel_path(&from_dir.join(format!("{cleaned}.rb"))),
        ] {
            if all_paths.contains(&cand) {
                return Some(cand);
            }
        }

        // For explicit `require` (not implicit Zeitwerk), allow suffix / unique stem fallback
        if !is_zeitwerk {
            let suffix = format!("/{cleaned}.rb");
            if let Some(found) = all_paths.iter().find(|p| p.ends_with(&suffix)) {
                return Some(found.clone());
            }
            if let Some(stem) = Path::new(cleaned).file_name().and_then(|s| s.to_str())
                && let Some(matches) = stem_index.get(stem) {
                    if matches.len() == 1 {
                        return Some(matches[0].clone());
                    }
                    if let Some(same_dir) = matches
                        .iter()
                        .find(|m| Path::new(m).parent() == Some(from_dir))
                    {
                        return Some(same_dir.clone());
                    }
                }
        }
    }

    // Python dotted import
    if spec.contains('.') && !spec.contains('/') {
        let stripped = spec.trim_start_matches('.');
        let rel_slash = stripped.replace('.', "/");
        for cand in [
            format!("{rel_slash}.py"),
            format!("{rel_slash}/__init__.py"),
            normalize_rel_path(&from_dir.join(format!("{rel_slash}.py"))),
        ] {
            if all_paths.contains(&cand) {
                return Some(cand);
            }
        }
    }

    // Rust `crate::foo::bar` or `super::foo` or bare `mod foo`
    if spec.starts_with("crate::") || spec.starts_with("super::") || !spec.contains(['/', '.']) {
        let token = spec
            .trim_start_matches("crate::")
            .trim_start_matches("super::")
            .split("::")
            .next()
            .unwrap_or("")
            .trim();
        if let Some(matches) = stem_index.get(token) {
            if matches.len() == 1 {
                return Some(matches[0].clone());
            }
            if let Some(same_dir) = matches
                .iter()
                .find(|m| Path::new(m).parent() == Some(from_dir))
            {
                return Some(same_dir.clone());
            }
        }
    }

    None
}

fn normalize_rel_path(path: &Path) -> String {
    let mut stack: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(os) => {
                if let Some(s) = os.to_str() {
                    stack.push(s.to_string());
                }
            }
            _ => {}
        }
    }
    stack.join("/")
}

fn is_namespace_parent_child(a: &str, b: &str) -> bool {
    let check = |parent: &str, child: &str| {
        if let Some(stem) = parent.strip_suffix(".rb") {
            child.starts_with(stem) && child.as_bytes().get(stem.len()) == Some(&b'/')
        } else {
            false
        }
    };
    check(a, b) || check(b, a)
}

fn classify_rails_layer(rel_path: &str) -> Option<&'static str> {
    if rel_path.starts_with("app/models/") {
        Some("model")
    } else if rel_path.starts_with("app/jobs/") {
        Some("job")
    } else if rel_path.starts_with("app/mailers/") {
        Some("mailer")
    } else if rel_path.starts_with("app/controllers/") {
        Some("controller")
    } else if rel_path.starts_with("app/forms/") {
        Some("form")
    } else if rel_path.starts_with("app/components/") {
        Some("component")
    } else if rel_path.starts_with("app/serializers/") {
        Some("serializer")
    } else if rel_path.starts_with("app/validators/") {
        Some("validator")
    } else if rel_path.starts_with("app/helpers/") {
        Some("helper")
    } else if rel_path.starts_with("app/services/") {
        Some("service")
    } else if rel_path.starts_with("app/tasks/") || rel_path.starts_with("app/lib/tasks/") {
        Some("task")
    } else if rel_path.starts_with("app/notifiers/") {
        Some("notifier")
    } else if rel_path.starts_with("app/policies/") {
        Some("policy")
    } else if rel_path.starts_with("app/presenters/") {
        Some("presenter")
    } else if rel_path.starts_with("app/lib/") || rel_path.starts_with("lib/") {
        Some("lib")
    } else {
        None
    }
}

fn is_orm_or_framework_subclass(superclasses: &[String]) -> bool {
    superclasses.iter().any(|s| {
        let trimmed = s.trim().trim_start_matches("::");
        let leaf = trimmed.rsplit("::").next().unwrap_or(trimmed);
        matches!(
            trimmed,
            "ActiveRecord::Base"
                | "ActiveHash::Base"
                | "ActiveYaml::Base"
                | "ActiveJSON::Base"
                | "ActiveModel::EachValidator"
                | "ActiveModel::Validator"
                | "ViewComponent::Base"
                | "ActionController::Base"
                | "ActionController::API"
                | "ActionMailer::Base"
                | "ActiveJob::Base"
                | "MaintenanceTasks::Task"
        ) || leaf.starts_with("ActiveYaml")
            || leaf.starts_with("ActiveHash")
            || matches!(
                leaf,
                "ApplicationRecord"
                    | "ApplicationJob"
                    | "ApplicationMailer"
                    | "ApplicationController"
                    | "ApplicationForm"
                    | "ApplicationSerializer"
                    | "ApplicationComponent"
                    | "ApplicationNotifier"
                    | "ApplicationPolicy"
                    | "StandardError"
                    | "RuntimeError"
            )
    })
}

fn is_polymorphic_base_name(leaf: &str) -> bool {
    leaf == "Base"
        || leaf.starts_with("Base")
        || leaf.ends_with("Base")
        || leaf.ends_with("Tool")
        || leaf.ends_with("Rule")
        || leaf.ends_with("Response")
        || leaf.ends_with("Strategy")
        || leaf.ends_with("Handler")
        || leaf.ends_with("Extractor")
}

/// Tarjan's Strongly Connected Components algorithm (Tarjan, SIAM J. Comput. 1972) in O(V + E).
/// Excludes Ruby parent/child namespace edges (`foo.rb <-> foo/bar.rb`).
fn find_strongly_connected_components(
    outgoing: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Vec<String>> {
    tarjan_sccs_impl(outgoing, true)
}

fn tarjan_sccs_impl(
    outgoing: &BTreeMap<String, BTreeSet<String>>,
    filter_ns_parent_child: bool,
) -> Vec<Vec<String>> {
    let nodes: Vec<&str> = outgoing.keys().map(String::as_str).collect();
    let n = nodes.len();
    let node_to_idx: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, &name)| (name, i))
        .collect();

    let adj: Vec<Vec<usize>> = nodes
        .iter()
        .map(|&src| {
            outgoing
                .get(src)
                .map(|targets| {
                    targets
                        .iter()
                        .filter(|dst| !filter_ns_parent_child || !is_namespace_parent_child(src, dst))
                        .filter_map(|dst| node_to_idx.get(dst.as_str()).copied())
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();

    let mut index = 0usize;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<String>> = Vec::new();

    // Iterative DFS stack: (node, next_neighbor_pos) avoids call-stack overflow on large graphs.
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(index);
        lowlink[start] = index;
        index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_i)) = call_stack.last_mut() {
            let v_val = *v;
            if *next_i < adj[v_val].len() {
                let w = adj[v_val][*next_i];
                *next_i += 1;
                if indices[w].is_none() {
                    indices[w] = Some(index);
                    lowlink[w] = index;
                    index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v_val] = lowlink[v_val].min(indices[w].unwrap());
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_val]);
                }
                if lowlink[v_val] == indices[v_val].unwrap() {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(nodes[w].to_string());
                        if w == v_val {
                            break;
                        }
                    }
                    if comp.len() >= 2 {
                        sccs.push(comp);
                    }
                }
            }
        }
    }

    sccs
}

fn detect_dependency_smells(
    files: &[CachedFileAnalysis],
    graph: &DepGraph,
    inheritance: &InheritanceIndex,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let file_map: HashMap<&str, &CachedFileAnalysis> =
        files.iter().map(|f| (f.rel_path.as_str(), f)).collect();

    let mut instability: HashMap<&str, (usize, usize, f64)> = HashMap::new();
    for f in files {
        let ca = graph.incoming.get(&f.rel_path).map(|s| s.len()).unwrap_or(0);
        let ce = graph.outgoing.get(&f.rel_path).map(|s| s.len()).unwrap_or(0);
        let denom = (ca + ce) as f64;
        let i_val = if denom == 0.0 { 0.5 } else { (ce as f64) / denom };
        instability.insert(f.rel_path.as_str(), (ca, ce, i_val));
    }

    // 2a. Dependency Cycles via Tarjan's Strongly Connected Components (O(V + E), detects all cycles of length >= 2)
    // Exclude Ruby parent/child namespace edges (`foo.rb <-> foo/bar.rb`) before SCC decomposition.
    let sccs = find_strongly_connected_components(&graph.outgoing);
    for mut members in sccs {
        if members.len() < 2 {
            continue;
        }
        members.sort();
        *seq += 1;

        let member_set: HashSet<&str> = members.iter().map(String::as_str).collect();
        let rails_layers: BTreeSet<&str> = members
            .iter()
            .filter_map(|p| classify_rails_layer(p))
            .collect();
        let all_rails_models = !members.is_empty()
            && members
                .iter()
                .all(|p| classify_rails_layer(p) == Some("model"));
        let is_cross_layer = rails_layers.len() >= 2;
        let is_sti_pair = members.len() == 2
            && (inheritance.is_subclass_of(&members[0], &members[1])
                || inheritance.is_subclass_of(&members[1], &members[0]));

        // Collect cross-layer edges inside this SCC, prioritizing upward edges
        // (e.g. model -> job/mailer/controller) so callers immediately see the inverted edges to break.
        let mut upward_edges: Vec<(String, &str, &str)> = Vec::new();
        let mut other_cross_edges: Vec<(String, &str, &str)> = Vec::new();
        let mut rep_edge: Option<(&str, &str)> = None;
        for src in &members {
            if let Some(targets) = graph.outgoing.get(src) {
                for dst in targets {
                    if !member_set.contains(dst.as_str()) || is_namespace_parent_child(src, dst) {
                        continue;
                    }
                    let layers_pair = (classify_rails_layer(src), classify_rails_layer(dst));
                    let edge_cross = matches!(layers_pair, (Some(la), Some(lb)) if la != lb);
                    let is_upward = matches!(
                        layers_pair,
                        (Some("model"), Some("job" | "mailer" | "controller" | "form" | "task"))
                    );
                    if edge_cross {
                        let eline = *graph
                            .edge_line
                            .get(&(src.clone(), dst.clone()))
                            .unwrap_or(&1);
                        let label = format!("{src}:{eline} -> {dst}");
                        if is_upward {
                            upward_edges.push((label, src.as_str(), dst.as_str()));
                        } else {
                            other_cross_edges.push((label, src.as_str(), dst.as_str()));
                        }
                    } else if rep_edge.is_none() {
                        rep_edge = Some((src.as_str(), dst.as_str()));
                    }
                }
            }
        }
        if let Some((_, s, d)) = upward_edges.first().or_else(|| other_cross_edges.first()) {
            rep_edge = Some((*s, *d));
        }
        let cross_layer_edges: Vec<String> = upward_edges
            .into_iter()
            .chain(other_cross_edges)
            .take(10)
            .map(|(label, _, _)| label)
            .collect();
        let (primary_file, peer_file) = rep_edge.unwrap_or((members[0].as_str(), members[1].as_str()));
        let line = *graph
            .edge_line
            .get(&(primary_file.to_string(), peer_file.to_string()))
            .unwrap_or(&1);

        let members_preview = if members.len() == 2 {
            format!("'{}' and '{}'", members[0], members[1])
        } else {
            let head: Vec<&str> = members.iter().take(3).map(String::as_str).collect();
            if members.len() > 3 {
                format!(
                    "{} modules ({} and {} more)",
                    members.len(),
                    head.join(", "),
                    members.len() - 3
                )
            } else {
                format!("{} modules ({})", members.len(), head.join(", "))
            }
        };

        let (severity, message, fix_hint) = if all_rails_models {
            let kind_note = if is_sti_pair {
                "STI parent/subclass model cycle"
            } else {
                "same-layer Rails model cycle"
            };
            (
                Severity::Info,
                format!("Rails Model Cycle ({kind_note}): {members_preview} form a strongly connected component."),
                format!(
                    "Bidirectional ActiveRecord/model references among {members_preview} are often expected; extract a shared service only if coupling grows."
                ),
            )
        } else if is_cross_layer {
            let layer_list: Vec<&str> = rails_layers.iter().copied().collect();
            (
                Severity::Error,
                format!(
                    "Modular Mirage (cross-layer {} cycle, {} modules): {} form a circular dependency.",
                    layer_list.join(" <-> "),
                    members.len(),
                    members_preview
                ),
                format!(
                    "Break the cross-layer cycle starting at '{}' -> '{}' by inverting the dependency direction.",
                    primary_file, peer_file
                ),
            )
        } else {
            (
                Severity::Error,
                format!(
                    "Modular Mirage ({}-module cycle): {} form a circular dependency.",
                    members.len(),
                    members_preview
                ),
                format!(
                    "Break the cycle between '{}' and '{}' by extracting shared types or merging artificially split files.",
                    primary_file, peer_file
                ),
            )
        };

        let mut metrics = BTreeMap::new();
        metrics.insert("cycle_length".into(), json!(members.len()));
        metrics.insert("cycle_members".into(), json!(members));
        if !rails_layers.is_empty() {
            let layer_vec: Vec<&str> = rails_layers.into_iter().collect();
            metrics.insert("layers".into(), json!(layer_vec));
            metrics.insert("cross_layer".into(), json!(is_cross_layer));
        }
        if !cross_layer_edges.is_empty() {
            metrics.insert("cross_layer_edges".into(), json!(cross_layer_edges));
        }
        if is_sti_pair {
            metrics.insert("sti_parent_child".into(), json!(true));
        }

        let related_locations: Vec<Location> = members
            .iter()
            .filter(|m| m.as_str() != primary_file)
            .take(5)
            .map(|m| {
                let rline = *graph
                    .edge_line
                    .get(&(m.clone(), primary_file.to_string()))
                    .unwrap_or(&1);
                Location {
                    file: m.clone(),
                    start_line: rline,
                    end_line: rline,
                    symbol: None,
                }
            })
            .collect();

        findings.push(Finding {
            id: format!("macro-cycle-{}", *seq),
            rule_id: "dependency-cycle".into(),
            layer: Layer::Macro,
            severity,
            message,
            fix_hint,
            location: Location {
                file: primary_file.to_string(),
                start_line: line,
                end_line: line,
                symbol: None,
            },
            related_locations,
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }

    // 2b. Unstable Dependency Principle (SDP) Violation
    for (src, targets) in &graph.outgoing {
        // Skip Rails bootstrap/configuration files (e.g. `config/environment.rb -> config/application.rb`)
        if src.starts_with("config/") {
            continue;
        }
        let (src_ca, src_ce, src_i) = instability[src.as_str()];
        if src_ca < 2 || src_i > 0.45 {
            continue;
        }
        for dst in targets {
            // Skip Ruby parent -> child namespace (e.g. `order.rb -> order/validator.rb`)
            if is_namespace_parent_child(src, dst) {
                continue;
            }
            // Skip STI parent -> own concrete subclass
            if inheritance.is_subclass_of(dst, src) {
                continue;
            }
            // Skip host class -> explicitly included/extended/prepended concern/mixin module
            // (in Ruby, `include`/`extend`/`prepend` targets are guaranteed to be mixin Modules).
            if inheritance.mixes_in(src, dst) {
                continue;
            }
            let (dst_ca, dst_ce, dst_i) = instability[dst.as_str()];
            if dst_i - src_i >= 0.35 && dst_ce >= 2 {
                *seq += 1;
                let line = *graph.edge_line.get(&(src.clone(), dst.clone())).unwrap_or(&1);
                let mut metrics = BTreeMap::new();
                metrics.insert("source_instability".into(), json!((src_i * 100.0).round() / 100.0));
                metrics.insert("target_instability".into(), json!((dst_i * 100.0).round() / 100.0));
                metrics.insert("source_fan_in".into(), json!(src_ca));
                metrics.insert("source_fan_out".into(), json!(src_ce));
                metrics.insert("target_fan_in".into(), json!(dst_ca));
                metrics.insert("target_fan_out".into(), json!(dst_ce));
                findings.push(Finding {
                    id: format!("macro-sdp-{}", *seq),
                    rule_id: "unstable-dependency".into(),
                    layer: Layer::Macro,
                    severity: Severity::Warning,
                    message: format!(
                        "Modular Mirage (Unstable Dependency): stable module '{}' (I={:.2}, fan-in={}) depends on unstable '{}' (I={:.2}, fan-out={}).",
                        src, src_i, src_ca, dst, dst_i, dst_ce
                    ),
                    fix_hint: format!(
                        "Invert the dependency from '{}' -> '{}' via an interface/contract or relocate shared logic into '{}'.",
                        src, dst, src
                    ),
                    location: Location {
                        file: src.clone(),
                        start_line: line,
                        end_line: line,
                        symbol: None,
                    },
                    related_locations: vec![Location {
                        file: dst.clone(),
                        start_line: 1,
                        end_line: 1,
                        symbol: None,
                    }],
                    metrics,
                    context: Vec::new(),
                    in_diff: false,
                });
            }
        }
    }

    // 2c. Scattered Functionality / Micro-Fragmentation
    for f in files {
        let (ca, ce, _) = instability[f.rel_path.as_str()];
        let is_micro_file = f.line_count <= 35 && f.functions_count == 1;
        if !is_micro_file {
            continue;
        }
        // An ActiveRecord/ORM/ActiveYaml model or Rails framework entity owns its own schema/role,
        // never a scattered single-use helper fragment.
        if is_orm_or_framework_subclass(&f.superclasses) {
            continue;
        }
        // Polymorphic strategy/tool/response subclasses registered in a factory or catalog are clean OOP.
        if inheritance.is_polymorphic_subclass(f) {
            continue;
        }
        let fname = Path::new(&f.rel_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(
            fname,
            "index.ts"
                | "index.js"
                | "main.ts"
                | "main.py"
                | "main.rs"
                | "main.rb"
                | "lib.rs"
                | "mod.rs"
                | "__init__.py"
                | "application.rb"
                | "Rakefile"
                | "Gemfile"
        ) {
            continue;
        }

        if ca == 1 && ce >= 1
            && let Some(sole_caller) = graph.incoming.get(&f.rel_path).and_then(|s| s.iter().next()) {
                let same_dir = Path::new(&f.rel_path).parent() == Path::new(sole_caller).parent();
                if same_dir {
                    *seq += 1;
                    let mut metrics = BTreeMap::new();
                    metrics.insert("lines".into(), json!(f.line_count));
                    metrics.insert("functions".into(), json!(f.functions_count));
                    metrics.insert("fan_in".into(), json!(ca));
                    metrics.insert("fan_out".into(), json!(ce));
                    metrics.insert("sole_caller".into(), json!(sole_caller));
                    let caller_lines = file_map.get(sole_caller.as_str()).map(|u| u.line_count).unwrap_or(0);
                    findings.push(Finding {
                        id: format!("macro-scatter-{}", *seq),
                        rule_id: "scattered-functionality".into(),
                        layer: Layer::Macro,
                        severity: Severity::Warning,
                        message: format!(
                            "Modular Mirage (Scattered Fragment): tiny module '{}' ({} lines, 1 function) has only 1 caller '{}' in the same directory while importing {} internal modules.",
                            f.rel_path, f.line_count, sole_caller, ce
                        ),
                        fix_hint: format!(
                            "Consolidate '{}' into its sole consumer '{}' ({} lines) to eliminate artificial file-hopping.",
                            f.rel_path, sole_caller, caller_lines
                        ),
                        location: Location {
                            file: f.rel_path.clone(),
                            start_line: 1,
                            end_line: f.line_count,
                            symbol: f.first_function_name.clone(),
                        },
                        related_locations: vec![Location {
                            file: sole_caller.clone(),
                            start_line: 1,
                            end_line: 1,
                            symbol: None,
                        }],
                        metrics,
                        context: Vec::new(),
                        in_diff: false,
                    });
                }
            }
    }
}

/// Maps a file path to its condensed architectural package key:
/// - If `--boundary` globs match, uses the boundary label.
/// - Otherwise uses architectural depth-2 directories (`app/models`, `packs/billing`, `lib/foo`, `src/auth`),
///   or top-level dir for shallow files (`lib/foo.rb` -> `lib`), or `.` for root files.
fn architectural_package_key(
    rel_path: &str,
    isolated_boundaries: &[String],
    boundary_matchers: &[GlobMatcher],
) -> String {
    for (pat, matcher) in isolated_boundaries.iter().zip(boundary_matchers.iter()) {
        if matcher.is_match(rel_path) {
            return pat
                .trim_end_matches("/**")
                .trim_end_matches("/*")
                .trim_end_matches('/')
                .to_string();
        }
    }
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return ".".to_string();
    }
    if parts.len() == 2 {
        return parts[0].to_string();
    }
    if matches!(parts[0], "app" | "packs" | "engines" | "packages" | "lib" | "src") {
        format!("{}/{}", parts[0], parts[1])
    } else if parts[0] == "config" {
        "config".to_string()
    } else {
        format!("{}/{}", parts[0], parts[1])
    }
}

/// Condenses the file-level dependency graph into architectural packages and computes
/// exact Robert C. Martin package coupling metrics (Ca, Ce, I = Ce/(Ca+Ce)) and package-level Tarjan SCCs.
fn compute_package_graph(
    files: &[CachedFileAnalysis],
    graph: &DepGraph,
    isolated_boundaries: &[String],
    boundary_matchers: &[GlobMatcher],
) -> (Vec<PackageMetrics>, Vec<PackageCycleSummary>) {
    let mut file_to_pkg: HashMap<&str, String> = HashMap::with_capacity(files.len());
    let mut pkg_file_count: BTreeMap<String, usize> = BTreeMap::new();
    for f in files {
        let pkg = architectural_package_key(&f.rel_path, isolated_boundaries, boundary_matchers);
        *pkg_file_count.entry(pkg.clone()).or_insert(0) += 1;
        file_to_pkg.insert(f.rel_path.as_str(), pkg);
    }

    let mut pkg_outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in pkg_file_count.keys() {
        pkg_outgoing.entry(pkg.clone()).or_default();
    }

    let mut pkg_pair_edges: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    // Martin ASD (2002):
    // Ca = distinct external files depending on files inside package P
    // Ce = distinct internal files in package P depending on external files
    let mut ca_external_files: BTreeMap<String, HashSet<&str>> = BTreeMap::new();
    let mut ce_internal_files: BTreeMap<String, HashSet<&str>> = BTreeMap::new();
    let mut incoming_edge_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut outgoing_edge_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (src, targets) in &graph.outgoing {
        let Some(src_pkg) = file_to_pkg.get(src.as_str()) else {
            continue;
        };
        for dst in targets {
            let Some(dst_pkg) = file_to_pkg.get(dst.as_str()) else {
                continue;
            };
            if src_pkg == dst_pkg {
                continue;
            }
            pkg_outgoing
                .entry(src_pkg.clone())
                .or_default()
                .insert(dst_pkg.clone());
            pkg_pair_edges
                .entry((src_pkg.clone(), dst_pkg.clone()))
                .or_default()
                .push(format!("{src} -> {dst}"));
            ca_external_files
                .entry(dst_pkg.clone())
                .or_default()
                .insert(src.as_str());
            ce_internal_files
                .entry(src_pkg.clone())
                .or_default()
                .insert(src.as_str());
            *incoming_edge_counts.entry(dst_pkg.clone()).or_insert(0) += 1;
            *outgoing_edge_counts.entry(src_pkg.clone()).or_insert(0) += 1;
        }
    }

    let mut packages: Vec<PackageMetrics> = pkg_file_count
        .iter()
        .filter_map(|(pkg, &file_cnt)| {
            let ca = ca_external_files.get(pkg).map_or(0, HashSet::len);
            let ce = ce_internal_files.get(pkg).map_or(0, HashSet::len);
            let inc = incoming_edge_counts.get(pkg).copied().unwrap_or(0);
            let out = outgoing_edge_counts.get(pkg).copied().unwrap_or(0);
            if inc == 0 && out == 0 {
                return None;
            }
            let instability = if ca + ce == 0 {
                0.0
            } else {
                (((ce as f64) / ((ca + ce) as f64)) * 100.0).round() / 100.0
            };
            Some(PackageMetrics {
                package: pkg.clone(),
                files: file_cnt,
                ca,
                ce,
                instability,
                incoming_edges: inc,
                outgoing_edges: out,
            })
        })
        .collect();
    packages.sort_by(|a, b| {
        (b.incoming_edges + b.outgoing_edges)
            .cmp(&(a.incoming_edges + a.outgoing_edges))
            .then_with(|| a.package.cmp(&b.package))
    });

    let sccs = tarjan_sccs_impl(&pkg_outgoing, false);
    let mut package_cycles: Vec<PackageCycleSummary> = Vec::new();
    for scc in sccs {
        if scc.len() < 2 {
            continue;
        }
        let scc_set: HashSet<&str> = scc.iter().map(String::as_str).collect();
        let mut edge_counts: Vec<PackageEdgeSummary> = pkg_pair_edges
            .iter()
            .filter(|((from, to), _)| {
                scc_set.contains(from.as_str()) && scc_set.contains(to.as_str())
            })
            .map(|((from, to), edge_list)| {
                let mut sorted_samples = edge_list.clone();
                sorted_samples.sort();
                sorted_samples.truncate(3);
                PackageEdgeSummary {
                    from: from.clone(),
                    to: to.clone(),
                    edges: edge_list.len(),
                    sample_edges: sorted_samples,
                }
            })
            .collect();
        // Sort ascending by edge count so the smallest reverse edges (cut candidates) appear first
        edge_counts.sort_by(|a, b| {
            a.edges
                .cmp(&b.edges)
                .then_with(|| a.from.cmp(&b.from))
                .then_with(|| a.to.cmp(&b.to))
        });
        package_cycles.push(PackageCycleSummary {
            packages: scc,
            edge_counts,
        });
    }
    package_cycles.sort_by(|a, b| {
        b.packages
            .len()
            .cmp(&a.packages.len())
            .then_with(|| a.packages.cmp(&b.packages))
    });

    (packages, package_cycles)
}

fn is_test_pair(a: &str, b: &str) -> bool {
    let is_test = |p: &str| {
        p.starts_with("spec/")
            || p.starts_with("test/")
            || p.starts_with("tests/")
            || p.contains("/spec/")
            || p.contains("/test/")
            || p.ends_with("_spec.rb")
            || p.ends_with("_test.rb")
            || p.ends_with(".spec.ts")
            || p.ends_with(".test.ts")
            || p.ends_with(".spec.js")
            || p.ends_with(".test.js")
    };
    is_test(a) || is_test(b)
}

fn detect_git_coupling(
    git: &GitHistorySignals,
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    known_files: &HashSet<&str>,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    for pair in &git.co_changes {
        if !known_files.contains(pair.file_a.as_str()) || !known_files.contains(pair.file_b.as_str()) {
            continue;
        }
        // Implementation + its spec/test changing together is healthy TDD, never Modular Mirage coupling
        if is_test_pair(&pair.file_a, &pair.file_b) {
            continue;
        }
        *seq += 1;
        let mut metrics = BTreeMap::new();
        metrics.insert("co_commits".into(), json!(pair.co_commits));
        metrics.insert("total_commits_a".into(), json!(pair.total_a));
        metrics.insert("total_commits_b".into(), json!(pair.total_b));
        metrics.insert("jaccard".into(), json!((pair.jaccard * 100.0).round() / 100.0));
        metrics.insert(
            "coupling_ratio".into(),
            json!((pair.coupling_ratio * 100.0).round() / 100.0),
        );
        metrics.insert("lift".into(), json!((pair.lift * 10.0).round() / 10.0));
        metrics.insert("commits_scanned".into(), json!(git.commits_scanned));

        findings.push(Finding {
            id: format!("macro-cochange-{}", *seq),
            rule_id: "git-cochange-coupling".into(),
            layer: Layer::Macro,
            severity: Severity::Warning,
            message: format!(
                "Temporal Coupling: '{}' and '{}' co-changed in {} commits (Jaccard={:.2}, Lift={:.1}x, overlap={:.0}%).",
                pair.file_a,
                pair.file_b,
                pair.co_commits,
                pair.jaccard,
                pair.lift,
                pair.coupling_ratio * 100.0
            ),
            fix_hint: format!(
                "Investigate whether '{}' and '{}' represent one split responsibility; co-locate shared logic or stabilize their boundary.",
                pair.file_a, pair.file_b
            ),
            location: Location {
                file: pair.file_a.clone(),
                start_line: 1,
                end_line: 1,
                symbol: None,
            },
            related_locations: vec![Location {
                file: pair.file_b.clone(),
                start_line: 1,
                end_line: 1,
                symbol: None,
            }],
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }

    // Change-Complexity Hotspot intersection (Nagappan & Ball ICSE 2005 / Tornhill):
    // Combine top-decile commit churn (p90 across active analyzed files, >= 5 commits) with
    // elevated Cognitive/Cyclomatic complexity so frequently edited simple files (e.g. routes) never fire.
    if git.commits_scanned >= 5 {
        let mut file_complexity: HashMap<&str, (usize, usize, usize, usize)> = HashMap::new();
        for f in files {
            let max_cog = f.function_metrics.iter().map(|m| m.cognitive).max().unwrap_or(0);
            let sum_cog: usize = f.function_metrics.iter().map(|m| m.cognitive).sum();
            let max_cyc = f.function_metrics.iter().map(|m| m.cyclomatic).max().unwrap_or(0);
            file_complexity.insert(f.rel_path.as_str(), (max_cog, sum_cog, max_cyc, f.functions_count));
        }

        let mut active_counts: Vec<usize> = git
            .file_churn_commits
            .iter()
            .filter(|(p, c)| known_files.contains(p.as_str()) && **c > 0)
            .map(|(_, &c)| c)
            .collect();
        active_counts.sort_unstable();
        let active_count = active_counts.len();
        let churn_p90 = if active_count == 0 {
            0
        } else {
            let rank = (90 * active_count).div_ceil(100).clamp(1, active_count);
            active_counts[rank - 1]
        };

        for (path, &commits) in &git.file_churn_commits {
            if !known_files.contains(path.as_str()) || commits < 5 {
                continue;
            }
            let ratio = (commits as f64) / (git.commits_scanned as f64);
            let high_churn = if active_count < 10 {
                ratio >= 0.4
            } else {
                commits >= churn_p90
            };
            if !high_churn {
                continue;
            }
            let (max_cog, sum_cog, max_cyc, fn_cnt) = file_complexity
                .get(path.as_str())
                .copied()
                .unwrap_or((0, 0, 0, 0));
            let single_fn_complex = max_cog >= thresholds.max_cognitive
                || max_cyc >= thresholds.max_cyclomatic;
            let aggregate_complex = sum_cog >= thresholds.max_cognitive.saturating_mul(2);
            if !single_fn_complex && !aggregate_complex {
                continue;
            }

            *seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("recent_commits".into(), json!(commits));
            metrics.insert("commits_scanned".into(), json!(git.commits_scanned));
            metrics.insert("churn_p90".into(), json!(churn_p90));
            metrics.insert("churn_ratio".into(), json!((ratio * 100.0).round() / 100.0));
            metrics.insert("max_cognitive".into(), json!(max_cog));
            metrics.insert("sum_cognitive".into(), json!(sum_cog));
            metrics.insert("max_cyclomatic".into(), json!(max_cyc));
            metrics.insert("functions_count".into(), json!(fn_cnt));

            let severity = if single_fn_complex {
                Severity::Warning
            } else {
                Severity::Info
            };

            findings.push(Finding {
                id: format!("macro-churn-{}", *seq),
                rule_id: "git-short-term-churn".into(),
                layer: Layer::Macro,
                severity,
                message: format!(
                    "Change-Complexity Hotspot: '{}' changed in {}/{} non-merge commits (p90={}) with max_cognitive={}, sum_cognitive={}, max_cyclomatic={}.",
                    path, commits, git.commits_scanned, churn_p90, max_cog, sum_cog, max_cyc
                ),
                fix_hint: format!(
                    "Prioritize simplifying the highest-complexity methods in '{}' and guard them with targeted tests before further changes.",
                    path
                ),
                location: Location {
                    file: path.clone(),
                    start_line: 1,
                    end_line: 1,
                    symbol: None,
                },
                related_locations: Vec::new(),
                metrics,
                context: Vec::new(),
                in_diff: false,
            });
        }
    }
}
