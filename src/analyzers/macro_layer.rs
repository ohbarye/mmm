use crate::cache::CachedFileAnalysis;
use crate::config::ThresholdConfig;
use crate::git::GitHistorySignals;
use crate::model::{
    Axis, Finding, Layer, Location, PackageCycleSummary, PackageEdgeSummary, PackageMetrics,
    Severity,
};
use crate::rubydex_adapter::RubydexWorkspaceFacts;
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
}

pub fn build_inheritance_index(
    files: &[CachedFileAnalysis],
    rubydex: &RubydexWorkspaceFacts,
) -> InheritanceIndex {
    let all_paths: HashSet<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    let stem_index = build_stem_index(files);

    let mut subclasses_of_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut mixin_consumers_of_file: HashMap<String, HashSet<String>> = HashMap::new();
    let mut mixins_used_by_file: HashMap<String, HashSet<String>> = HashMap::new();

    for f in files {
        if f.lang == SourceLang::Ruby {
            continue;
        }
        for spec in &f.superclass_imports {
            if let Some(target) = resolve_import(f.lang, &f.rel_path, spec, &all_paths, &stem_index)
                && target != f.rel_path
            {
                subclasses_of_file
                    .entry(target)
                    .or_default()
                    .insert(f.rel_path.clone());
            }
        }
        for spec in &f.mixin_imports {
            if let Some(target) = resolve_import(f.lang, &f.rel_path, spec, &all_paths, &stem_index)
                && target != f.rel_path
            {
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

    for (child, parent) in &rubydex.superclass_edges {
        if child != parent && all_paths.contains(child) && all_paths.contains(parent) {
            subclasses_of_file
                .entry(parent.clone())
                .or_default()
                .insert(child.clone());
        }
    }
    for (consumer, mixin) in &rubydex.mixin_edges {
        if consumer != mixin && all_paths.contains(consumer) && all_paths.contains(mixin) {
            mixin_consumers_of_file
                .entry(mixin.clone())
                .or_default()
                .insert(consumer.clone());
            mixins_used_by_file
                .entry(consumer.clone())
                .or_default()
                .insert(mixin.clone());
        }
    }

    InheritanceIndex {
        subclasses_of_file,
        mixin_consumers_of_file,
        mixins_used_by_file,
    }
}

pub struct MacroAnalysisOutput {
    pub findings: Vec<Finding>,
    pub internal_edges: usize,
    pub max_fan_out: usize,
    pub p90_fan_out: usize,
    pub packages: Vec<PackageMetrics>,
    pub package_cycles: Vec<PackageCycleSummary>,
}

fn compute_fan_out_stats(files: &[CachedFileAnalysis], graph: &DepGraph) -> (usize, usize) {
    let mut outs: Vec<usize> = files
        .iter()
        .map(|f| graph.outgoing.get(&f.rel_path).map_or(0, BTreeSet::len))
        .collect();
    if outs.is_empty() {
        return (0, 0);
    }
    outs.sort_unstable();
    let n = outs.len();
    let rank90 = (90 * n).div_ceil(100).clamp(1, n);
    (outs[n - 1], outs[rank90 - 1])
}

pub fn analyze_macro(
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    isolated_boundaries: &[String],
    git_signals: Option<&GitHistorySignals>,
    inheritance: &InheritanceIndex,
    rubydex: &RubydexWorkspaceFacts,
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
    let graph = build_dependency_graph(files, rubydex);
    let internal_edges: usize = graph.outgoing.values().map(BTreeSet::len).sum();
    let (max_fan_out, p90_fan_out) = compute_fan_out_stats(files, &graph);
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
        max_fan_out,
        p90_fan_out,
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

struct CloneUnionState {
    parent: Vec<usize>,
    best_sim: Vec<f64>,
    exact_edge: Vec<bool>,
}

impl CloneUnionState {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            best_sim: vec![0.0; len],
            exact_edge: vec![false; len],
        }
    }
}

fn collect_clone_candidates<'a>(
    files: &'a [CachedFileAnalysis],
    thresholds: &ThresholdConfig,
) -> Vec<FuncRef<'a>> {
    let mut candidates = Vec::new();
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
    candidates
}

fn union_exact_hash_clones(candidates: &[FuncRef<'_>], state: &mut CloneUnionState) {
    let mut exact_buckets: HashMap<(SourceLang, u64), Vec<usize>> = HashMap::new();
    for (idx, c) in candidates.iter().enumerate() {
        exact_buckets
            .entry((c.file.lang, c.hash))
            .or_default()
            .push(idx);
    }
    for members in exact_buckets.values() {
        if members.len() < 2 {
            continue;
        }
        let distinct_files: HashSet<&str> = members
            .iter()
            .map(|&idx| candidates[idx].file.rel_path.as_str())
            .collect();
        if distinct_files.len() < 2 {
            continue;
        }
        let first = members[0];
        for &m in members {
            uf_union(&mut state.parent, first, m);
            state.best_sim[m] = 1.0;
            state.exact_edge[m] = true;
        }
    }
}

fn shingle_prefix_len(len: usize) -> usize {
    let min_overlap = (len as f64 * JACCARD_THRESHOLD).ceil() as usize;
    (len - min_overlap + 1).min(len)
}

fn build_shingle_prefix_index(candidates: &[FuncRef<'_>]) -> HashMap<(SourceLang, u64), Vec<usize>> {
    let mut prefix_index: HashMap<(SourceLang, u64), Vec<usize>> = HashMap::new();
    for (idx, c) in candidates.iter().enumerate() {
        let len = c.shingles.len();
        if len == 0 {
            continue;
        }
        for &shingle in &c.shingles[..shingle_prefix_len(len)] {
            prefix_index
                .entry((c.file.lang, shingle))
                .or_default()
                .push(idx);
        }
    }
    prefix_index
}

fn maybe_union_clone_pair(
    candidates: &[FuncRef<'_>],
    i: usize,
    j: usize,
    state: &mut CloneUnionState,
) {
    let a = &candidates[i];
    let b = &candidates[j];
    if a.file.rel_path == b.file.rel_path || a.hash == b.hash {
        return;
    }
    let min_nodes = a.ast_node_count.min(b.ast_node_count) as f64;
    let max_nodes = a.ast_node_count.max(b.ast_node_count) as f64;
    if min_nodes / max_nodes < 0.72 {
        return;
    }
    // Quick cardinality upper-bound filter: J(A,B) <= min(|A|,|B|) / max(|A|,|B|)
    let min_sh = a.shingles.len().min(b.shingles.len()) as f64;
    let max_sh = a.shingles.len().max(b.shingles.len()) as f64;
    if min_sh / max_sh < JACCARD_THRESHOLD {
        return;
    }
    let sim = jaccard_sorted(a.shingles, b.shingles);
    if sim >= JACCARD_THRESHOLD {
        uf_union(&mut state.parent, i, j);
        state.best_sim[i] = state.best_sim[i].max(sim);
        state.best_sim[j] = state.best_sim[j].max(sim);
    }
}

/// Exact Prefix-Filtered Shingle Inverted Index (Bayardo et al., WWW 2007).
/// For Jaccard(A, B) >= t (t = 0.85), |A ∩ B| >= ceil(t * |A|), so sorted shingle sets A and B
/// MUST share at least one shingle in their prefixes of length p(A) = |A| - ceil(t * |A|) + 1.
fn union_prefix_filtered_clones(candidates: &[FuncRef<'_>], state: &mut CloneUnionState) {
    let prefix_index = build_shingle_prefix_index(candidates);
    let mut visited_stamp: Vec<usize> = vec![0; candidates.len()];

    for (i, a) in candidates.iter().enumerate() {
        let len_a = a.shingles.len();
        if len_a == 0 {
            continue;
        }
        let stamp = i + 1;
        for &shingle in &a.shingles[..shingle_prefix_len(len_a)] {
            let Some(bucket) = prefix_index.get(&(a.file.lang, shingle)) else {
                continue;
            };
            for &j in bucket {
                if j <= i || visited_stamp[j] == stamp {
                    continue;
                }
                visited_stamp[j] = stamp;
                maybe_union_clone_pair(candidates, i, j, state);
            }
        }
    }
}

fn is_isolated_singleton_cluster(
    distinct_files: &HashSet<&str>,
    boundary_matchers: &[GlobMatcher],
) -> bool {
    if boundary_matchers.is_empty() {
        return false;
    }
    let mut per_boundary: HashMap<Option<usize>, usize> = HashMap::new();
    for &f in distinct_files {
        *per_boundary
            .entry(boundary_index(f, boundary_matchers))
            .or_insert(0) += 1;
    }
    per_boundary
        .iter()
        .all(|(b_idx, &count)| b_idx.is_some() && count == 1)
}

fn build_clone_cluster_finding(
    candidates: &[FuncRef<'_>],
    members: &[usize],
    distinct_files_len: usize,
    state: &CloneUnionState,
    seq: usize,
) -> Finding {
    let primary = &candidates[members[0]];
    let peers: Vec<&FuncRef<'_>> = members[1..].iter().map(|&i| &candidates[i]).collect();
    let similarity = members
        .iter()
        .map(|&i| state.best_sim[i])
        .fold(0.0_f64, f64::max);
    let is_exact = members.iter().any(|&i| state.exact_edge[i]);

    // Code is the lowest priority axis (State > Coupling > Complexity > Code):
    // clones are Warning/Info (never Error) so duplication never outranks State/Coupling
    // or vetoes legitimate Complexity-reducing un-abstraction.
    let sev = if is_exact || similarity >= 0.92 {
        Severity::Warning
    } else {
        Severity::Info
    };
    let mut metrics = BTreeMap::new();
    metrics.insert(
        "similarity".into(),
        json!((similarity * 100.0).round() / 100.0),
    );
    metrics.insert("exact_alpha_clone".into(), json!(is_exact));
    metrics.insert("cluster_size".into(), json!(members.len()));
    metrics.insert("distinct_files".into(), json!(distinct_files_len));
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

    Finding {
        id: format!("macro-clone-{seq}"),
        rule_id: "cross-file-duplicate-ast".into(),
        layer: Layer::Macro,
        axis: Axis::Code,
        severity: sev,
        message: format!(
            "Modular Mirage (clone cluster of {}): '{}' ({}:{}) and {} share {:.0}% normalized AST structure across {} files.",
            members.len(),
            primary.name,
            primary.file.rel_path,
            primary.start_line,
            peer_summary,
            similarity * 100.0,
            distinct_files_len
        ),
        fix_hint: format!(
            "Review duplicated logic across {} files (starting with '{}' and '{}'). Extract into a shared helper ONLY if doing so does not increase State, Coupling, or Complexity; otherwise keep duplication (or mark with --boundary) to avoid a wrong abstraction.",
            distinct_files_len, primary.file.rel_path, peers[0].file.rel_path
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
    }
}

fn detect_cross_file_clones(
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    boundary_matchers: &[GlobMatcher],
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let candidates = collect_clone_candidates(files, thresholds);
    if candidates.len() < 2 {
        return;
    }

    // Union-Find clustering eliminates O(k^2) pairwise spam when k files share a clone family.
    let mut state = CloneUnionState::new(candidates.len());
    union_exact_hash_clones(&candidates, &mut state);
    union_prefix_filtered_clones(&candidates, &mut state);

    let mut clusters: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..candidates.len() {
        let root = uf_find(&mut state.parent, idx);
        clusters.entry(root).or_default().push(idx);
    }

    for (_root, members) in clusters {
        let distinct_files: HashSet<&str> = members
            .iter()
            .map(|&i| candidates[i].file.rel_path.as_str())
            .collect();
        if distinct_files.len() < 2
            || is_isolated_singleton_cluster(&distinct_files, boundary_matchers)
        {
            continue;
        }
        *seq += 1;
        findings.push(build_clone_cluster_finding(
            &candidates,
            &members,
            distinct_files.len(),
            &state,
            *seq,
        ));
    }
}

struct DepGraph {
    outgoing: BTreeMap<String, BTreeSet<String>>,
    incoming: BTreeMap<String, BTreeSet<String>>,
    edge_line: HashMap<(String, String), usize>,
}

fn build_dependency_graph(
    files: &[CachedFileAnalysis],
    rubydex: &RubydexWorkspaceFacts,
) -> DepGraph {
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
            // For Ruby, Rubydex resolves all constant references with exact lexical & ancestor
            // scoping; keep only explicit `require` / `require_relative` imports here.
            if f.lang == SourceLang::Ruby && imp.raw_specifier.starts_with("zeitwerk:") {
                continue;
            }
            if let Some(target) =
                resolve_import(f.lang, &f.rel_path, &imp.raw_specifier, &all_paths, &stem_index)
                && target != f.rel_path
            {
                outgoing
                    .entry(f.rel_path.clone())
                    .or_default()
                    .insert(target.clone());
                incoming
                    .entry(target.clone())
                    .or_default()
                    .insert(f.rel_path.clone());
                edge_line
                    .entry((f.rel_path.clone(), target))
                    .and_modify(|l| *l = (*l).min(imp.line))
                    .or_insert(imp.line);
            }
        }
    }

    for (src, dst, line) in &rubydex.edges {
        if src != dst && all_paths.contains(src) && all_paths.contains(dst) {
            outgoing.entry(src.clone()).or_default().insert(dst.clone());
            incoming.entry(dst.clone()).or_default().insert(src.clone());
            edge_line
                .entry((src.clone(), dst.clone()))
                .and_modify(|l| *l = (*l).min(*line))
                .or_insert(*line);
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

const IMPORT_EXTENSIONS: &[&str] = &["rb", "ts", "tsx", "js", "jsx", "mts", "mjs", "py", "rs"];

const RAILS_AUTOLOAD_PREFIXES: &[&str] = &[
    "",
    "lib/",
    "app/",
    "app/lib/",
    "app/models/",
    "app/services/",
    "app/forms/",
    "app/jobs/",
    "app/components/",
    "app/controllers/",
    "app/mailers/",
    "app/helpers/",
    "app/tasks/",
    "app/serializers/",
    "app/validators/",
    "app/notifiers/",
    "app/policies/",
    "app/presenters/",
    "app/concerns/",
    "app/models/concerns/",
    "app/controllers/concerns/",
];

fn resolve_from_stem_index(
    stem: &str,
    from_dir: &Path,
    stem_index: &HashMap<String, Vec<String>>,
) -> Option<String> {
    let matches = stem_index.get(stem)?;
    if matches.len() == 1 {
        return Some(matches[0].clone());
    }
    matches
        .iter()
        .find(|m| Path::new(m).parent() == Some(from_dir))
        .cloned()
}

fn resolve_relative_import(
    from_dir: &Path,
    spec: &str,
    all_paths: &HashSet<String>,
) -> Option<String> {
    if !((spec.starts_with('.') && !spec.starts_with("..")) || spec.starts_with("../")) {
        return None;
    }
    let cleaned = spec
        .trim_end_matches(".rb")
        .trim_end_matches(".js")
        .trim_end_matches(".ts");
    let base = normalize_rel_path(&from_dir.join(cleaned));
    if all_paths.contains(&base) {
        return Some(base);
    }
    for ext in IMPORT_EXTENSIONS {
        let cand = format!("{base}.{ext}");
        if all_paths.contains(&cand) {
            return Some(cand);
        }
        let idx_cand = format!("{base}/index.{ext}");
        if all_paths.contains(&idx_cand) {
            return Some(idx_cand);
        }
    }
    None
}

fn resolve_ruby_import(
    from_dir: &Path,
    spec: &str,
    all_paths: &HashSet<String>,
    stem_index: &HashMap<String, Vec<String>>,
) -> Option<String> {
    let is_zeitwerk = spec.starts_with("zeitwerk:");
    let cleaned = spec
        .strip_prefix("zeitwerk:")
        .unwrap_or(spec)
        .trim_end_matches(".rb");

    for prefix in RAILS_AUTOLOAD_PREFIXES {
        let cand = format!("{prefix}{cleaned}.rb");
        if all_paths.contains(&cand) {
            return Some(cand);
        }
    }
    let rel_cand = normalize_rel_path(&from_dir.join(format!("{cleaned}.rb")));
    if all_paths.contains(&rel_cand) {
        return Some(rel_cand);
    }
    if is_zeitwerk {
        return None;
    }
    let suffix = format!("/{cleaned}.rb");
    if let Some(found) = all_paths.iter().find(|p| p.ends_with(&suffix)) {
        return Some(found.clone());
    }
    let stem = Path::new(cleaned).file_name().and_then(|s| s.to_str())?;
    resolve_from_stem_index(stem, from_dir, stem_index)
}

fn resolve_python_import(
    from_dir: &Path,
    spec: &str,
    all_paths: &HashSet<String>,
) -> Option<String> {
    if !spec.contains('.') || spec.contains('/') {
        return None;
    }
    let rel_slash = spec.trim_start_matches('.').replace('.', "/");
    [
        format!("{rel_slash}.py"),
        format!("{rel_slash}/__init__.py"),
        normalize_rel_path(&from_dir.join(format!("{rel_slash}.py"))),
    ]
    .into_iter()
    .find(|cand| all_paths.contains(cand))
}

fn resolve_rust_import(
    from_dir: &Path,
    spec: &str,
    stem_index: &HashMap<String, Vec<String>>,
) -> Option<String> {
    if !spec.starts_with("crate::") && !spec.starts_with("super::") && spec.contains(['/', '.']) {
        return None;
    }
    let token = spec
        .trim_start_matches("crate::")
        .trim_start_matches("super::")
        .split("::")
        .next()
        .unwrap_or("")
        .trim();
    resolve_from_stem_index(token, from_dir, stem_index)
}

fn resolve_import(
    lang: SourceLang,
    from_rel: &str,
    spec: &str,
    all_paths: &HashSet<String>,
    stem_index: &HashMap<String, Vec<String>>,
) -> Option<String> {
    let from_dir = Path::new(from_rel).parent().unwrap_or_else(|| Path::new(""));
    if let Some(found) = resolve_relative_import(from_dir, spec, all_paths) {
        return Some(found);
    }
    if lang == SourceLang::Ruby
        && let Some(found) = resolve_ruby_import(from_dir, spec, all_paths, stem_index)
    {
        return Some(found);
    }
    if let Some(found) = resolve_python_import(from_dir, spec, all_paths) {
        return Some(found);
    }
    resolve_rust_import(from_dir, spec, stem_index)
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

const RAILS_LAYER_PREFIXES: &[(&str, &str)] = &[
    ("app/models/", "model"),
    ("app/jobs/", "job"),
    ("app/mailers/", "mailer"),
    ("app/controllers/", "controller"),
    ("app/forms/", "form"),
    ("app/components/", "component"),
    ("app/serializers/", "serializer"),
    ("app/validators/", "validator"),
    ("app/helpers/", "helper"),
    ("app/services/", "service"),
    ("app/tasks/", "task"),
    ("app/lib/tasks/", "task"),
    ("app/notifiers/", "notifier"),
    ("app/policies/", "policy"),
    ("app/presenters/", "presenter"),
    ("app/lib/", "lib"),
    ("lib/", "lib"),
];

fn classify_rails_layer(rel_path: &str) -> Option<&'static str> {
    RAILS_LAYER_PREFIXES
        .iter()
        .find(|(prefix, _)| rel_path.starts_with(prefix))
        .map(|(_, layer)| *layer)
}

/// Tarjan's Strongly Connected Components algorithm (Tarjan, SIAM J. Comput. 1972) in O(V + E).
/// Excludes Ruby parent/child namespace edges (`foo.rb <-> foo/bar.rb`).
fn find_strongly_connected_components(
    outgoing: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Vec<String>> {
    tarjan_sccs_impl(outgoing, true)
}

struct TarjanState<'a> {
    nodes: Vec<&'a str>,
    adj: Vec<Vec<usize>>,
    next_index: usize,
    indices: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    on_stack: Vec<bool>,
    tarjan_stack: Vec<usize>,
    call_stack: Vec<(usize, usize)>,
    sccs: Vec<Vec<String>>,
}

impl<'a> TarjanState<'a> {
    fn new(outgoing: &'a BTreeMap<String, BTreeSet<String>>, filter_ns_parent_child: bool) -> Self {
        let nodes: Vec<&'a str> = outgoing.keys().map(String::as_str).collect();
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
                            .filter(|dst| {
                                !filter_ns_parent_child || !is_namespace_parent_child(src, dst)
                            })
                            .filter_map(|dst| node_to_idx.get(dst.as_str()).copied())
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect();
        Self {
            nodes,
            adj,
            next_index: 0,
            indices: vec![None; n],
            lowlink: vec![0; n],
            on_stack: vec![false; n],
            tarjan_stack: Vec::new(),
            call_stack: Vec::new(),
            sccs: Vec::new(),
        }
    }

    fn enter_node(&mut self, node: usize) {
        self.indices[node] = Some(self.next_index);
        self.lowlink[node] = self.next_index;
        self.next_index += 1;
        self.tarjan_stack.push(node);
        self.on_stack[node] = true;
        self.call_stack.push((node, 0));
    }

    fn finish_node(&mut self, v: usize) {
        self.call_stack.pop();
        if let Some(&(parent, _)) = self.call_stack.last() {
            self.lowlink[parent] = self.lowlink[parent].min(self.lowlink[v]);
        }
        if self.lowlink[v] != self.indices[v].unwrap() {
            return;
        }
        let mut comp = Vec::new();
        while let Some(w) = self.tarjan_stack.pop() {
            self.on_stack[w] = false;
            comp.push(self.nodes[w].to_string());
            if w == v {
                break;
            }
        }
        if comp.len() >= 2 {
            self.sccs.push(comp);
        }
    }

    fn explore_from(&mut self, start: usize) {
        self.enter_node(start);
        while let Some((v, next_i)) = self.call_stack.last_mut() {
            let v_val = *v;
            if *next_i < self.adj[v_val].len() {
                let w = self.adj[v_val][*next_i];
                *next_i += 1;
                if self.indices[w].is_none() {
                    self.enter_node(w);
                } else if self.on_stack[w] {
                    self.lowlink[v_val] = self.lowlink[v_val].min(self.indices[w].unwrap());
                }
            } else {
                self.finish_node(v_val);
            }
        }
    }
}

fn tarjan_sccs_impl(
    outgoing: &BTreeMap<String, BTreeSet<String>>,
    filter_ns_parent_child: bool,
) -> Vec<Vec<String>> {
    let mut state = TarjanState::new(outgoing, filter_ns_parent_child);
    for start in 0..state.nodes.len() {
        if state.indices[start].is_none() {
            state.explore_from(start);
        }
    }
    state.sccs
}

fn compute_file_instability<'a>(
    files: &'a [CachedFileAnalysis],
    graph: &DepGraph,
) -> HashMap<&'a str, (usize, usize, f64)> {
    let mut instability = HashMap::with_capacity(files.len());
    for f in files {
        let ca = graph.incoming.get(&f.rel_path).map_or(0, BTreeSet::len);
        let ce = graph.outgoing.get(&f.rel_path).map_or(0, BTreeSet::len);
        let denom = (ca + ce) as f64;
        let i_val = if denom == 0.0 { 0.5 } else { (ce as f64) / denom };
        instability.insert(f.rel_path.as_str(), (ca, ce, i_val));
    }
    instability
}

/// Collect cross-layer edges inside an SCC, prioritizing upward edges
/// (e.g. model -> job/mailer/controller) so callers immediately see the inverted edges to break.
fn collect_scc_edges<'a>(
    members: &'a [String],
    graph: &DepGraph,
) -> (Vec<String>, (&'a str, &'a str)) {
    let member_set: HashSet<&str> = members.iter().map(String::as_str).collect();
    let mut upward_edges: Vec<(String, &str, &str)> = Vec::new();
    let mut other_cross_edges: Vec<(String, &str, &str)> = Vec::new();
    let mut rep_edge: Option<(&str, &str)> = None;

    for src in members {
        let Some(targets) = graph.outgoing.get(src) else {
            continue;
        };
        for dst in targets {
            let Some(&dst_ref) = member_set.get(dst.as_str()) else {
                continue;
            };
            if is_namespace_parent_child(src, dst_ref) {
                continue;
            }
            let layers_pair = (classify_rails_layer(src), classify_rails_layer(dst_ref));
            let edge_cross = matches!(layers_pair, (Some(la), Some(lb)) if la != lb);
            if edge_cross {
                let is_upward = matches!(
                    layers_pair,
                    (
                        Some("model"),
                        Some("job" | "mailer" | "controller" | "form" | "task")
                    )
                );
                let eline = *graph.edge_line.get(&(src.clone(), dst.clone())).unwrap_or(&1);
                let label = format!("{src}:{eline} -> {dst_ref}");
                if is_upward {
                    upward_edges.push((label, src.as_str(), dst_ref));
                } else {
                    other_cross_edges.push((label, src.as_str(), dst_ref));
                }
            } else if rep_edge.is_none() {
                rep_edge = Some((src.as_str(), dst_ref));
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
    let primary_pair = rep_edge.unwrap_or((members[0].as_str(), members[1].as_str()));
    (cross_layer_edges, primary_pair)
}

fn format_cycle_members_preview(members: &[String]) -> String {
    if members.len() == 2 {
        return format!("'{}' and '{}'", members[0], members[1]);
    }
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
}

fn describe_cycle_finding(
    members: &[String],
    rails_layers: &BTreeSet<&str>,
    all_rails_models: bool,
    is_sti_pair: bool,
    primary_file: &str,
    peer_file: &str,
) -> (Severity, String, String) {
    let members_preview = format_cycle_members_preview(members);
    if all_rails_models {
        let kind_note = if is_sti_pair {
            "STI parent/subclass model cycle"
        } else {
            "same-layer Rails model cycle"
        };
        return (
            Severity::Info,
            format!(
                "Rails Model Cycle ({kind_note}): {members_preview} form a strongly connected component."
            ),
            format!(
                "Bidirectional ActiveRecord/model references among {members_preview} are often expected; extract a shared service only if coupling grows."
            ),
        );
    }
    if rails_layers.len() >= 2 {
        let layer_list: Vec<&str> = rails_layers.iter().copied().collect();
        return (
            Severity::Error,
            format!(
                "Modular Mirage (cross-layer {} cycle, {} modules): {} form a circular dependency.",
                layer_list.join(" <-> "),
                members.len(),
                members_preview
            ),
            format!(
                "Break the cross-layer cycle starting at '{primary_file}' -> '{peer_file}' by inverting the dependency direction."
            ),
        );
    }
    (
        Severity::Error,
        format!(
            "Modular Mirage ({}-module cycle): {} form a circular dependency.",
            members.len(),
            members_preview
        ),
        format!(
            "Break the cycle between '{primary_file}' and '{peer_file}' by extracting shared types or merging artificially split files."
        ),
    )
}

fn build_cycle_finding(
    mut members: Vec<String>,
    graph: &DepGraph,
    inheritance: &InheritanceIndex,
    seq: usize,
) -> Finding {
    members.sort();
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

    let (cross_layer_edges, (primary_file, peer_file)) = collect_scc_edges(&members, graph);
    let line = *graph
        .edge_line
        .get(&(primary_file.to_string(), peer_file.to_string()))
        .unwrap_or(&1);

    let (severity, message, fix_hint) = describe_cycle_finding(
        &members,
        &rails_layers,
        all_rails_models,
        is_sti_pair,
        primary_file,
        peer_file,
    );

    let primary_owned = primary_file.to_string();
    let related_locations: Vec<Location> = members
        .iter()
        .filter(|m| m.as_str() != primary_owned)
        .take(5)
        .map(|m| {
            let rline = *graph
                .edge_line
                .get(&(m.clone(), primary_owned.clone()))
                .unwrap_or(&1);
            Location {
                file: m.clone(),
                start_line: rline,
                end_line: rline,
                symbol: None,
            }
        })
        .collect();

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

    Finding {
        id: format!("macro-cycle-{seq}"),
        rule_id: "dependency-cycle".into(),
        layer: Layer::Macro,
        axis: Axis::Coupling,
        severity,
        message,
        fix_hint,
        location: Location {
            file: primary_owned,
            start_line: line,
            end_line: line,
            symbol: None,
        },
        related_locations,
        metrics,
        context: Vec::new(),
        in_diff: false,
    }
}

fn detect_sdp_findings(
    graph: &DepGraph,
    instability: &HashMap<&str, (usize, usize, f64)>,
    inheritance: &InheritanceIndex,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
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
            if is_namespace_parent_child(src, dst)
                || inheritance.is_subclass_of(dst, src)
                || inheritance.mixes_in(src, dst)
            {
                continue;
            }
            let (dst_ca, dst_ce, dst_i) = instability[dst.as_str()];
            if dst_i - src_i < 0.35 || dst_ce < 2 {
                continue;
            }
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
                axis: Axis::Coupling,
                severity: Severity::Warning,
                message: format!(
                    "Modular Mirage (Unstable Dependency): stable module '{src}' (I={src_i:.2}, fan-in={src_ca}) depends on unstable '{dst}' (I={dst_i:.2}, fan-out={dst_ce})."
                ),
                fix_hint: format!(
                    "Invert the dependency from '{src}' -> '{dst}' via an interface/contract or relocate shared logic into '{src}'."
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

fn detect_dependency_smells(
    files: &[CachedFileAnalysis],
    graph: &DepGraph,
    inheritance: &InheritanceIndex,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let instability = compute_file_instability(files, graph);

    // 2a. Dependency Cycles via Tarjan's Strongly Connected Components (O(V + E))
    for members in find_strongly_connected_components(&graph.outgoing) {
        if members.len() < 2 {
            continue;
        }
        *seq += 1;
        findings.push(build_cycle_finding(members, graph, inheritance, *seq));
    }

    // 2b. Unstable Dependency Principle (SDP) Violation
    detect_sdp_findings(graph, &instability, inheritance, seq, findings);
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

struct PackageEdgeData<'a> {
    pkg_file_count: BTreeMap<String, usize>,
    pkg_outgoing: BTreeMap<String, BTreeSet<String>>,
    pkg_pair_edges: BTreeMap<(String, String), Vec<String>>,
    ca_external_files: BTreeMap<String, HashSet<&'a str>>,
    ce_internal_files: BTreeMap<String, HashSet<&'a str>>,
    incoming_edge_counts: BTreeMap<String, usize>,
    outgoing_edge_counts: BTreeMap<String, usize>,
}

fn collect_package_edges<'a>(
    files: &[CachedFileAnalysis],
    graph: &'a DepGraph,
    isolated_boundaries: &[String],
    boundary_matchers: &[GlobMatcher],
) -> PackageEdgeData<'a> {
    let mut file_to_pkg: HashMap<&str, String> = HashMap::with_capacity(files.len());
    let mut pkg_file_count: BTreeMap<String, usize> = BTreeMap::new();
    for f in files {
        let pkg = architectural_package_key(&f.rel_path, isolated_boundaries, boundary_matchers);
        *pkg_file_count.entry(pkg.clone()).or_insert(0) += 1;
        file_to_pkg.insert(f.rel_path.as_str(), pkg);
    }

    let mut pkg_outgoing: BTreeMap<String, BTreeSet<String>> = pkg_file_count
        .keys()
        .map(|pkg| (pkg.clone(), BTreeSet::new()))
        .collect();
    let mut pkg_pair_edges: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut ca_external_files: BTreeMap<String, HashSet<&'a str>> = BTreeMap::new();
    let mut ce_internal_files: BTreeMap<String, HashSet<&'a str>> = BTreeMap::new();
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

    PackageEdgeData {
        pkg_file_count,
        pkg_outgoing,
        pkg_pair_edges,
        ca_external_files,
        ce_internal_files,
        incoming_edge_counts,
        outgoing_edge_counts,
    }
}

fn build_package_metrics(data: &PackageEdgeData<'_>) -> Vec<PackageMetrics> {
    let mut packages: Vec<PackageMetrics> = data
        .pkg_file_count
        .iter()
        .filter_map(|(pkg, &file_cnt)| {
            let ca = data.ca_external_files.get(pkg).map_or(0, HashSet::len);
            let ce = data.ce_internal_files.get(pkg).map_or(0, HashSet::len);
            let inc = data.incoming_edge_counts.get(pkg).copied().unwrap_or(0);
            let out = data.outgoing_edge_counts.get(pkg).copied().unwrap_or(0);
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
    packages
}

fn build_package_cycles(data: &PackageEdgeData<'_>) -> Vec<PackageCycleSummary> {
    let mut package_cycles = Vec::new();
    for scc in tarjan_sccs_impl(&data.pkg_outgoing, false) {
        if scc.len() < 2 {
            continue;
        }
        let scc_set: HashSet<&str> = scc.iter().map(String::as_str).collect();
        let mut edge_counts: Vec<PackageEdgeSummary> = data
            .pkg_pair_edges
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
    package_cycles
}

/// Condenses the file-level dependency graph into architectural packages and computes
/// exact Robert C. Martin package coupling metrics (Ca, Ce, I = Ce/(Ca+Ce)) and package-level Tarjan SCCs.
fn compute_package_graph(
    files: &[CachedFileAnalysis],
    graph: &DepGraph,
    isolated_boundaries: &[String],
    boundary_matchers: &[GlobMatcher],
) -> (Vec<PackageMetrics>, Vec<PackageCycleSummary>) {
    let data = collect_package_edges(files, graph, isolated_boundaries, boundary_matchers);
    let packages = build_package_metrics(&data);
    let package_cycles = build_package_cycles(&data);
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

fn detect_cochange_findings(
    git: &GitHistorySignals,
    known_files: &HashSet<&str>,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    for pair in &git.co_changes {
        if !known_files.contains(pair.file_a.as_str())
            || !known_files.contains(pair.file_b.as_str())
            || is_test_pair(&pair.file_a, &pair.file_b)
        {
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
            axis: Axis::Coupling,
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
}

fn compute_churn_p90(git: &GitHistorySignals, known_files: &HashSet<&str>) -> (usize, usize) {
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
    (active_count, churn_p90)
}

fn build_file_complexity_map(
    files: &[CachedFileAnalysis],
) -> HashMap<&str, (usize, usize, usize, usize)> {
    let mut map = HashMap::with_capacity(files.len());
    for f in files {
        let max_cog = f.function_metrics.iter().map(|m| m.cognitive).max().unwrap_or(0);
        let sum_cog: usize = f.function_metrics.iter().map(|m| m.cognitive).sum();
        let max_cyc = f.function_metrics.iter().map(|m| m.cyclomatic).max().unwrap_or(0);
        map.insert(f.rel_path.as_str(), (max_cog, sum_cog, max_cyc, f.functions_count));
    }
    map
}

fn detect_churn_hotspot_findings(
    git: &GitHistorySignals,
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    known_files: &HashSet<&str>,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if git.commits_scanned < 5 {
        return;
    }
    let file_complexity = build_file_complexity_map(files);
    let (active_count, churn_p90) = compute_churn_p90(git, known_files);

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
        let single_fn_complex =
            max_cog >= thresholds.max_cognitive || max_cyc >= thresholds.max_cyclomatic;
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
            axis: Axis::Complexity,
            severity,
            message: format!(
                "Change-Complexity Hotspot: '{path}' changed in {commits}/{} non-merge commits (p90={churn_p90}) with max_cognitive={max_cog}, sum_cognitive={sum_cog}, max_cyclomatic={max_cyc}.",
                git.commits_scanned
            ),
            fix_hint: format!(
                "Prioritize simplifying the highest-complexity methods in '{path}' and guard them with targeted tests before further changes."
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

fn detect_git_coupling(
    git: &GitHistorySignals,
    files: &[CachedFileAnalysis],
    thresholds: &ThresholdConfig,
    known_files: &HashSet<&str>,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    detect_cochange_findings(git, known_files, seq, findings);
    detect_churn_hotspot_findings(git, files, thresholds, known_files, seq, findings);
}
