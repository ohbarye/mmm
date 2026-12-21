use rayon::prelude::*;
use rubydex::{
    indexing::{IndexerBackend, LanguageId, build_local_graph},
    model::{
        declaration::{Declaration, Namespace},
        definitions::Definition,
        graph::Graph,
        ids::{ConstantReferenceId, DeclarationId, DefinitionId, UriId},
    },
    resolution::Resolver,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Cross-file Ruby facts resolved via Rubydex's static constant/namespace/inheritance resolver.
#[derive(Debug, Default)]
pub struct RubydexWorkspaceFacts {
    /// Resolved Ruby constant-reference edges: `(src_rel_path, dst_rel_path, min_1based_line)`.
    pub edges: Vec<(String, String, usize)>,
    /// Resolved Ruby class inheritance edges: `(child_rel_path, parent_rel_path)`.
    pub superclass_edges: Vec<(String, String)>,
    /// Resolved Ruby mixin edges (`include`/`prepend`/`extend`): `(consumer_rel_path, mixin_rel_path)`.
    pub mixin_edges: Vec<(String, String)>,
}

fn compute_line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    line_starts.partition_point(|&s| s <= offset).max(1)
}

fn is_constant_path_prefix(source: &str, end_offset: usize) -> bool {
    source
        .get(end_offset..)
        .is_some_and(|rest| rest.trim_start().starts_with("::"))
}

/// Build the workspace Rubydex graph from already-read `(rel_path, source)` pairs in parallel,
/// merging in deterministic `rel_path` order and running full constant & ancestor resolution.
fn build_and_resolve_graph(ruby_files: &[(&str, &str)], jobs: usize) -> Graph {
    let build_one = |&(rel_path, source): &(&str, &str)| {
        build_local_graph(
            rel_path.into(),
            source,
            &LanguageId::Ruby,
            IndexerBackend::RubyIndexer,
        )
    };

    let local_graphs = if jobs > 0
        && let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(jobs).build()
    {
        pool.install(|| ruby_files.par_iter().map(build_one).collect::<Vec<_>>())
    } else {
        ruby_files.par_iter().map(build_one).collect::<Vec<_>>()
    };

    let mut graph = Graph::new();
    for local_graph in local_graphs {
        graph.consume_document_changes(local_graph);
    }

    let mut resolver = Resolver::new(&mut graph);
    resolver.resolve();
    graph
}

/// Identify Class/Module definitions that own substantive members (anything other than nested
/// Class/Module namespace shells) or declare a superclass or mixins.
///
/// Pure namespace shells (`class Outer; class Inner < Base; end; end`) are excluded as dependency
/// targets when a declaration has multiple definitions across files, preventing spurious fan-in/SCCs
/// on Rails namespace directories without arbitrary file-count thresholds.
fn collect_substantive_namespace_defs(graph: &Graph) -> HashSet<DefinitionId> {
    let mut substantive = HashSet::new();
    for (def_id, def) in graph.definitions() {
        match def {
            Definition::Class(c) => {
                if c.superclass_ref().is_some() || !c.mixins().is_empty() {
                    substantive.insert(*def_id);
                }
            }
            Definition::Module(m) => {
                if !m.mixins().is_empty() {
                    substantive.insert(*def_id);
                }
            }
            _ => {
                if let Some(parent_id) = def.lexical_nesting_id() {
                    substantive.insert(*parent_id);
                }
            }
        }
    }
    substantive
}

fn collect_declaration_target_files<'a>(
    graph: &Graph,
    uri_id_to_rel: &HashMap<UriId, &'a str>,
    substantive_ns_defs: &HashSet<DefinitionId>,
) -> HashMap<DeclarationId, Vec<&'a str>> {
    let mut targets: HashMap<DeclarationId, Vec<&'a str>> = HashMap::new();
    for (decl_id, decl) in graph.declarations() {
        let is_ns = matches!(
            decl,
            Declaration::Namespace(Namespace::Class(_) | Namespace::Module(_))
        );
        let all_defs = decl.definitions();
        let mut files: BTreeSet<&'a str> = BTreeSet::new();
        for def_id in all_defs {
            if is_ns && all_defs.len() > 1 && !substantive_ns_defs.contains(def_id) {
                continue;
            }
            if let Some(def) = graph.definitions().get(def_id)
                && let Some(&dst_rel) = uri_id_to_rel.get(def.uri_id())
            {
                files.insert(dst_rel);
            }
        }
        if !files.is_empty() {
            targets.insert(*decl_id, files.into_iter().collect());
        }
    }
    targets
}

fn resolve_cref_targets<'a, 'b>(
    graph: &Graph,
    cref_id: &ConstantReferenceId,
    decl_targets: &'b HashMap<DeclarationId, Vec<&'a str>>,
) -> Option<&'b [&'a str]> {
    let cref = graph.constant_references().get(cref_id)?;
    let decl_id = graph.name_id_to_declaration_id(*cref.name_id())?;
    decl_targets.get(decl_id).map(Vec::as_slice)
}

fn collect_resolved_constant_edges<'a>(
    graph: &Graph,
    uri_id_to_rel: &HashMap<UriId, &'a str>,
    source_by_rel: &HashMap<&'a str, &'a str>,
    decl_targets: &HashMap<DeclarationId, Vec<&'a str>>,
) -> Vec<(String, String, usize)> {
    let mut line_starts_cache: HashMap<&'a str, Vec<usize>> = HashMap::new();
    let mut edge_min_line: BTreeMap<(&'a str, &'a str), usize> = BTreeMap::new();

    for cref in graph.constant_references().values() {
        let Some(&src_rel) = uri_id_to_rel.get(&cref.uri_id()) else {
            continue;
        };
        let Some(&src_text) = source_by_rel.get(src_rel) else {
            continue;
        };
        if is_constant_path_prefix(src_text, cref.offset().end() as usize) {
            continue;
        }
        let Some(decl_id) = graph.name_id_to_declaration_id(*cref.name_id()) else {
            continue;
        };
        let Some(dst_files) = decl_targets.get(decl_id) else {
            continue;
        };

        let starts = line_starts_cache
            .entry(src_rel)
            .or_insert_with(|| compute_line_starts(src_text));
        let line = offset_to_line(starts, cref.offset().start() as usize);

        for &dst_rel in dst_files {
            if dst_rel == src_rel {
                continue;
            }
            edge_min_line
                .entry((src_rel, dst_rel))
                .and_modify(|existing| *existing = (*existing).min(line))
                .or_insert(line);
        }
    }

    edge_min_line
        .into_iter()
        .map(|((src, dst), line)| (src.to_string(), dst.to_string(), line))
        .collect()
}

struct InheritanceEdges {
    superclass_edges: Vec<(String, String)>,
    mixin_edges: Vec<(String, String)>,
}

fn record_mixins<'a>(
    graph: &Graph,
    src_rel: &'a str,
    mixins: &[rubydex::model::definitions::Mixin],
    decl_targets: &HashMap<DeclarationId, Vec<&'a str>>,
    mixin_set: &mut BTreeSet<(&'a str, &'a str)>,
) {
    for mx in mixins {
        let Some(dst_files) = resolve_cref_targets(graph, mx.constant_reference_id(), decl_targets)
        else {
            continue;
        };
        for &dst_rel in dst_files {
            if dst_rel != src_rel {
                mixin_set.insert((src_rel, dst_rel));
            }
        }
    }
}

fn record_superclass<'a>(
    graph: &Graph,
    src_rel: &'a str,
    superclass_ref: Option<&ConstantReferenceId>,
    decl_targets: &HashMap<DeclarationId, Vec<&'a str>>,
    superclass_set: &mut BTreeSet<(&'a str, &'a str)>,
) {
    let Some(sref_id) = superclass_ref else {
        return;
    };
    let Some(dst_files) = resolve_cref_targets(graph, sref_id, decl_targets) else {
        return;
    };
    for &dst_rel in dst_files {
        if dst_rel != src_rel {
            superclass_set.insert((src_rel, dst_rel));
        }
    }
}

fn collect_inheritance_and_mixin_edges<'a>(
    graph: &Graph,
    uri_id_to_rel: &HashMap<UriId, &'a str>,
    decl_targets: &HashMap<DeclarationId, Vec<&'a str>>,
) -> InheritanceEdges {
    let mut superclass_set: BTreeSet<(&'a str, &'a str)> = BTreeSet::new();
    let mut mixin_set: BTreeSet<(&'a str, &'a str)> = BTreeSet::new();

    for def in graph.definitions().values() {
        let Some(&src_rel) = uri_id_to_rel.get(def.uri_id()) else {
            continue;
        };
        match def {
            Definition::Class(c) => {
                record_superclass(
                    graph,
                    src_rel,
                    c.superclass_ref(),
                    decl_targets,
                    &mut superclass_set,
                );
                record_mixins(graph, src_rel, c.mixins(), decl_targets, &mut mixin_set);
            }
            Definition::Module(m) => {
                record_mixins(graph, src_rel, m.mixins(), decl_targets, &mut mixin_set);
            }
            Definition::SingletonClass(sc) => {
                record_mixins(graph, src_rel, sc.mixins(), decl_targets, &mut mixin_set);
            }
            _ => {}
        }
    }

    let superclass_edges = superclass_set
        .into_iter()
        .map(|(c, p)| (c.to_string(), p.to_string()))
        .collect();
    let mixin_edges = mixin_set
        .into_iter()
        .map(|(c, m)| (c.to_string(), m.to_string()))
        .collect();
    InheritanceEdges {
        superclass_edges,
        mixin_edges,
    }
}

/// Analyze all workspace Ruby files with Rubydex to obtain lexically-accurate cross-file
/// constant dependency edges, superclass inheritance edges, and mixin edges.
pub fn analyze_ruby_workspace(ruby_files: &[(&str, &str)], jobs: usize) -> RubydexWorkspaceFacts {
    if ruby_files.is_empty() {
        return RubydexWorkspaceFacts::default();
    }

    let source_by_rel: HashMap<&str, &str> = ruby_files.iter().copied().collect();
    let graph = build_and_resolve_graph(ruby_files, jobs);

    let mut uri_id_to_rel: HashMap<UriId, &str> = HashMap::with_capacity(ruby_files.len());
    for (uid, doc) in graph.documents() {
        if let Some((&rel, _)) = source_by_rel.get_key_value(doc.uri()) {
            uri_id_to_rel.insert(*uid, rel);
        }
    }

    let substantive_ns_defs = collect_substantive_namespace_defs(&graph);
    let decl_targets =
        collect_declaration_target_files(&graph, &uri_id_to_rel, &substantive_ns_defs);

    let edges =
        collect_resolved_constant_edges(&graph, &uri_id_to_rel, &source_by_rel, &decl_targets);
    let inh = collect_inheritance_and_mixin_edges(&graph, &uri_id_to_rel, &decl_targets);

    RubydexWorkspaceFacts {
        edges,
        superclass_edges: inh.superclass_edges,
        mixin_edges: inh.mixin_edges,
    }
}
