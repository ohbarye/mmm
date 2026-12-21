use crate::cache::CachedFileAnalysis;
use crate::model::{Axis, Finding, Layer, Location, Severity, StateMetricsSummary};
use crate::rubydex_adapter::RubydexWorkspaceFacts;
use ruby_prism::{
    AliasMethodNode, CallNode, CallOperatorWriteNode, ClassNode, ClassVariableAndWriteNode,
    ClassVariableOperatorWriteNode, ClassVariableOrWriteNode, ClassVariableTargetNode,
    ClassVariableWriteNode, ConstantWriteNode, DefNode, DefinedNode, GlobalVariableAndWriteNode,
    GlobalVariableOperatorWriteNode, GlobalVariableOrWriteNode, GlobalVariableTargetNode,
    GlobalVariableWriteNode, IndexAndWriteNode, IndexOperatorWriteNode, IndexOrWriteNode,
    InstanceVariableAndWriteNode, InstanceVariableOperatorWriteNode, InstanceVariableOrWriteNode,
    InstanceVariableReadNode, InstanceVariableTargetNode, InstanceVariableWriteNode, ModuleNode,
    Node as PrismNode, ParametersNode, RescueNode, SingletonClassNode, Visit,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const VIEW_LAYER_PREFIXES: &[&str] = &[
    "app/controllers/",
    "app/mailers/",
    "app/helpers/",
    "app/components/",
    "app/views/",
    "app/presenters/",
];

const RECEIVER_MUTATOR_METHODS: &[&str] = &[
    "[]=",
    "<<",
    "push",
    "pop",
    "shift",
    "unshift",
    "delete",
    "delete_if",
    "clear",
    "merge!",
    "concat",
    "replace",
    "store",
    "update",
];

const PERSISTENCE_CALLBACK_MACROS: &[&str] = &[
    "before_save",
    "around_save",
    "after_save",
    "before_create",
    "around_create",
    "after_create",
    "before_update",
    "around_update",
    "after_update",
    "before_destroy",
    "around_destroy",
    "after_destroy",
    "after_commit",
    "after_create_commit",
    "after_update_commit",
    "after_destroy_commit",
    "after_save_commit",
    "after_rollback",
    "before_commit",
];

const SHARED_ACCESSOR_MACROS: &[&str] = &[
    "cattr_accessor",
    "cattr_writer",
    "mattr_accessor",
    "mattr_writer",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedStateSite {
    pub owner: String,
    pub method: String,
    pub slot: String,
    pub kind: String,
    pub line: usize,
    pub synchronized: bool,
    pub memoized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldFlowFact {
    pub field: String,
    pub writers: Vec<String>,
    pub readers: Vec<String>,
    pub write_sites: usize,
    pub receiver_mutated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassStateFact {
    pub owner: String,
    pub start_line: usize,
    pub end_line: usize,
    pub post_ctor_mutation_sites: usize,
    pub cross_method_flow_fields: usize,
    pub read_after_write_fields: usize,
    pub multi_writer_fields: usize,
    pub receiver_mutation_fields: usize,
    pub accumulator_fields: usize,
    pub sample_fields: Vec<String>,
    pub sample_methods: Vec<String>,
    #[serde(default)]
    pub cross_method_field_names: Vec<String>,
    #[serde(default)]
    pub field_flows: Vec<FieldFlowFact>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OwnerIvarProfile {
    pub owner: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_module: bool,
    pub frozen_in_init: bool,
    #[serde(default)]
    pub post_ctor_writes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub memo_writes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub init_writes: Vec<String>,
    #[serde(default)]
    pub reads: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub receiver_mutated: Vec<String>,
    #[serde(default)]
    pub class_attributes: BTreeMap<String, usize>,
    #[serde(default)]
    pub class_attr_mutations: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileStateFacts {
    pub measured: bool,
    #[serde(default)]
    pub shared_writes: Vec<SharedStateSite>,
    #[serde(default)]
    pub class_states: Vec<ClassStateFact>,
    #[serde(default)]
    pub owner_profiles: Vec<OwnerIvarProfile>,
    #[serde(default)]
    pub rails_persistence_callbacks: usize,
}

pub struct StateAnalysisOutput {
    pub findings: Vec<Finding>,
    pub summary: StateMetricsSummary,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Assign,
    OpAddSub,
    OpOther,
    OrAssign,
    AndAssign,
    Target,
    ReceiverMut,
    ReceiverIndexOr,
    DynamicSet,
}

#[derive(Clone)]
struct RawIvarWrite {
    method: String,
    ivar: String,
    kind: WriteKind,
    guarded_by_defined: bool,
    is_perform_param_bind: bool,
    is_trivial_setter: bool,
}

#[derive(Default)]
struct RawClassState {
    start_line: usize,
    end_line: usize,
    is_module: bool,
    init_ivars: HashSet<String>,
    init_int_ivars: HashSet<String>,
    init_calls: HashSet<String>,
    method_calls: HashMap<String, HashSet<String>>,
    aliases: Vec<(String, String)>,
    writes: Vec<RawIvarWrite>,
    reads: HashMap<String, HashSet<String>>,
    or_empty_hash_ivars: HashSet<String>,
    frozen_in_init: bool,
    class_attributes: BTreeMap<String, usize>,
    class_attr_mutations: Vec<(String, usize)>,
}

#[derive(Clone)]
struct OwnerFrame {
    name: String,
    is_singleton: bool,
    is_class_methods: bool,
}

#[derive(Clone)]
struct MethodFrame {
    name: String,
    is_singleton: bool,
    defined_ivars: HashSet<String>,
    param_names: HashSet<String>,
    is_trivial_setter: bool,
}

struct MethodPreScan<'a> {
    source: &'a str,
    defined_ivars: HashSet<String>,
    calls_made: HashSet<String>,
    calls_freeze: bool,
}

impl<'pr> Visit<'pr> for MethodPreScan<'_> {
    fn visit_defined_node(&mut self, node: &DefinedNode<'pr>) {
        if let Some(iv) = node.value().as_instance_variable_read_node() {
            let name = String::from_utf8_lossy(iv.name().as_slice()).into_owned();
            self.defined_ivars.insert(name);
        }
        ruby_prism::visit_defined_node(self, node);
    }

    fn visit_call_node(&mut self, node: &CallNode<'pr>) {
        if node.receiver().is_none() {
            let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
            if name == "freeze" {
                self.calls_freeze = true;
            }
            self.calls_made.insert(name);
        } else if node.name().as_slice() == b"freeze"
            && let Some(recv) = node.receiver()
            && slice_node(self.source, &recv) == "self"
        {
            self.calls_freeze = true;
        }
        ruby_prism::visit_call_node(self, node);
    }

    fn visit_rescue_node(&mut self, node: &RescueNode<'pr>) {
        let mut current = Some(node.as_node());
        while let Some(cur) = current {
            let Some(rn) = cur.as_rescue_node() else { break };
            if let Some(stmts) = rn.statements() {
                self.visit(&stmts.as_node());
            }
            current = rn.subsequent().map(|s| s.as_node());
        }
    }
}

struct RubyStateCollector<'a> {
    source: &'a str,
    line_starts: &'a [usize],
    owner_stack: Vec<OwnerFrame>,
    method_stack: Vec<MethodFrame>,
    synchronized_depth: usize,
    mutable_constants: HashSet<String>,
    shared_writes: Vec<SharedStateSite>,
    classes: BTreeMap<String, RawClassState>,
    rails_persistence_callbacks: usize,
}

fn slice_node<'a>(source: &'a str, node: &PrismNode<'_>) -> &'a str {
    let loc = node.location();
    let start = (loc.start() as usize).min(source.len());
    let end = (loc.end() as usize).min(source.len());
    if start <= end { &source[start..end] } else { "" }
}

fn offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(i) => i + 1,
        Err(i) => i.max(1),
    }
}

fn collect_param_names(params: &ParametersNode<'_>) -> HashSet<String> {
    let mut out = HashSet::new();
    for p in params.requireds().iter() {
        if let Some(r) = p.as_required_parameter_node() {
            out.insert(String::from_utf8_lossy(r.name().as_slice()).into_owned());
        }
    }
    for p in params.optionals().iter() {
        if let Some(o) = p.as_optional_parameter_node() {
            out.insert(String::from_utf8_lossy(o.name().as_slice()).into_owned());
        }
    }
    for p in params.keywords().iter() {
        if let Some(rk) = p.as_required_keyword_parameter_node() {
            out.insert(String::from_utf8_lossy(rk.name().as_slice()).into_owned());
        } else if let Some(ok) = p.as_optional_keyword_parameter_node() {
            out.insert(String::from_utf8_lossy(ok.name().as_slice()).into_owned());
        }
    }
    out
}

fn is_setter_name(name: &str) -> bool {
    name.ends_with('=') && !matches!(name, "==" | "!=" | "===" | "<=" | ">=")
}

fn is_ctor_family(name: &str) -> bool {
    matches!(
        name,
        "initialize" | "initialize_copy" | "initialize_dup" | "initialize_clone"
    )
}

fn is_trivial_setter_def(def_node: &DefNode<'_>, name: &str) -> bool {
    if !is_setter_name(name) {
        return false;
    }
    let Some(body) = def_node.body() else { return false };
    let Some(stmts) = body.as_statements_node() else { return false };
    if stmts.body().len() != 1 {
        return false;
    }
    stmts
        .body()
        .iter()
        .next()
        .is_some_and(|n| n.as_instance_variable_write_node().is_some())
}

fn is_mutable_container_rhs(source: &str, value: &PrismNode<'_>) -> bool {
    if value.as_hash_node().is_some() || value.as_array_node().is_some() {
        return true;
    }
    let text = slice_node(source, value).trim();
    if text.ends_with(".freeze") {
        return false;
    }
    text.starts_with("Hash.new")
        || text.starts_with("Array.new")
        || text.starts_with("Set.new")
        || text.starts_with("Concurrent::Map.new")
}

fn extract_symbol_or_string(node: &PrismNode<'_>) -> Option<String> {
    if let Some(sym) = node.as_symbol_node() {
        return Some(String::from_utf8_lossy(sym.unescaped()).into_owned());
    }
    if let Some(str_n) = node.as_string_node() {
        return Some(String::from_utf8_lossy(str_n.unescaped()).into_owned());
    }
    None
}

fn is_empty_hash_expr(source: &str, node: &PrismNode<'_>) -> bool {
    if let Some(h) = node.as_hash_node() {
        return h.elements().is_empty();
    }
    let text = slice_node(source, node).trim();
    text == "{}" || text.starts_with("Hash.new")
}

impl<'a> RubyStateCollector<'a> {
    fn new(source: &'a str, line_starts: &'a [usize]) -> Self {
        Self {
            source,
            line_starts,
            owner_stack: Vec::new(),
            method_stack: Vec::new(),
            synchronized_depth: 0,
            mutable_constants: HashSet::new(),
            shared_writes: Vec::new(),
            classes: BTreeMap::new(),
            rails_persistence_callbacks: 0,
        }
    }

    fn current_owner(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for f in &self.owner_stack {
            let trimmed = f.name.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rooted) = trimmed.strip_prefix("::") {
                parts.clear();
                if !rooted.is_empty() {
                    parts.push(rooted);
                }
            } else {
                parts.push(trimmed);
            }
        }
        if parts.is_empty() {
            "<top>".to_string()
        } else {
            parts.join("::")
        }
    }

    fn current_method_name(&self) -> String {
        self.method_stack
            .last()
            .map(|m| m.name.clone())
            .unwrap_or_else(|| "<class_body>".to_string())
    }

    fn in_class_level_scope(&self) -> bool {
        if let Some(m) = self.method_stack.last() {
            return m.is_singleton;
        }
        !self.owner_stack.is_empty()
    }

    fn record_shared(&mut self, slot: String, kind: &str, line: usize, memoized: bool) {
        self.shared_writes.push(SharedStateSite {
            owner: self.current_owner(),
            method: self.current_method_name(),
            slot,
            kind: kind.to_string(),
            line,
            synchronized: self.synchronized_depth > 0,
            memoized,
        });
    }

    fn record_ivar_write(
        &mut self,
        name: String,
        line: usize,
        kind: WriteKind,
        value: Option<&PrismNode<'_>>,
    ) {
        if self.in_class_level_scope() {
            if self.method_stack.is_empty() {
                return;
            }
            let memoized = matches!(kind, WriteKind::OrAssign);
            self.record_shared(name, "class_instance_variable", line, memoized);
            return;
        }

        let Some(meth) = self.method_stack.last().cloned() else {
            return;
        };
        let owner = self.current_owner();
        let entry = self.classes.entry(owner).or_default();

        if is_ctor_family(&meth.name) {
            entry.init_ivars.insert(name.clone());
            if value.is_some_and(|v| v.as_integer_node().is_some()) {
                entry.init_int_ivars.insert(name);
            }
            return;
        }

        if matches!(kind, WriteKind::OrAssign)
            && value.is_some_and(|v| is_empty_hash_expr(self.source, v))
        {
            entry.or_empty_hash_ivars.insert(name.clone());
        }

        let is_perform_param_bind = meth.name == "perform"
            && matches!(kind, WriteKind::Assign)
            && value.is_some_and(|v| {
                v.as_local_variable_read_node().is_some_and(|lv| {
                    let lv_name = String::from_utf8_lossy(lv.name().as_slice());
                    meth.param_names.contains(lv_name.as_ref())
                })
            });

        let guarded_by_defined = meth.defined_ivars.contains(&name);
        entry.writes.push(RawIvarWrite {
            method: meth.name,
            ivar: name,
            kind,
            guarded_by_defined,
            is_perform_param_bind,
            is_trivial_setter: meth.is_trivial_setter,
        });
    }

    fn record_ivar_read(&mut self, name: String) {
        if self.in_class_level_scope() {
            return;
        }
        let Some(meth) = self.method_stack.last() else { return };
        if is_ctor_family(&meth.name) {
            return;
        }
        let owner = self.current_owner();
        self.classes
            .entry(owner)
            .or_default()
            .reads
            .entry(name)
            .or_default()
            .insert(meth.name.clone());
    }

    fn handle_class_level_macro(&mut self, node: &CallNode<'_>, mname: &str, line: usize) {
        if PERSISTENCE_CALLBACK_MACROS.contains(&mname) {
            let sym_count = node
                .arguments()
                .map(|args| {
                    args.arguments()
                        .iter()
                        .filter(|a| a.as_symbol_node().is_some())
                        .count()
                })
                .unwrap_or(0);
            self.rails_persistence_callbacks += sym_count.max(1);
            return;
        }
        if SHARED_ACCESSOR_MACROS.contains(&mname) {
            self.record_shared(mname.to_string(), "class_mutable_accessor", line, false);
            return;
        }
        if mname == "class_attribute" {
            if let Some(args) = node.arguments() {
                let owner = self.current_owner();
                let entry = self.classes.entry(owner).or_default();
                for arg in args.arguments().iter() {
                    if let Some(sym) = extract_symbol_or_string(&arg) {
                        entry.class_attributes.entry(sym).or_insert(line);
                    }
                }
            }
            let text = slice_node(self.source, &node.as_node());
            let mutable_default = (text.contains("default: []") || text.contains("default: {}"))
                && !text.contains(".freeze");
            if mutable_default {
                self.record_shared("class_attribute".into(), "class_mutable_accessor", line, false);
            }
            return;
        }
        if matches!(mname, "attr_reader" | "attr_accessor")
            && let Some(args) = node.arguments()
        {
            let owner = self.current_owner();
            let entry = self.classes.entry(owner).or_default();
            for arg in args.arguments().iter() {
                if let Some(sym) = extract_symbol_or_string(&arg) {
                    entry
                        .reads
                        .entry(format!("@{sym}"))
                        .or_default()
                        .insert(format!("<attr_reader:{sym}>"));
                }
            }
            return;
        }
        if mname == "alias_method"
            && let Some(args) = node.arguments()
        {
            let names: Vec<String> = args
                .arguments()
                .iter()
                .filter_map(|a| extract_symbol_or_string(&a))
                .collect();
            if names.len() >= 2 {
                let owner = self.current_owner();
                self.classes
                    .entry(owner)
                    .or_default()
                    .aliases
                    .push((names[0].clone(), names[1].clone()));
            }
        }
    }

    fn handle_special_call_writes(&mut self, node: &CallNode<'_>, mname: &str, line: usize) {
        let Some(recv) = node.receiver() else {
            if mname == "instance_variable_set"
                && let Some(args) = node.arguments()
                && let Some(first) = args.arguments().iter().next()
                && let Some(iv) = extract_symbol_or_string(&first)
            {
                let iv_name = if iv.starts_with('@') { iv } else { format!("@{iv}") };
                self.record_ivar_write(iv_name, line, WriteKind::DynamicSet, None);
            }
            return;
        };

        let recv_text = slice_node(self.source, &recv).trim();
        if mname == "[]=" {
            if matches!(recv_text, "Thread.current" | "::Thread.current" | "Fiber" | "::Fiber") {
                self.record_shared(recv_text.to_string(), "thread_or_fiber_local", line, false);
                return;
            }
            if matches!(recv_text, "ENV" | "::ENV") {
                self.record_shared("ENV".into(), "process_env", line, false);
                return;
            }
        }
        if mname == "thread_variable_set"
            && matches!(recv_text, "Thread.current" | "::Thread.current")
        {
            self.record_shared(recv_text.to_string(), "thread_or_fiber_local", line, false);
            return;
        }

        if let Some(iv_recv) = recv.as_instance_variable_read_node()
            && RECEIVER_MUTATOR_METHODS.contains(&mname)
        {
            let name = String::from_utf8_lossy(iv_recv.name().as_slice()).into_owned();
            self.record_ivar_write(name, line, WriteKind::ReceiverMut, None);
            return;
        }

        if (recv.as_constant_read_node().is_some() || recv.as_constant_path_node().is_some())
            && RECEIVER_MUTATOR_METHODS.contains(&mname)
            && self.mutable_constants.contains(recv_text)
        {
            self.record_shared(recv_text.to_string(), "mutable_constant", line, false);
            return;
        }

        if self.in_class_level_scope()
            && RECEIVER_MUTATOR_METHODS.contains(&mname)
            && let Some(attr_name) = self.extract_class_attr_receiver(&recv)
        {
            let owner = self.current_owner();
            self.classes
                .entry(owner)
                .or_default()
                .class_attr_mutations
                .push((attr_name, line));
        }
    }

    fn extract_class_attr_receiver(&self, recv: &PrismNode<'_>) -> Option<String> {
        let call = recv.as_call_node()?;
        if call.arguments().is_some() || call.block().is_some() {
            return None;
        }
        let valid_recv = match call.receiver() {
            None => true,
            Some(inner) => slice_node(self.source, &inner).trim() == "self",
        };
        if !valid_recv {
            return None;
        }
        Some(String::from_utf8_lossy(call.name().as_slice()).into_owned())
    }
}

impl<'pr> Visit<'pr> for RubyStateCollector<'_> {
    fn visit_class_node(&mut self, node: &ClassNode<'pr>) {
        let name = slice_node(self.source, &node.constant_path()).to_string();
        let start_line = offset_to_line(self.line_starts, node.location().start() as usize);
        let end_line = offset_to_line(self.line_starts, node.location().end() as usize);
        self.owner_stack.push(OwnerFrame {
            name,
            is_singleton: false,
            is_class_methods: false,
        });
        let owner = self.current_owner();
        let entry = self.classes.entry(owner).or_default();
        if entry.start_line == 0 {
            entry.start_line = start_line;
            entry.end_line = end_line;
        }
        ruby_prism::visit_class_node(self, node);
        self.owner_stack.pop();
    }

    fn visit_module_node(&mut self, node: &ModuleNode<'pr>) {
        let name = slice_node(self.source, &node.constant_path()).to_string();
        let start_line = offset_to_line(self.line_starts, node.location().start() as usize);
        let end_line = offset_to_line(self.line_starts, node.location().end() as usize);
        self.owner_stack.push(OwnerFrame {
            name,
            is_singleton: false,
            is_class_methods: false,
        });
        let owner = self.current_owner();
        let entry = self.classes.entry(owner).or_default();
        entry.is_module = true;
        if entry.start_line == 0 {
            entry.start_line = start_line;
            entry.end_line = end_line;
        }
        ruby_prism::visit_module_node(self, node);
        self.owner_stack.pop();
    }

    fn visit_singleton_class_node(&mut self, node: &SingletonClassNode<'pr>) {
        self.owner_stack.push(OwnerFrame {
            name: String::new(),
            is_singleton: true,
            is_class_methods: false,
        });
        ruby_prism::visit_singleton_class_node(self, node);
        self.owner_stack.pop();
    }

    fn visit_def_node(&mut self, node: &DefNode<'pr>) {
        let mname = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let is_singleton = node.receiver().is_some()
            || self
                .owner_stack
                .iter()
                .any(|f| f.is_singleton || f.is_class_methods);
        let mut prescan = MethodPreScan {
            source: self.source,
            defined_ivars: HashSet::new(),
            calls_made: HashSet::new(),
            calls_freeze: false,
        };
        if let Some(body) = node.body() {
            prescan.visit(&body);
        }
        let param_names = node
            .parameters()
            .map(|p| collect_param_names(&p))
            .unwrap_or_default();
        let is_trivial_setter = is_trivial_setter_def(node, &mname);

        if !is_singleton {
            let owner = self.current_owner();
            let entry = self.classes.entry(owner).or_default();
            if is_ctor_family(&mname) {
                entry.init_calls.extend(prescan.calls_made);
                if prescan.calls_freeze {
                    entry.frozen_in_init = true;
                }
            } else {
                entry
                    .method_calls
                    .entry(mname.clone())
                    .or_default()
                    .extend(prescan.calls_made);
            }
        }

        self.method_stack.push(MethodFrame {
            name: mname,
            is_singleton,
            defined_ivars: prescan.defined_ivars,
            param_names,
            is_trivial_setter,
        });
        ruby_prism::visit_def_node(self, node);
        self.method_stack.pop();
    }

    fn visit_alias_method_node(&mut self, node: &AliasMethodNode<'pr>) {
        if let (Some(new_n), Some(old_n)) = (
            extract_symbol_or_string(&node.new_name()),
            extract_symbol_or_string(&node.old_name()),
        ) {
            let owner = self.current_owner();
            self.classes
                .entry(owner)
                .or_default()
                .aliases
                .push((new_n, old_n));
        }
        ruby_prism::visit_alias_method_node(self, node);
    }

    fn visit_constant_write_node(&mut self, node: &ConstantWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        if is_mutable_container_rhs(self.source, &node.value()) {
            self.mutable_constants.insert(name);
        }
        ruby_prism::visit_constant_write_node(self, node);
    }

    fn visit_call_node(&mut self, node: &CallNode<'pr>) {
        let mname = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);

        if node.receiver().is_none() && self.method_stack.is_empty() {
            self.handle_class_level_macro(node, &mname, line);
        }
        self.handle_special_call_writes(node, &mname, line);

        let pushes_class_methods =
            mname == "class_methods" && node.receiver().is_none() && node.block().is_some();
        let pushes_self_changing = matches!(
            mname.as_str(),
            "included" | "class_eval" | "instance_eval" | "instance_exec"
        ) && node.block().is_some();
        let pushes_sync = mname == "synchronize" && node.block().is_some();

        if pushes_class_methods || pushes_self_changing {
            self.owner_stack.push(OwnerFrame {
                name: String::new(),
                is_singleton: false,
                is_class_methods: pushes_class_methods,
            });
        }
        if pushes_sync {
            self.synchronized_depth += 1;
        }
        ruby_prism::visit_call_node(self, node);
        if pushes_sync {
            self.synchronized_depth -= 1;
        }
        if pushes_class_methods || pushes_self_changing {
            self.owner_stack.pop();
        }
    }

    fn visit_global_variable_write_node(&mut self, node: &GlobalVariableWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "global_variable", line, false);
        ruby_prism::visit_global_variable_write_node(self, node);
    }

    fn visit_global_variable_operator_write_node(&mut self, node: &GlobalVariableOperatorWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "global_variable", line, false);
        ruby_prism::visit_global_variable_operator_write_node(self, node);
    }

    fn visit_global_variable_or_write_node(&mut self, node: &GlobalVariableOrWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "global_variable", line, true);
        ruby_prism::visit_global_variable_or_write_node(self, node);
    }

    fn visit_global_variable_and_write_node(&mut self, node: &GlobalVariableAndWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "global_variable", line, false);
        ruby_prism::visit_global_variable_and_write_node(self, node);
    }

    fn visit_global_variable_target_node(&mut self, node: &GlobalVariableTargetNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "global_variable", line, false);
        ruby_prism::visit_global_variable_target_node(self, node);
    }

    fn visit_class_variable_write_node(&mut self, node: &ClassVariableWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "class_variable", line, false);
        ruby_prism::visit_class_variable_write_node(self, node);
    }

    fn visit_class_variable_operator_write_node(&mut self, node: &ClassVariableOperatorWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "class_variable", line, false);
        ruby_prism::visit_class_variable_operator_write_node(self, node);
    }

    fn visit_class_variable_or_write_node(&mut self, node: &ClassVariableOrWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "class_variable", line, true);
        ruby_prism::visit_class_variable_or_write_node(self, node);
    }

    fn visit_class_variable_and_write_node(&mut self, node: &ClassVariableAndWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "class_variable", line, false);
        ruby_prism::visit_class_variable_and_write_node(self, node);
    }

    fn visit_class_variable_target_node(&mut self, node: &ClassVariableTargetNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_shared(name, "class_variable", line, false);
        ruby_prism::visit_class_variable_target_node(self, node);
    }

    fn visit_instance_variable_write_node(&mut self, node: &InstanceVariableWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        let val = node.value();
        self.record_ivar_write(name, line, WriteKind::Assign, Some(&val));
        ruby_prism::visit_instance_variable_write_node(self, node);
    }

    fn visit_instance_variable_operator_write_node(
        &mut self,
        node: &InstanceVariableOperatorWriteNode<'pr>,
    ) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        let op = node.binary_operator().as_slice();
        let kind = if op == b"+" || op == b"-" {
            WriteKind::OpAddSub
        } else {
            WriteKind::OpOther
        };
        self.record_ivar_write(name, line, kind, None);
        ruby_prism::visit_instance_variable_operator_write_node(self, node);
    }

    fn visit_instance_variable_or_write_node(&mut self, node: &InstanceVariableOrWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        let val = node.value();
        self.record_ivar_write(name, line, WriteKind::OrAssign, Some(&val));
        ruby_prism::visit_instance_variable_or_write_node(self, node);
    }

    fn visit_instance_variable_and_write_node(&mut self, node: &InstanceVariableAndWriteNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_ivar_write(name, line, WriteKind::AndAssign, None);
        ruby_prism::visit_instance_variable_and_write_node(self, node);
    }

    fn visit_instance_variable_target_node(&mut self, node: &InstanceVariableTargetNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        self.record_ivar_write(name, line, WriteKind::Target, None);
        ruby_prism::visit_instance_variable_target_node(self, node);
    }

    fn visit_instance_variable_read_node(&mut self, node: &InstanceVariableReadNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        self.record_ivar_read(name);
        ruby_prism::visit_instance_variable_read_node(self, node);
    }

    fn visit_index_operator_write_node(&mut self, node: &IndexOperatorWriteNode<'pr>) {
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        if let Some(recv) = node.receiver() {
            if let Some(iv) = recv.as_instance_variable_read_node() {
                let name = String::from_utf8_lossy(iv.name().as_slice()).into_owned();
                self.record_ivar_write(name, line, WriteKind::ReceiverMut, None);
            } else {
                let text = slice_node(self.source, &recv).trim();
                if self.mutable_constants.contains(text) {
                    self.record_shared(text.to_string(), "mutable_constant", line, false);
                } else if self.in_class_level_scope()
                    && let Some(attr_name) = self.extract_class_attr_receiver(&recv)
                {
                    let owner = self.current_owner();
                    self.classes
                        .entry(owner)
                        .or_default()
                        .class_attr_mutations
                        .push((attr_name, line));
                }
            }
        }
        ruby_prism::visit_index_operator_write_node(self, node);
    }

    fn visit_index_and_write_node(&mut self, node: &IndexAndWriteNode<'pr>) {
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        if let Some(recv) = node.receiver()
            && let Some(iv) = recv.as_instance_variable_read_node()
        {
            let name = String::from_utf8_lossy(iv.name().as_slice()).into_owned();
            self.record_ivar_write(name, line, WriteKind::ReceiverMut, None);
        }
        ruby_prism::visit_index_and_write_node(self, node);
    }

    fn visit_index_or_write_node(&mut self, node: &IndexOrWriteNode<'pr>) {
        let line = offset_to_line(self.line_starts, node.location().start() as usize);
        if let Some(recv) = node.receiver()
            && let Some(iv) = recv.as_instance_variable_read_node()
        {
            let name = String::from_utf8_lossy(iv.name().as_slice()).into_owned();
            self.record_ivar_write(name, line, WriteKind::ReceiverIndexOr, None);
        }
        ruby_prism::visit_index_or_write_node(self, node);
    }

    fn visit_call_operator_write_node(&mut self, node: &CallOperatorWriteNode<'pr>) {
        ruby_prism::visit_call_operator_write_node(self, node);
    }

    fn visit_rescue_node(&mut self, node: &RescueNode<'pr>) {
        // Iterate chained RescueNode::subsequent() as flat siblings (never recursively)
        let mut current = Some(node.as_node());
        while let Some(cur) = current {
            let Some(rn) = cur.as_rescue_node() else { break };
            for exc in rn.exceptions().iter() {
                self.visit(&exc);
            }
            if let Some(ref_node) = rn.reference() {
                self.visit(&ref_node);
            }
            if let Some(stmts) = rn.statements() {
                self.visit(&stmts.as_node());
            }
            current = rn.subsequent().map(|s| s.as_node());
        }
    }
}

fn find_init_only_helpers(raw: &RawClassState) -> HashSet<String> {
    let mut called_outside_init: HashSet<String> = HashSet::new();
    for calls in raw.method_calls.values() {
        called_outside_init.extend(calls.iter().cloned());
    }
    for (new_n, old_n) in &raw.aliases {
        if called_outside_init.contains(new_n) {
            called_outside_init.insert(old_n.clone());
        }
    }
    raw.init_calls
        .iter()
        .filter(|m| !called_outside_init.contains(*m))
        .cloned()
        .collect()
}

fn is_strict_memo_ivar(writes: &[&RawIvarWrite], or_empty_hash: bool) -> bool {
    let methods: HashSet<&str> = writes.iter().map(|w| w.method.as_str()).collect();
    if methods.len() != 1 {
        return false;
    }
    writes.iter().all(|w| {
        matches!(w.kind, WriteKind::OrAssign)
            || (matches!(w.kind, WriteKind::Assign) && w.guarded_by_defined)
            || (matches!(w.kind, WriteKind::ReceiverIndexOr) && or_empty_hash)
    })
}

fn is_accumulator_ivar(raw: &RawClassState, ivar: &str, writes: &[&RawIvarWrite]) -> bool {
    raw.init_int_ivars.contains(ivar)
        && !writes.is_empty()
        && writes.iter().all(|w| matches!(w.kind, WriteKind::OpAddSub))
}

struct IvarFlowClass {
    write_sites: usize,
    is_receiver_mut: bool,
    is_read_after_write: bool,
    is_multi_writer: bool,
}

fn classify_ivar_flow(raw: &RawClassState, ivar: &str, writes: &[&RawIvarWrite]) -> IvarFlowClass {
    let is_receiver_mut = writes
        .iter()
        .any(|w| matches!(w.kind, WriteKind::ReceiverMut | WriteKind::ReceiverIndexOr));
    let non_setter_writers: HashSet<&str> = writes
        .iter()
        .filter(|w| !w.is_trivial_setter)
        .map(|w| w.method.as_str())
        .collect();
    let all_writers: HashSet<&str> = writes.iter().map(|w| w.method.as_str()).collect();
    let is_read_after_write = raw.reads.get(ivar).is_some_and(|rs| {
        all_writers
            .iter()
            .any(|w| rs.iter().any(|r| r.as_str() != *w))
    });
    IvarFlowClass {
        write_sites: writes.len(),
        is_receiver_mut,
        is_read_after_write,
        is_multi_writer: non_setter_writers.len() >= 2,
    }
}

fn build_field_flow_fact(
    raw: &RawClassState,
    ivar: &str,
    writes: &[&RawIvarWrite],
    flow: &IvarFlowClass,
) -> FieldFlowFact {
    let writers: BTreeSet<String> = writes.iter().map(|w| w.method.clone()).collect();
    let readers: BTreeSet<String> = raw
        .reads
        .get(ivar)
        .map(|rs| rs.iter().cloned().collect())
        .unwrap_or_default();
    FieldFlowFact {
        field: ivar.to_string(),
        writers: writers.into_iter().collect(),
        readers: readers.into_iter().collect(),
        write_sites: flow.write_sites,
        receiver_mutated: flow.is_receiver_mut,
    }
}

fn summarize_class_state(owner: &str, raw: &RawClassState) -> Option<ClassStateFact> {
    if raw.frozen_in_init || raw.writes.is_empty() {
        return None;
    }
    let init_only_helpers = find_init_only_helpers(raw);
    let mut by_ivar: BTreeMap<&str, Vec<&RawIvarWrite>> = BTreeMap::new();
    for w in &raw.writes {
        if !init_only_helpers.contains(&w.method) {
            by_ivar.entry(w.ivar.as_str()).or_default().push(w);
        }
    }

    let mut post_ctor_mutation_sites = 0usize;
    let mut accumulator_fields = 0usize;
    let mut read_after_write_fields = 0usize;
    let mut multi_writer_fields = 0usize;
    let mut cross_method_flow_fields = 0usize;
    let mut receiver_mutation_fields = 0usize;
    let mut sample_fields = Vec::new();
    let mut sample_methods_set: BTreeSet<String> = BTreeSet::new();
    let mut cross_method_field_names = Vec::new();
    let mut field_flows = Vec::new();

    for (ivar, writes) in by_ivar {
        if writes.iter().all(|w| w.is_perform_param_bind)
            || is_strict_memo_ivar(&writes, raw.or_empty_hash_ivars.contains(ivar))
        {
            continue;
        }
        if is_accumulator_ivar(raw, ivar, &writes) {
            accumulator_fields += 1;
            continue;
        }
        let flow = classify_ivar_flow(raw, ivar, &writes);
        post_ctor_mutation_sites += flow.write_sites;
        receiver_mutation_fields += usize::from(flow.is_receiver_mut);
        read_after_write_fields += usize::from(flow.is_read_after_write);
        multi_writer_fields += usize::from(flow.is_multi_writer);
        if flow.is_read_after_write || flow.is_multi_writer {
            cross_method_flow_fields += 1;
            cross_method_field_names.push(ivar.to_string());
            if sample_fields.len() < 6 {
                sample_fields.push(ivar.to_string());
            }
            if field_flows.len() < 10 {
                field_flows.push(build_field_flow_fact(raw, ivar, &writes, &flow));
            }
            sample_methods_set.extend(writes.iter().map(|w| w.method.clone()));
        }
    }

    if post_ctor_mutation_sites == 0 && accumulator_fields == 0 {
        return None;
    }
    Some(ClassStateFact {
        owner: owner.to_string(),
        start_line: raw.start_line.max(1),
        end_line: raw.end_line.max(raw.start_line.max(1)),
        post_ctor_mutation_sites,
        cross_method_flow_fields,
        read_after_write_fields,
        multi_writer_fields,
        receiver_mutation_fields,
        accumulator_fields,
        sample_fields,
        sample_methods: sample_methods_set.into_iter().take(6).collect(),
        cross_method_field_names,
        field_flows,
    })
}

fn build_owner_profile(owner: &str, raw: &RawClassState) -> Option<OwnerIvarProfile> {
    if raw.writes.is_empty()
        && raw.reads.is_empty()
        && raw.init_ivars.is_empty()
        && raw.class_attributes.is_empty()
        && raw.class_attr_mutations.is_empty()
    {
        return None;
    }

    let init_only_helpers = find_init_only_helpers(raw);
    let mut by_ivar: BTreeMap<&str, Vec<&RawIvarWrite>> = BTreeMap::new();
    for w in &raw.writes {
        if !init_only_helpers.contains(&w.method) {
            by_ivar.entry(w.ivar.as_str()).or_default().push(w);
        }
    }

    let mut post_ctor_writes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut memo_writes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut receiver_mutated: BTreeSet<String> = BTreeSet::new();

    for (ivar, writes) in by_ivar {
        if writes.iter().all(|w| w.is_perform_param_bind) || is_accumulator_ivar(raw, ivar, &writes) {
            continue;
        }
        let methods: Vec<String> = writes
            .iter()
            .map(|w| w.method.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if is_strict_memo_ivar(&writes, raw.or_empty_hash_ivars.contains(ivar)) {
            memo_writes.insert(ivar.to_string(), methods);
            continue;
        }
        if writes
            .iter()
            .any(|w| matches!(w.kind, WriteKind::ReceiverMut | WriteKind::ReceiverIndexOr))
        {
            receiver_mutated.insert(ivar.to_string());
        }
        post_ctor_writes.insert(ivar.to_string(), methods);
    }

    let reads: BTreeMap<String, Vec<String>> = raw
        .reads
        .iter()
        .map(|(iv, ms)| {
            let sorted: Vec<String> = ms.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
            (iv.clone(), sorted)
        })
        .collect();
    let init_writes: Vec<String> = raw
        .init_ivars
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Some(OwnerIvarProfile {
        owner: owner.to_string(),
        start_line: raw.start_line.max(1),
        end_line: raw.end_line.max(raw.start_line.max(1)),
        is_module: raw.is_module,
        frozen_in_init: raw.frozen_in_init,
        post_ctor_writes,
        memo_writes,
        init_writes,
        reads,
        receiver_mutated: receiver_mutated.into_iter().collect(),
        class_attributes: raw.class_attributes.clone(),
        class_attr_mutations: raw.class_attr_mutations.clone(),
    })
}

pub fn collect_ruby_state_facts(
    root: &PrismNode<'_>,
    source: &str,
    line_starts: &[usize],
) -> FileStateFacts {
    let mut collector = RubyStateCollector::new(source, line_starts);
    collector.visit(root);

    let class_states: Vec<ClassStateFact> = collector
        .classes
        .iter()
        .filter_map(|(owner, raw)| summarize_class_state(owner, raw))
        .collect();
    let owner_profiles: Vec<OwnerIvarProfile> = collector
        .classes
        .iter()
        .filter_map(|(owner, raw)| build_owner_profile(owner, raw))
        .collect();

    FileStateFacts {
        measured: true,
        shared_writes: collector.shared_writes,
        class_states,
        owner_profiles,
        rails_persistence_callbacks: collector.rails_persistence_callbacks,
    }
}

fn is_view_layer_path(rel_path: &str) -> bool {
    VIEW_LAYER_PREFIXES.iter().any(|p| rel_path.starts_with(p))
}

fn emit_shared_state_findings(
    file: &CachedFileAnalysis,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let mut grouped: BTreeMap<(&str, &str, &str), Vec<&SharedStateSite>> = BTreeMap::new();
    for s in &file.state_facts.shared_writes {
        grouped
            .entry((s.owner.as_str(), s.kind.as_str(), s.slot.as_str()))
            .or_default()
            .push(s);
    }

    for ((owner, kind, slot), sites) in grouped {
        let first = sites[0];
        let all_sync = sites.iter().all(|s| s.synchronized);
        let any_memo = sites.iter().any(|s| s.memoized);
        let sev = if all_sync {
            Severity::Info
        } else {
            Severity::Warning
        };
        *seq += 1;

        let mut metrics = BTreeMap::new();
        metrics.insert("state_kind".into(), json!(kind));
        metrics.insert("slot".into(), json!(slot));
        metrics.insert("write_sites".into(), json!(sites.len()));
        metrics.insert("synchronized".into(), json!(all_sync));
        metrics.insert("memoized".into(), json!(any_memo));

        let sync_note = if all_sync {
            " (synchronized)"
        } else {
            ""
        };
        findings.push(Finding {
            id: format!("state-shared-{}", *seq),
            rule_id: "shared-mutable-state".into(),
            layer: Layer::Macro,
            axis: Axis::State,
            severity: sev,
            message: format!(
                "Shared Mutable State ({kind}{sync_note}): '{owner}' writes shared slot '{slot}' at {} site(s) (first in '{}').",
                sites.len(),
                first.method
            ),
            fix_hint: format!(
                "Avoid shared mutable slot '{slot}' in '{owner}'; pass explicit dependencies/context or isolate state behind a dedicated boundary."
            ),
            location: Location {
                file: file.rel_path.clone(),
                start_line: first.line,
                end_line: first.line,
                symbol: Some(owner.to_string()),
            },
            related_locations: Vec::new(),
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }
}

fn emit_instance_state_findings(
    file: &CachedFileAnalysis,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if is_view_layer_path(&file.rel_path) {
        return;
    }
    for cls in &file.state_facts.class_states {
        if cls.cross_method_flow_fields < 2 && cls.multi_writer_fields == 0 {
            continue;
        }
        *seq += 1;
        let mut metrics = BTreeMap::new();
        metrics.insert(
            "post_construction_mutation_sites".into(),
            json!(cls.post_ctor_mutation_sites),
        );
        metrics.insert(
            "cross_method_flow_fields".into(),
            json!(cls.cross_method_flow_fields),
        );
        metrics.insert(
            "read_after_write_fields".into(),
            json!(cls.read_after_write_fields),
        );
        metrics.insert("multi_writer_fields".into(), json!(cls.multi_writer_fields));
        metrics.insert(
            "receiver_mutation_fields".into(),
            json!(cls.receiver_mutation_fields),
        );
        metrics.insert("sample_fields".into(), json!(cls.sample_fields));
        metrics.insert("sample_methods".into(), json!(cls.sample_methods));
        if !cls.field_flows.is_empty() {
            metrics.insert("field_flows".into(), json!(cls.field_flows));
            if cls.cross_method_flow_fields > cls.field_flows.len() {
                metrics.insert("field_flows_total".into(), json!(cls.cross_method_flow_fields));
                metrics.insert("field_flows_truncated".into(), json!(true));
            }
        }

        findings.push(Finding {
            id: format!("state-instance-{}", *seq),
            rule_id: "mutable-instance-state".into(),
            layer: Layer::Meso,
            axis: Axis::State,
            severity: Severity::Info,
            message: format!(
                "Mutable Instance State: '{}' has {} cross-method mutable field(s) ({}; read-after-write={}, multi-writer={}, receiver-mutations={}, {} write site(s) outside initialize).",
                cls.owner,
                cls.cross_method_flow_fields,
                cls.sample_fields.join(", "),
                cls.read_after_write_fields,
                cls.multi_writer_fields,
                cls.receiver_mutation_fields,
                cls.post_ctor_mutation_sites
            ),
            fix_hint: format!(
                "Eliminate hidden instance scratchpad state in '{}' by returning values directly or passing an explicit immutable Data/Struct context between methods.",
                cls.owner
            ),
            location: Location {
                file: file.rel_path.clone(),
                start_line: cls.start_line,
                end_line: cls.end_line,
                symbol: Some(cls.owner.clone()),
            },
            related_locations: Vec::new(),
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }
}

fn accumulate_class_state_metrics(
    file: &CachedFileAnalysis,
    summary: &mut StateMetricsSummary,
    fields_by_owner: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let is_view = is_view_layer_path(&file.rel_path);
    for cls in &file.state_facts.class_states {
        summary.accumulator_fields += cls.accumulator_fields;
        if is_view {
            continue;
        }
        summary.post_construction_mutation_sites += cls.post_ctor_mutation_sites;
        if cls.cross_method_flow_fields == 0 {
            continue;
        }
        let owner_set = fields_by_owner.entry(cls.owner.clone()).or_default();
        if cls.cross_method_field_names.is_empty() {
            for idx in 0..cls.cross_method_flow_fields {
                owner_set.insert(format!("@{}_{idx}", cls.owner));
            }
        } else {
            owner_set.extend(cls.cross_method_field_names.iter().cloned());
        }
    }
}

fn profile_touched_ivars(p: &OwnerIvarProfile) -> BTreeSet<&str> {
    let mut out: BTreeSet<&str> = BTreeSet::new();
    out.extend(p.post_ctor_writes.keys().map(String::as_str));
    out.extend(p.memo_writes.keys().map(String::as_str));
    out.extend(p.init_writes.iter().map(String::as_str));
    out.extend(p.reads.keys().map(String::as_str));
    out
}

fn profile_has_non_ctor_write(p: &OwnerIvarProfile, ivar: &str) -> bool {
    p.post_ctor_writes.contains_key(ivar) || p.memo_writes.contains_key(ivar)
}

fn find_shared_mutable_ivars<'a>(
    a: &'a OwnerIvarProfile,
    b: &'a OwnerIvarProfile,
    require_post_ctor_on_one_side: bool,
) -> Vec<String> {
    if a.frozen_in_init || b.frozen_in_init {
        return Vec::new();
    }
    let touched_a = profile_touched_ivars(a);
    let touched_b = profile_touched_ivars(b);
    let mut shared = Vec::new();
    for iv in touched_a.intersection(&touched_b) {
        let mut_hit = if require_post_ctor_on_one_side {
            a.post_ctor_writes.contains_key(*iv) || b.post_ctor_writes.contains_key(*iv)
        } else {
            profile_has_non_ctor_write(a, iv) || profile_has_non_ctor_write(b, iv)
        };
        if mut_hit {
            shared.push((*iv).to_string());
        }
    }
    shared
}

struct CrossFileCouplingSpec<'a> {
    kind: &'static str,
    owner: &'a str,
    owner_file: &'a str,
    owner_line: usize,
    peer_owner: &'a str,
    peer_file: &'a str,
    peer_line: usize,
    fields: Vec<String>,
}

fn emit_cross_file_state_finding(
    spec: CrossFileCouplingSpec<'_>,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    *seq += 1;
    let preview: Vec<&str> = spec.fields.iter().take(6).map(String::as_str).collect();
    let mut metrics = BTreeMap::new();
    metrics.insert("coupling_kind".into(), json!(spec.kind));
    metrics.insert("owner".into(), json!(spec.owner));
    metrics.insert("peer_owner".into(), json!(spec.peer_owner));
    metrics.insert("peer_file".into(), json!(spec.peer_file));
    metrics.insert("field_count".into(), json!(spec.fields.len()));
    metrics.insert("fields".into(), json!(spec.fields));

    let msg = match spec.kind {
        "mixin_host_ivar_coupling" => format!(
            "Cross-File Mutable State (mixin <-> host @ivar): '{}' ({}) and mixed-in '{}' ({}) share mutable field(s) ({}).",
            spec.owner,
            spec.owner_file,
            spec.peer_owner,
            spec.peer_file,
            preview.join(", ")
        ),
        "inheritance_ivar_coupling" => format!(
            "Cross-File Mutable State (subclass <-> superclass @ivar): '{}' ({}) and ancestor '{}' ({}) share post-construction mutable field(s) ({}).",
            spec.owner,
            spec.owner_file,
            spec.peer_owner,
            spec.peer_file,
            preview.join(", ")
        ),
        _ => format!(
            "Cross-File Mutable State (reopened class @ivar): '{}' shares post-construction mutable field(s) ({}) across '{}' and '{}'.",
            spec.owner,
            preview.join(", "),
            spec.owner_file,
            spec.peer_file
        ),
    };

    findings.push(Finding {
        id: format!("state-cross-file-{}", *seq),
        rule_id: "cross-file-mutable-state".into(),
        layer: Layer::Macro,
        axis: Axis::State,
        severity: Severity::Warning,
        message: msg,
        fix_hint: format!(
            "Remove implicit cross-file @ivar sharing ({}) between '{}' and '{}' by passing explicit arguments/return values or encapsulating state within one file.",
            preview.join(", "),
            spec.owner,
            spec.peer_owner
        ),
        location: Location {
            file: spec.owner_file.to_string(),
            start_line: spec.owner_line,
            end_line: spec.owner_line,
            symbol: Some(spec.owner.to_string()),
        },
        related_locations: vec![Location {
            file: spec.peer_file.to_string(),
            start_line: spec.peer_line,
            end_line: spec.peer_line,
            symbol: Some(spec.peer_owner.to_string()),
        }],
        metrics,
        context: Vec::new(),
        in_diff: false,
    });
}

struct CrossFileEmitter<'a> {
    couplings_seen: &'a mut BTreeSet<(String, String)>,
    fields_by_owner: &'a mut BTreeMap<String, BTreeSet<String>>,
    seq: &'a mut usize,
    findings: &'a mut Vec<Finding>,
}

fn check_reopened_pair(
    fqn: &str,
    a: (&str, &OwnerIvarProfile),
    b: (&str, &OwnerIvarProfile),
    out: &mut CrossFileEmitter<'_>,
) {
    let (file_a, prof_a) = a;
    let (file_b, prof_b) = b;
    if file_a == file_b {
        return;
    }
    let shared = find_shared_mutable_ivars(prof_a, prof_b, true);
    if shared.is_empty() {
        return;
    }
    for iv in &shared {
        out.couplings_seen.insert((fqn.to_string(), iv.clone()));
        out.fields_by_owner
            .entry(fqn.to_string())
            .or_default()
            .insert(iv.clone());
    }
    emit_cross_file_state_finding(
        CrossFileCouplingSpec {
            kind: "reopened_class_ivar_flow",
            owner: fqn,
            owner_file: file_a,
            owner_line: prof_a.start_line,
            peer_owner: fqn,
            peer_file: file_b,
            peer_line: prof_b.start_line,
            fields: shared,
        },
        out.seq,
        out.findings,
    );
}

fn detect_reopened_class_couplings<'a>(
    rubydex: &RubydexWorkspaceFacts,
    profiles_by_fqn: &BTreeMap<&'a str, Vec<(&'a str, &'a OwnerIvarProfile)>>,
    out: &mut CrossFileEmitter<'_>,
) {
    for (fqn, sub_files) in &rubydex.substantive_decl_files {
        if sub_files.len() < 2 {
            continue;
        }
        let Some(profs) = profiles_by_fqn.get(fqn.as_str()) else {
            continue;
        };
        let allowed: HashSet<&str> = sub_files.iter().map(String::as_str).collect();
        let substantive_profs: Vec<(&str, &OwnerIvarProfile)> = profs
            .iter()
            .copied()
            .filter(|(rel, _)| allowed.contains(*rel))
            .collect();
        for i in 0..substantive_profs.len() {
            for j in (i + 1)..substantive_profs.len() {
                check_reopened_pair(fqn, substantive_profs[i], substantive_profs[j], out);
            }
        }
    }
}

struct AncestorCheckConfig {
    kind: &'static str,
    require_post_ctor_only: bool,
    skip_module_hosts: bool,
}

fn check_ancestor_profile_pair<'a>(
    cfg: &AncestorCheckConfig,
    host: (&'a str, &'a str, &'a OwnerIvarProfile),
    peer: (&'a str, &'a str, &'a OwnerIvarProfile),
    emitted_pairs: &mut HashSet<(&'a str, &'a str, &'a str, &'a str)>,
    out: &mut CrossFileEmitter<'_>,
) {
    let (host_fqn, host_file, host_prof) = host;
    let (peer_fqn, peer_file, peer_prof) = peer;
    if host_file == peer_file || (cfg.skip_module_hosts && host_prof.is_module) {
        return;
    }
    if !emitted_pairs.insert((host_fqn, host_file, peer_fqn, peer_file)) {
        return;
    }
    let shared = find_shared_mutable_ivars(host_prof, peer_prof, cfg.require_post_ctor_only);
    if shared.is_empty() {
        return;
    }
    for iv in &shared {
        out.couplings_seen.insert((host_fqn.to_string(), iv.clone()));
    }
    emit_cross_file_state_finding(
        CrossFileCouplingSpec {
            kind: cfg.kind,
            owner: host_fqn,
            owner_file: host_file,
            owner_line: host_prof.start_line,
            peer_owner: peer_fqn,
            peer_file,
            peer_line: peer_prof.start_line,
            fields: shared,
        },
        out.seq,
        out.findings,
    );
}

fn detect_ancestor_pair_couplings<'a>(
    cfg: &AncestorCheckConfig,
    links: &'a BTreeMap<String, Vec<String>>,
    profiles_by_fqn: &BTreeMap<&'a str, Vec<(&'a str, &'a OwnerIvarProfile)>>,
    out: &mut CrossFileEmitter<'_>,
) {
    let mut emitted_pairs: HashSet<(&'a str, &'a str, &'a str, &'a str)> = HashSet::new();
    for (host_fqn, peer_fqns) in links {
        let Some(host_profs) = profiles_by_fqn.get(host_fqn.as_str()) else {
            continue;
        };
        for peer_fqn in peer_fqns {
            let Some(peer_profs) = profiles_by_fqn.get(peer_fqn.as_str()) else {
                continue;
            };
            for &(host_file, host_prof) in host_profs {
                for &(peer_file, peer_prof) in peer_profs {
                    check_ancestor_profile_pair(
                        cfg,
                        (host_fqn.as_str(), host_file, host_prof),
                        (peer_fqn.as_str(), peer_file, peer_prof),
                        &mut emitted_pairs,
                        out,
                    );
                }
            }
        }
    }
}

type DeclaredAttrIndex<'a> = HashMap<&'a str, HashMap<&'a str, (&'a str, usize)>>;

fn build_declared_class_attrs(files: &[CachedFileAnalysis]) -> DeclaredAttrIndex<'_> {
    let mut declared_attrs: DeclaredAttrIndex<'_> = HashMap::new();
    for file in files {
        for prof in &file.state_facts.owner_profiles {
            if prof.class_attributes.is_empty() {
                continue;
            }
            let entry = declared_attrs.entry(prof.owner.as_str()).or_default();
            for (attr, &line) in &prof.class_attributes {
                entry.entry(attr.as_str()).or_insert((file.rel_path.as_str(), line));
            }
        }
    }
    declared_attrs
}

fn resolve_class_attr_decl<'a>(
    owner: &'a str,
    attr_name: &str,
    ancestors: &[&'a str],
    declared_attrs: &DeclaredAttrIndex<'a>,
) -> Option<(&'a str, &'a str, usize, bool)> {
    ancestors
        .iter()
        .find_map(|&anc| {
            declared_attrs
                .get(anc)
                .and_then(|m| m.get(attr_name))
                .map(|&(dfile, dline)| (anc, dfile, dline, true))
        })
        .or_else(|| {
            declared_attrs
                .get(owner)
                .and_then(|m| m.get(attr_name))
                .map(|&(dfile, dline)| (owner, dfile, dline, false))
        })
}

fn emit_class_attr_mutation_finding(
    file_rel: &str,
    owner: &str,
    attr_name: &str,
    line: usize,
    decl: (&str, &str, usize, bool),
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let (decl_owner, decl_file, decl_line, is_inherited) = decl;
    *seq += 1;
    let kind = if is_inherited {
        "inherited_class_attribute_mutation"
    } else {
        "class_attribute_mutation"
    };
    let mut metrics = BTreeMap::new();
    metrics.insert("state_kind".into(), json!(kind));
    metrics.insert("slot".into(), json!(format!("class_attribute:{attr_name}")));
    metrics.insert("declared_on".into(), json!(decl_owner));
    metrics.insert("write_sites".into(), json!(1));
    let related = if decl_file != file_rel {
        vec![Location {
            file: decl_file.to_string(),
            start_line: decl_line,
            end_line: decl_line,
            symbol: Some(decl_owner.to_string()),
        }]
    } else {
        Vec::new()
    };
    findings.push(Finding {
        id: format!("state-shared-{}", *seq),
        rule_id: "shared-mutable-state".into(),
        layer: Layer::Macro,
        axis: Axis::State,
        severity: Severity::Warning,
        message: format!(
            "Shared Mutable State ({kind}): '{owner}' mutates class_attribute '{attr_name}' in place (declared on '{decl_owner}'), leaking state across the class hierarchy."
        ),
        fix_hint: format!(
            "Reassign `self.{attr_name} = {attr_name} + [...]` instead of mutating in place so subclasses do not share mutable class_attribute containers."
        ),
        location: Location {
            file: file_rel.to_string(),
            start_line: line,
            end_line: line,
            symbol: Some(owner.to_string()),
        },
        related_locations: related,
        metrics,
        context: Vec::new(),
        in_diff: false,
    });
}

fn detect_inherited_class_attribute_mutations(
    files: &[CachedFileAnalysis],
    rubydex: &RubydexWorkspaceFacts,
    summary: &mut StateMetricsSummary,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let declared_attrs = build_declared_class_attrs(files);
    if declared_attrs.is_empty() {
        return;
    }

    for file in files {
        for prof in &file.state_facts.owner_profiles {
            if prof.class_attr_mutations.is_empty() {
                continue;
            }
            let ancestors: Vec<&str> = rubydex
                .class_superclass_fqns
                .get(prof.owner.as_str())
                .into_iter()
                .flatten()
                .chain(
                    rubydex
                        .ancestor_mixin_fqns
                        .get(prof.owner.as_str())
                        .into_iter()
                        .flatten(),
                )
                .map(String::as_str)
                .collect();

            for (attr_name, line) in &prof.class_attr_mutations {
                if let Some(decl) =
                    resolve_class_attr_decl(&prof.owner, attr_name, &ancestors, &declared_attrs)
                {
                    summary.shared_write_sites += 1;
                    emit_class_attr_mutation_finding(
                        &file.rel_path,
                        &prof.owner,
                        attr_name,
                        *line,
                        decl,
                        seq,
                        findings,
                    );
                }
            }
        }
    }
}

pub fn analyze_state(
    files: &[CachedFileAnalysis],
    rubydex: &RubydexWorkspaceFacts,
) -> StateAnalysisOutput {
    let mut findings = Vec::new();
    let mut seq = 0usize;
    let mut measured_langs: BTreeSet<String> = BTreeSet::new();
    let mut summary = StateMetricsSummary::default();
    let mut fields_by_owner: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut profiles_by_fqn: BTreeMap<&str, Vec<(&str, &OwnerIvarProfile)>> = BTreeMap::new();

    for file in files {
        if !file.state_facts.measured {
            continue;
        }
        summary.applicable = true;
        summary.measured_files += 1;
        measured_langs.insert(file.lang.name().to_string());
        summary.rails.persistence_callback_registrations +=
            file.state_facts.rails_persistence_callbacks;

        for s in &file.state_facts.shared_writes {
            if s.kind == "class_instance_variable" {
                summary.class_level_write_sites += 1;
            } else {
                summary.shared_write_sites += 1;
            }
        }
        emit_shared_state_findings(file, &mut seq, &mut findings);
        accumulate_class_state_metrics(file, &mut summary, &mut fields_by_owner);
        emit_instance_state_findings(file, &mut seq, &mut findings);

        if !is_view_layer_path(&file.rel_path) {
            for prof in &file.state_facts.owner_profiles {
                profiles_by_fqn
                    .entry(prof.owner.as_str())
                    .or_default()
                    .push((file.rel_path.as_str(), prof));
            }
        }
    }

    let mut couplings_seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut emitter = CrossFileEmitter {
        couplings_seen: &mut couplings_seen,
        fields_by_owner: &mut fields_by_owner,
        seq: &mut seq,
        findings: &mut findings,
    };
    detect_reopened_class_couplings(rubydex, &profiles_by_fqn, &mut emitter);
    detect_ancestor_pair_couplings(
        &AncestorCheckConfig {
            kind: "mixin_host_ivar_coupling",
            require_post_ctor_only: false,
            skip_module_hosts: true,
        },
        &rubydex.ancestor_mixin_fqns,
        &profiles_by_fqn,
        &mut emitter,
    );
    detect_ancestor_pair_couplings(
        &AncestorCheckConfig {
            kind: "inheritance_ivar_coupling",
            require_post_ctor_only: true,
            skip_module_hosts: false,
        },
        &rubydex.class_superclass_fqns,
        &profiles_by_fqn,
        &mut emitter,
    );
    detect_inherited_class_attribute_mutations(files, rubydex, &mut summary, &mut seq, &mut findings);

    summary.cross_file_ivar_couplings = couplings_seen.len();

    let mut fields_per_class: Vec<usize> = fields_by_owner.values().map(BTreeSet::len).collect();
    summary.stateful_classes = fields_per_class.len();
    summary.cross_method_flow_fields = fields_per_class.iter().sum();
    if !fields_per_class.is_empty() {
        fields_per_class.sort_unstable();
        let n = fields_per_class.len();
        let rank90 = (90 * n).div_ceil(100).clamp(1, n);
        summary.max_cross_method_fields_per_class = fields_per_class[n - 1];
        summary.p90_cross_method_fields_per_class = fields_per_class[rank90 - 1];
    }

    summary.measured_languages = measured_langs.into_iter().collect();
    StateAnalysisOutput { findings, summary }
}
