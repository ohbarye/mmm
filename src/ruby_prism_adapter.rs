use crate::uast::{
    extract_functions_from_root, parse_suppressions, SourceLang, Span, UComment, UFile, UImport,
    UKind, UNode,
};
use cccc_core::report::FunctionReport;
use ruby_prism::{
    AndNode, ArrayNode, BeginNode, BlockNode, CallNode, CaseMatchNode, CaseNode, ClassNode,
    ConstantPathNode, ConstantReadNode, DefNode, ElseNode, FloatNode, ForNode, HashNode, IfNode,
    InNode, InstanceVariableAndWriteNode, InstanceVariableOperatorWriteNode,
    InstanceVariableOrWriteNode, InstanceVariableReadNode, InstanceVariableTargetNode,
    InstanceVariableWriteNode, IntegerNode, InterpolatedStringNode, LambdaNode,
    LocalVariableAndWriteNode, LocalVariableOperatorWriteNode, LocalVariableOrWriteNode,
    LocalVariableReadNode, LocalVariableWriteNode, ModuleNode, Node as PrismNode, OrNode,
    ParenthesesNode, RescueModifierNode, RescueNode, ReturnNode, StringNode, SymbolNode,
    UnlessNode, UntilNode, Visit, WhenNode, WhileNode, parse,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Parse a Ruby file using Option 2 hybrid architecture:
/// 1. `cccc_rb::analyze_source` (backed by official Ruby Prism + `cccc-core`) computes
///    100% `cccc`-identical Cognitive Complexity, Cyclomatic Complexity, and Ruby 4.0 parse errors.
/// 2. `ruby_prism::parse` + `Visit` builds `mmm`'s normalized `UFile` for cross-file AST clones,
///    Rails Zeitwerk constant-reference dependency graphs, Atoms of Confusion, inline suppressions,
///    and custom structural rules.
fn collect_prism_errors(
    result: &ruby_prism::ParseResult<'_>,
    line_starts: &[usize],
    cccc_has_errors: bool,
) -> (bool, Vec<usize>) {
    let mut error_lines: Vec<usize> = result
        .errors()
        .map(|err| offset_to_line(line_starts, err.location().start() as usize))
        .collect();
    error_lines.sort_unstable();
    error_lines.dedup();
    let has_syntax_error = !error_lines.is_empty() || cccc_has_errors;
    if has_syntax_error && error_lines.is_empty() {
        error_lines.push(1);
    }
    (has_syntax_error, error_lines)
}

fn collect_prism_comments(
    result: &ruby_prism::ParseResult<'_>,
    source: &str,
    line_starts: &[usize],
) -> Vec<UComment> {
    let mut comments = Vec::new();
    for c in result.comments() {
        let loc = c.location();
        let start = loc.start() as usize;
        let end = (loc.end() as usize).min(source.len());
        if start <= end {
            comments.push(UComment {
                text: source[start..end].to_string(),
                line: offset_to_line(line_starts, start),
            });
        }
    }
    comments
}

fn deduplicate_imports(raw: Vec<UImport>, defined_paths: &HashSet<String>) -> Vec<UImport> {
    let mut seen: HashSet<String> = HashSet::new();
    raw.into_iter()
        .filter(|imp| !defined_paths.contains(&imp.raw_specifier) && seen.insert(imp.raw_specifier.clone()))
        .collect()
}

pub fn parse_ruby_with_prism_and_cccc(
    rel_path: String,
    abs_path: String,
    source: String,
) -> Result<UFile, String> {
    // Pass 1: Official cccc-rb complexity & Ruby 4.0 syntax diagnostics
    let cccc_report = cccc_rb::analyze_source(Path::new(&rel_path), &source);
    let mut cccc_metrics: HashMap<(usize, String), (usize, usize)> = HashMap::new();
    let mut cccc_line_metrics: HashMap<usize, (usize, usize)> = HashMap::new();
    flatten_cccc_functions(&cccc_report.functions, &mut cccc_metrics, &mut cccc_line_metrics);

    // Pass 2: Prism Visitor for mmm UAST, comments, suppressions, and Zeitwerk imports
    let result = parse(source.as_bytes());
    let line_starts = compute_line_starts(&source);
    let (has_syntax_error, error_lines) =
        collect_prism_errors(&result, &line_starts, !cccc_report.parse_errors.is_empty());
    let comments = collect_prism_comments(&result, &source, &line_starts);
    let suppressions = parse_suppressions(&comments);

    let mut builder = PrismUastBuilder::new(&source, &line_starts);
    builder.visit(&result.node());
    let state_facts =
        crate::analyzers::state::collect_ruby_state_facts(&result.node(), &source, &line_starts);
    drop(result);

    let line_count = source.lines().count().max(1);
    let root = UNode {
        kind: UKind::Program,
        raw_kind: "program".into(),
        span: Span {
            start_byte: 0,
            end_byte: source.len(),
            start_line: 1,
            end_line: line_count,
        },
        text_snippet: None,
        field_name: None,
        children: builder.finish_children(),
    };

    let mut functions = Vec::new();
    extract_functions_from_root(&root, &source, &mut functions);

    let imports = deduplicate_imports(builder.imports, &builder.defined_paths);
    let mut defined_types: Vec<String> = builder.defined_paths.into_iter().collect();
    defined_types.sort();
    let superclasses = builder.superclasses;
    let superclass_imports = builder.superclass_imports;
    let mixin_imports = builder.mixin_imports;
    let is_module_only = builder.module_count > 0 && builder.class_count == 0;

    Ok(UFile {
        rel_path,
        abs_path,
        lang: SourceLang::Ruby,
        source,
        line_count,
        has_syntax_error,
        error_lines,
        root,
        functions,
        imports,
        comments,
        suppressions,
        cccc_metrics,
        cccc_line_metrics,
        defined_types,
        superclasses,
        superclass_imports,
        mixin_imports,
        is_module_only,
        state_facts,
    })
}

fn flatten_cccc_functions(
    funcs: &[FunctionReport],
    by_key: &mut HashMap<(usize, String), (usize, usize)>,
    by_line: &mut HashMap<usize, (usize, usize)>,
) {
    for f in funcs {
        let line = f.line as usize;
        let cog = f.cognitive as usize;
        let cyc = f.cyclomatic as usize;
        by_key.insert((line, f.name.clone()), (cog, cyc));
        // Only record non-block/lambda units in the line fallback map
        if f.kind == "method" || f.kind == "function" {
            by_line.entry(line).or_insert((cog, cyc));
        }
        flatten_cccc_functions(&f.children, by_key, by_line);
    }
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

struct PrismUastBuilder<'a> {
    source: &'a str,
    line_starts: &'a [usize],
    stack: Vec<Vec<UNode>>,
    namespace_stack: Vec<String>,
    defined_paths: HashSet<String>,
    imports: Vec<UImport>,
    superclasses: Vec<String>,
    superclass_imports: Vec<String>,
    mixin_imports: Vec<String>,
    class_count: usize,
    module_count: usize,
}

impl<'a> PrismUastBuilder<'a> {
    fn new(source: &'a str, line_starts: &'a [usize]) -> Self {
        Self {
            source,
            line_starts,
            stack: vec![Vec::new()],
            namespace_stack: Vec::new(),
            defined_paths: HashSet::new(),
            imports: Vec::new(),
            superclasses: Vec::new(),
            superclass_imports: Vec::new(),
            mixin_imports: Vec::new(),
            class_count: 0,
            module_count: 0,
        }
    }

    fn finish_children(&mut self) -> Vec<UNode> {
        self.stack.pop().unwrap_or_default()
    }

    fn span_of(&self, start: usize, end: usize) -> Span {
        let end_clamped = end.min(self.source.len());
        let start_clamped = start.min(end_clamped);
        let end_line_offset = if end_clamped > start_clamped {
            end_clamped - 1
        } else {
            start_clamped
        };
        Span {
            start_byte: start_clamped,
            end_byte: end_clamped,
            start_line: offset_to_line(self.line_starts, start_clamped),
            end_line: offset_to_line(self.line_starts, end_line_offset),
        }
    }

    fn slice(&self, start: usize, end: usize) -> &str {
        let end_c = end.min(self.source.len());
        let start_c = start.min(end_c);
        &self.source[start_c..end_c]
    }

    fn emit(&mut self, node: UNode) {
        if let Some(top) = self.stack.last_mut() {
            top.push(node);
        }
    }

    fn collect<F: FnOnce(&mut Self)>(&mut self, f: F) -> Vec<UNode> {
        self.stack.push(Vec::new());
        f(self);
        self.stack.pop().unwrap_or_default()
    }

    fn record_zeitwerk_const(&mut self, raw_const: &str, line: usize) -> Vec<String> {
        let cleaned = raw_const.trim();
        if cleaned.is_empty() {
            return Vec::new();
        }
        // Skip ALL_CAPS constants (e.g. `MAX_RETRIES`, `DEFAULT_LIMIT`, `TIMEOUT`)
        let leaf = cleaned.rsplit("::").next().unwrap_or(cleaned);
        if is_screaming_const(leaf) || is_ruby_stdlib_or_framework_const(cleaned) {
            return Vec::new();
        }

        let snake = ruby_const_to_path(cleaned);
        if snake.is_empty() {
            return Vec::new();
        }

        let mut specs = Vec::new();
        // If not rooted (`::Foo`), emit candidates for each enclosing lexical namespace prefix
        // (mirrors Ruby's `Module.nesting` constant lookup order).
        if !cleaned.starts_with("::") && !self.namespace_stack.is_empty() {
            let ns_parts: Vec<String> = self
                .namespace_stack
                .iter()
                .map(|s| ruby_const_to_path(s))
                .filter(|s| !s.is_empty())
                .collect();
            for depth in (1..=ns_parts.len()).rev() {
                let ns_prefix = ns_parts[..depth].join("/");
                let spec = format!("zeitwerk:{ns_prefix}/{snake}");
                self.imports.push(UImport {
                    raw_specifier: spec.clone(),
                    line,
                });
                specs.push(spec);
            }
        }
        let top_spec = format!("zeitwerk:{snake}");
        self.imports.push(UImport {
            raw_specifier: top_spec.clone(),
            line,
        });
        specs.push(top_spec);
        specs
    }

    fn emit_single_rescue(&mut self, node: &RescueNode<'_>) {
        let loc = node.location();
        let children = self.collect(|b| {
            for ex in &node.exceptions() {
                b.visit(&ex);
            }
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });
        self.emit(UNode {
            kind: UKind::CatchClause,
            raw_kind: "rescue".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn register_defined_const(&mut self, raw_const: &str) {
        let snake = ruby_const_to_path(raw_const.trim());
        if !snake.is_empty() {
            self.defined_paths.insert(format!("zeitwerk:{snake}"));
        }
        if !self.namespace_stack.is_empty() {
            let full = self
                .namespace_stack
                .iter()
                .map(|s| ruby_const_to_path(s))
                .collect::<Vec<_>>()
                .join("/");
            self.defined_paths.insert(format!("zeitwerk:{full}"));
        }
    }

    fn record_require_imports(&mut self, method_name: &str, node: &CallNode<'_>, line: usize) {
        let Some(args) = node.arguments() else { return };
        for arg in &args.arguments() {
            let Some(s) = arg.as_string_node() else { continue };
            let raw = String::from_utf8_lossy(s.unescaped()).trim().to_string();
            if raw.is_empty() {
                continue;
            }
            let spec = if method_name == "require_relative" && !raw.starts_with('.') {
                format!("./{raw}")
            } else {
                raw
            };
            self.imports.push(UImport {
                raw_specifier: spec,
                line,
            });
        }
    }

    fn record_mixin_imports(&mut self, node: &CallNode<'_>, line: usize) {
        let Some(args) = node.arguments() else { return };
        for arg in &args.arguments() {
            if arg.as_constant_read_node().is_none() && arg.as_constant_path_node().is_none() {
                continue;
            }
            let aloc = arg.location();
            let cname = self.slice(aloc.start() as usize, aloc.end() as usize).to_string();
            let specs = self.record_zeitwerk_const(&cname, line);
            self.mixin_imports.extend(specs);
        }
    }

    fn emit_unary_not_call(&mut self, node: &CallNode<'_>) {
        let loc = node.location();
        let span = self.span_of(loc.start() as usize, loc.end() as usize);
        let mut children = vec![UNode {
            kind: UKind::Other,
            raw_kind: "!".into(),
            span: span.clone(),
            text_snippet: Some("!".into()),
            field_name: Some("operator".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| {
            if let Some(recv) = node.receiver() {
                b.visit(&recv);
            }
        }));
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "unary".into(),
            span,
            text_snippet: Some("!".into()),
            field_name: None,
            children,
        });
    }
}

impl<'pr> Visit<'pr> for PrismUastBuilder<'_> {
    fn visit_class_node(&mut self, node: &ClassNode<'pr>) {
        let loc = node.location();
        let cp = node.constant_path();
        let class_name = self
            .slice(cp.location().start() as usize, cp.location().end() as usize)
            .to_string();

        self.class_count += 1;

        // Superclass is resolved in the enclosing namespace (before pushing `class_name`).
        if let Some(sup) = node.superclass() {
            let sloc = sup.location();
            let sname = self.slice(sloc.start() as usize, sloc.end() as usize).trim().to_string();
            if !sname.is_empty() {
                self.superclasses.push(sname.clone());
                let specs = self.record_zeitwerk_const(
                    &sname,
                    offset_to_line(self.line_starts, sloc.start() as usize),
                );
                self.superclass_imports.extend(specs);
            }
        }

        self.namespace_stack.push(class_name.clone());
        self.register_defined_const(&class_name);

        let children = self.collect(|b| {
            if let Some(body) = node.body() {
                b.visit(&body);
            }
        });
        self.namespace_stack.pop();

        self.emit(UNode {
            kind: UKind::ClassDecl,
            raw_kind: "class".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(class_name),
            field_name: None,
            children,
        });
    }

    fn visit_module_node(&mut self, node: &ModuleNode<'pr>) {
        let loc = node.location();
        let cp = node.constant_path();
        let mod_name = self
            .slice(cp.location().start() as usize, cp.location().end() as usize)
            .to_string();

        self.module_count += 1;
        self.namespace_stack.push(mod_name.clone());
        self.register_defined_const(&mod_name);

        let children = self.collect(|b| {
            if let Some(body) = node.body() {
                b.visit(&body);
            }
        });
        self.namespace_stack.pop();

        self.emit(UNode {
            kind: UKind::ClassDecl,
            raw_kind: "module".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(mod_name),
            field_name: None,
            children,
        });
    }

    fn visit_def_node(&mut self, node: &DefNode<'pr>) {
        let loc = node.location();
        let method_name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let (full_name, raw_kind) = if let Some(recv) = node.receiver() {
            let rloc = recv.location();
            let rtxt = self.slice(rloc.start() as usize, rloc.end() as usize).trim();
            (format!("{rtxt}.{method_name}"), "singleton_method")
        } else {
            (method_name, "method")
        };

        let stmt_count = node.body().map_or(0, |b| {
            if let Some(stmts) = b.as_statements_node() {
                stmts.body().len()
            } else if let Some(begin) = b.as_begin_node() {
                begin.statements().map_or(0, |s| s.body().len())
            } else {
                1
            }
        });

        // Visit optional parameter default expressions so DI defaults like
        // `def initialize(queue = JobQueue.new)` are captured in the Zeitwerk dependency graph
        // without altering method body UAST nodes.
        if let Some(params) = node.parameters() {
            for opt in params.optionals().iter() {
                if let Some(op) = opt.as_optional_parameter_node() {
                    let val = op.value();
                    let _ = self.collect(|b| b.visit(&val));
                }
            }
            for kw in params.keywords().iter() {
                if let Some(ok) = kw.as_optional_keyword_parameter_node() {
                    let val = ok.value();
                    let _ = self.collect(|b| b.visit(&val));
                }
            }
        }

        let body_children = self.collect(|b| {
            if let Some(body) = node.body() {
                b.visit(&body);
            }
        });

        let body_span = node
            .body()
            .map(|b| self.span_of(b.location().start() as usize, b.location().end() as usize))
            .unwrap_or_else(|| self.span_of(loc.start() as usize, loc.end() as usize));

        let body_node = UNode {
            kind: UKind::Block,
            raw_kind: "body_statement".into(),
            span: body_span,
            text_snippet: Some(format!("stmts:{stmt_count}")),
            field_name: Some("body".into()),
            children: body_children,
        };

        self.emit(UNode {
            kind: UKind::FunctionDecl,
            raw_kind: raw_kind.into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(full_name),
            field_name: None,
            children: vec![body_node],
        });
    }

    fn visit_if_node(&mut self, node: &IfNode<'pr>) {
        let loc = node.location();
        let is_ternary = node.if_keyword_loc().is_none();

        let cond_children = self.collect(|b| b.visit(&node.predicate()));
        let pred_loc = node.predicate().location();
        let cond_wrapper = UNode {
            kind: UKind::Other,
            raw_kind: "condition".into(),
            span: self.span_of(pred_loc.start() as usize, pred_loc.end() as usize),
            text_snippet: None,
            field_name: Some("condition".into()),
            children: cond_children,
        };

        let then_children = self.collect(|b| {
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });

        let sub_children = self.collect(|b| {
            if let Some(sub) = node.subsequent() {
                b.visit(&sub);
            }
        });

        let mut children = vec![cond_wrapper];
        children.extend(then_children);
        children.extend(sub_children);

        if is_ternary {
            self.emit(UNode {
                kind: UKind::TernaryExpr,
                raw_kind: "conditional".into(),
                span: self.span_of(loc.start() as usize, loc.end() as usize),
                text_snippet: None,
                field_name: None,
                children,
            });
        } else {
            let kw = node
                .if_keyword_loc()
                .map(|l| self.slice(l.start() as usize, l.end() as usize))
                .unwrap_or("if");
            let raw_kind = if kw == "elsif" {
                "elsif"
            } else if node.end_keyword_loc().is_none() {
                "if_modifier"
            } else {
                "if"
            };
            self.emit(UNode {
                kind: UKind::IfStmt,
                raw_kind: raw_kind.into(),
                span: self.span_of(loc.start() as usize, loc.end() as usize),
                text_snippet: None,
                field_name: None,
                children,
            });
        }
    }

    fn visit_unless_node(&mut self, node: &UnlessNode<'pr>) {
        let loc = node.location();
        let cond_children = self.collect(|b| b.visit(&node.predicate()));
        let pred_loc = node.predicate().location();
        let cond_wrapper = UNode {
            kind: UKind::Other,
            raw_kind: "condition".into(),
            span: self.span_of(pred_loc.start() as usize, pred_loc.end() as usize),
            text_snippet: None,
            field_name: Some("condition".into()),
            children: cond_children,
        };

        let then_children = self.collect(|b| {
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });
        let else_children = self.collect(|b| {
            if let Some(els) = node.else_clause() {
                b.visit_else_node(&els);
            }
        });

        let mut children = vec![cond_wrapper];
        children.extend(then_children);
        children.extend(else_children);

        let raw_kind = if node.end_keyword_loc().is_none() {
            "unless_modifier"
        } else {
            "unless"
        };

        self.emit(UNode {
            kind: UKind::IfStmt,
            raw_kind: raw_kind.into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_else_node(&mut self, node: &ElseNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });
        self.emit(UNode {
            kind: UKind::ElseClause,
            raw_kind: "else".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_case_node(&mut self, node: &CaseNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(pred) = node.predicate() {
                b.visit(&pred);
            }
            for cond in &node.conditions() {
                b.visit(&cond);
            }
            if let Some(els) = node.else_clause() {
                b.visit_else_node(&els);
            }
        });
        self.emit(UNode {
            kind: UKind::MatchStmt,
            raw_kind: "case".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_case_match_node(&mut self, node: &CaseMatchNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(pred) = node.predicate() {
                b.visit(&pred);
            }
            for cond in &node.conditions() {
                b.visit(&cond);
            }
            if let Some(els) = node.else_clause() {
                b.visit_else_node(&els);
            }
        });
        self.emit(UNode {
            kind: UKind::MatchStmt,
            raw_kind: "case_match".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_when_node(&mut self, node: &WhenNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            for c in &node.conditions() {
                b.visit(&c);
            }
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });
        self.emit(UNode {
            kind: UKind::MatchArm,
            raw_kind: "when".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_in_node(&mut self, node: &InNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            b.visit(&node.pattern());
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });
        self.emit(UNode {
            kind: UKind::MatchArm,
            raw_kind: "in_clause".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_while_node(&mut self, node: &WhileNode<'pr>) {
        let loc = node.location();
        let pred_loc = node.predicate().location();
        let cond_children = self.collect(|b| b.visit(&node.predicate()));
        let mut children = vec![UNode {
            kind: UKind::Other,
            raw_kind: "condition".into(),
            span: self.span_of(pred_loc.start() as usize, pred_loc.end() as usize),
            text_snippet: None,
            field_name: Some("condition".into()),
            children: cond_children,
        }];
        children.extend(self.collect(|b| {
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        }));
        let is_modifier = node
            .statements()
            .is_some_and(|s| s.location().start() < pred_loc.start());
        let raw_kind = if is_modifier {
            "while_modifier"
        } else {
            "while"
        };
        self.emit(UNode {
            kind: UKind::LoopStmt,
            raw_kind: raw_kind.into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_until_node(&mut self, node: &UntilNode<'pr>) {
        let loc = node.location();
        let pred_loc = node.predicate().location();
        let cond_children = self.collect(|b| b.visit(&node.predicate()));
        let mut children = vec![UNode {
            kind: UKind::Other,
            raw_kind: "condition".into(),
            span: self.span_of(pred_loc.start() as usize, pred_loc.end() as usize),
            text_snippet: None,
            field_name: Some("condition".into()),
            children: cond_children,
        }];
        children.extend(self.collect(|b| {
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        }));
        let is_modifier = node
            .statements()
            .is_some_and(|s| s.location().start() < pred_loc.start());
        let raw_kind = if is_modifier {
            "until_modifier"
        } else {
            "until"
        };
        self.emit(UNode {
            kind: UKind::LoopStmt,
            raw_kind: raw_kind.into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_for_node(&mut self, node: &ForNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            b.visit(&node.collection());
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
        });
        self.emit(UNode {
            kind: UKind::LoopStmt,
            raw_kind: "for".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_begin_node(&mut self, node: &BeginNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(stmts) = node.statements() {
                for s in &stmts.body() {
                    b.visit(&s);
                }
            }
            // Iterate chained `rescue` clauses as flat siblings (just like cccc-rb), not nested children!
            let mut rescue = node.rescue_clause();
            while let Some(clause) = rescue {
                b.emit_single_rescue(&clause);
                rescue = clause.subsequent();
            }
            if let Some(els) = node.else_clause() {
                b.visit_else_node(&els);
            }
            if let Some(ens) = node.ensure_clause()
                && let Some(stmts) = ens.statements() {
                    for s in &stmts.body() {
                        b.visit(&s);
                    }
                }
        });
        self.emit(UNode {
            kind: UKind::TryStmt,
            raw_kind: "begin".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_rescue_node(&mut self, node: &RescueNode<'pr>) {
        let mut rescue = Some(node);
        // Handle standalone rescue chain if reached outside BeginNode
        if let Some(first) = rescue.take() {
            self.emit_single_rescue(first);
            let mut next = first.subsequent();
            while let Some(clause) = next {
                self.emit_single_rescue(&clause);
                next = clause.subsequent();
            }
        }
    }

    fn visit_rescue_modifier_node(&mut self, node: &RescueModifierNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            b.visit(&node.expression());
            b.visit(&node.rescue_expression());
        });
        self.emit(UNode {
            kind: UKind::CatchClause,
            raw_kind: "rescue_modifier".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_return_node(&mut self, node: &ReturnNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(args) = node.arguments() {
                for a in &args.arguments() {
                    b.visit(&a);
                }
            }
        });
        self.emit(UNode {
            kind: UKind::ReturnStmt,
            raw_kind: "return".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_and_node(&mut self, node: &AndNode<'pr>) {
        let loc = node.location();
        let op_loc = node.operator_loc();
        let op_txt = self
            .slice(op_loc.start() as usize, op_loc.end() as usize)
            .trim()
            .to_string();
        let mut children = self.collect(|b| b.visit(&node.left()));
        children.push(UNode {
            kind: UKind::Other,
            raw_kind: op_txt.clone(),
            span: self.span_of(op_loc.start() as usize, op_loc.end() as usize),
            text_snippet: Some(op_txt),
            field_name: Some("operator".into()),
            children: Vec::new(),
        });
        children.extend(self.collect(|b| b.visit(&node.right())));
        self.emit(UNode {
            kind: UKind::BinaryBoolExpr,
            raw_kind: "binary".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_or_node(&mut self, node: &OrNode<'pr>) {
        let loc = node.location();
        let op_loc = node.operator_loc();
        let op_txt = self
            .slice(op_loc.start() as usize, op_loc.end() as usize)
            .trim()
            .to_string();
        let mut children = self.collect(|b| b.visit(&node.left()));
        children.push(UNode {
            kind: UKind::Other,
            raw_kind: op_txt.clone(),
            span: self.span_of(op_loc.start() as usize, op_loc.end() as usize),
            text_snippet: Some(op_txt),
            field_name: Some("operator".into()),
            children: Vec::new(),
        });
        children.extend(self.collect(|b| b.visit(&node.right())));
        self.emit(UNode {
            kind: UKind::BinaryBoolExpr,
            raw_kind: "binary".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_parentheses_node(&mut self, node: &ParenthesesNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(body) = node.body() {
                b.visit(&body);
            }
        });
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "parenthesized_statements".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_local_variable_write_node(&mut self, node: &LocalVariableWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "identifier".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_local_variable_operator_write_node(&mut self, node: &LocalVariableOperatorWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "identifier".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "operator_assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_local_variable_or_write_node(&mut self, node: &LocalVariableOrWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "identifier".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "operator_assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_local_variable_and_write_node(&mut self, node: &LocalVariableAndWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "identifier".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "operator_assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_instance_variable_write_node(&mut self, node: &InstanceVariableWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "instance_variable".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_instance_variable_or_write_node(&mut self, node: &InstanceVariableOrWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "instance_variable".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "operator_assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_instance_variable_and_write_node(&mut self, node: &InstanceVariableAndWriteNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "instance_variable".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "operator_assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_instance_variable_operator_write_node(
        &mut self,
        node: &InstanceVariableOperatorWriteNode<'pr>,
    ) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let nloc = node.name_loc();
        let mut children = vec![UNode {
            kind: UKind::Identifier,
            raw_kind: "instance_variable".into(),
            span: self.span_of(nloc.start() as usize, nloc.end() as usize),
            text_snippet: Some(name),
            field_name: Some("left".into()),
            children: Vec::new(),
        }];
        children.extend(self.collect(|b| b.visit(&node.value())));
        self.emit(UNode {
            kind: UKind::AssignmentExpr,
            raw_kind: "operator_assignment".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_instance_variable_target_node(&mut self, node: &InstanceVariableTargetNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        self.emit(UNode {
            kind: UKind::Identifier,
            raw_kind: "instance_variable".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(name),
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_local_variable_read_node(&mut self, node: &LocalVariableReadNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        self.emit(UNode {
            kind: UKind::Identifier,
            raw_kind: "identifier".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(name),
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_instance_variable_read_node(&mut self, node: &InstanceVariableReadNode<'pr>) {
        let loc = node.location();
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        self.emit(UNode {
            kind: UKind::Identifier,
            raw_kind: "instance_variable".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(name),
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_call_node(&mut self, node: &CallNode<'pr>) {
        let loc = node.location();
        let method_name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, loc.start() as usize);

        if matches!(method_name.as_str(), "require_relative" | "require") {
            self.record_require_imports(&method_name, node, line);
        } else if matches!(method_name.as_str(), "include" | "extend" | "prepend") {
            self.record_mixin_imports(node, line);
        }

        // Unary `!expr` or `not expr` in Prism is a CallNode named "!"
        if method_name == "!" && node.arguments().is_none() {
            self.emit_unary_not_call(node);
            return;
        }

        let children = self.collect(|b| {
            if let Some(recv) = node.receiver() {
                b.visit(&recv);
            }
            if let Some(args) = node.arguments() {
                for arg in &args.arguments() {
                    b.visit(&arg);
                }
            }
            if let Some(block) = node.block() {
                b.visit(&block);
            }
        });

        self.emit(UNode {
            kind: UKind::CallExpr,
            raw_kind: "call".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(method_name),
            field_name: None,
            children,
        });
    }

    fn visit_block_node(&mut self, node: &BlockNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(body) = node.body() {
                b.visit(&body);
            }
        });
        self.emit(UNode {
            kind: UKind::Block,
            raw_kind: "do_block".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_lambda_node(&mut self, node: &LambdaNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            if let Some(body) = node.body() {
                b.visit(&body);
            }
        });
        self.emit(UNode {
            kind: UKind::Block,
            raw_kind: "lambda".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_constant_path_node(&mut self, node: &ConstantPathNode<'pr>) {
        let loc = node.location();
        let text = self
            .slice(loc.start() as usize, loc.end() as usize)
            .trim()
            .to_string();
        let line = offset_to_line(self.line_starts, loc.start() as usize);
        self.record_zeitwerk_const(&text, line);
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "scope_resolution".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(text),
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_constant_read_node(&mut self, node: &ConstantReadNode<'pr>) {
        let loc = node.location();
        let text = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let line = offset_to_line(self.line_starts, loc.start() as usize);
        self.record_zeitwerk_const(&text, line);
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "constant".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(text),
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_symbol_node(&mut self, node: &SymbolNode<'pr>) {
        let loc = node.location();
        let text = self
            .slice(loc.start() as usize, loc.end() as usize)
            .chars()
            .take(64)
            .collect();
        self.emit(UNode {
            kind: UKind::Literal,
            raw_kind: "simple_symbol".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: Some(text),
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_hash_node(&mut self, node: &HashNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            for elem in &node.elements() {
                b.visit(&elem);
            }
        });
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "hash_literal".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_array_node(&mut self, node: &ArrayNode<'pr>) {
        let loc = node.location();
        let children = self.collect(|b| {
            for elem in &node.elements() {
                b.visit(&elem);
            }
        });
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "array_literal".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_interpolated_string_node(&mut self, node: &InterpolatedStringNode<'pr>) {
        let loc = node.location();
        // For heredocs (`<<~SQL ... SQL`), `location()` covers only the opening tag while
        // `closing_loc()` points to the closing delimiter line.
        let end_off = node
            .closing_loc()
            .map(|c| c.end())
            .unwrap_or(loc.end())
            .max(loc.end());
        let children = self.collect(|b| {
            for part in &node.parts() {
                b.visit(&part);
            }
        });
        self.emit(UNode {
            kind: UKind::Other,
            raw_kind: "heredoc_string".into(),
            span: self.span_of(loc.start() as usize, end_off as usize),
            text_snippet: None,
            field_name: None,
            children,
        });
    }

    fn visit_string_node(&mut self, node: &StringNode<'pr>) {
        let loc = node.location();
        let end_off = node
            .closing_loc()
            .map(|c| c.end())
            .unwrap_or(loc.end())
            .max(loc.end());
        self.emit(UNode {
            kind: UKind::Literal,
            raw_kind: "string".into(),
            span: self.span_of(loc.start() as usize, end_off as usize),
            text_snippet: None,
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_integer_node(&mut self, node: &IntegerNode<'pr>) {
        let loc = node.location();
        self.emit(UNode {
            kind: UKind::Literal,
            raw_kind: "integer".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children: Vec::new(),
        });
    }

    fn visit_float_node(&mut self, node: &FloatNode<'pr>) {
        let loc = node.location();
        self.emit(UNode {
            kind: UKind::Literal,
            raw_kind: "float".into(),
            span: self.span_of(loc.start() as usize, loc.end() as usize),
            text_snippet: None,
            field_name: None,
            children: Vec::new(),
        });
    }
}

fn is_screaming_const(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && name.chars().any(|c| c.is_ascii_uppercase())
}

fn is_ruby_stdlib_or_framework_const(name: &str) -> bool {
    let root = name.trim_start_matches("::").split("::").next().unwrap_or(name);
    matches!(
        root,
        "Object"
            | "BasicObject"
            | "Module"
            | "Class"
            | "Kernel"
            | "String"
            | "Symbol"
            | "Integer"
            | "Float"
            | "Numeric"
            | "Rational"
            | "Complex"
            | "BigDecimal"
            | "Array"
            | "Hash"
            | "Set"
            | "Range"
            | "Regexp"
            | "Time"
            | "Date"
            | "DateTime"
            | "File"
            | "Dir"
            | "IO"
            | "Pathname"
            | "Struct"
            | "Data"
            | "Proc"
            | "Method"
            | "Thread"
            | "Fiber"
            | "Mutex"
            | "ENV"
            | "STDIN"
            | "STDOUT"
            | "STDERR"
            | "ARGV"
            | "JSON"
            | "YAML"
            | "CSV"
            | "URI"
            | "Net"
            | "OpenSSL"
            | "Digest"
            | "Base64"
            | "SecureRandom"
            | "Logger"
            | "StandardError"
            | "RuntimeError"
            | "ArgumentError"
            | "TypeError"
            | "NameError"
            | "NoMethodError"
            | "KeyError"
            | "IndexError"
            | "NotImplementedError"
            | "Exception"
            | "Rails"
            | "ActiveRecord"
            | "ActiveModel"
            | "ActiveSupport"
            | "ActiveJob"
            | "ActiveStorage"
            | "ActionController"
            | "ActionView"
            | "ActionMailer"
            | "ActionDispatch"
            | "ViewComponent"
            | "Faraday"
            | "Sidekiq"
            | "RSpec"
            | "FactoryBot"
            | "Arel"
            | "ERB"
            | "Rack"
            | "Bundler"
            | "Gem"
            | "Rake"
            | "Mime"
            | "I18n"
    )
}

pub fn ruby_const_to_path(const_name: &str) -> String {
    const_name
        .trim_start_matches("::")
        .split("::")
        .map(camel_to_snake)
        .collect::<Vec<_>>()
        .join("/")
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_lower)
                {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[allow(dead_code)]
fn _unused_prism_node(_: PrismNode<'_>) {}
