use crate::config::ThresholdConfig;
use crate::model::{Axis, Finding, Layer, Location, Severity};
use crate::uast::{UFile, UKind, UNode};
use serde_json::json;
use std::collections::BTreeMap;

fn build_long_method_finding(
    file: &UFile,
    func: &crate::uast::UFunction,
    threshold: usize,
    seq: usize,
) -> Finding {
    let sev = if func.effective_lines >= threshold + 40 {
        Severity::Error
    } else {
        Severity::Warning
    };
    let mut metrics = BTreeMap::new();
    metrics.insert("effective_lines".into(), json!(func.effective_lines));
    metrics.insert("threshold".into(), json!(threshold));
    Finding {
        id: format!("meso-{}-{}", file.rel_path, seq),
        rule_id: "long-method".into(),
        layer: Layer::Meso,
        axis: Axis::Code,
        severity: sev,
        message: format!(
            "Long Method: '{}' spans {} effective lines (threshold {}).",
            func.name, func.effective_lines, threshold
        ),
        fix_hint: format!(
            "Decompose '{}' into cohesive private helpers within the same module (avoid scattering single-use helpers into new files).",
            func.name
        ),
        location: Location {
            file: file.rel_path.clone(),
            start_line: func.span.start_line,
            end_line: func.span.end_line,
            symbol: Some(func.name.clone()),
        },
        related_locations: Vec::new(),
        metrics,
        context: Vec::new(),
        in_diff: false,
    }
}

fn build_too_many_branches_finding(
    file: &UFile,
    func: &crate::uast::UFunction,
    branches: usize,
    threshold: usize,
    seq: usize,
) -> Finding {
    let sev = if branches >= threshold + 6 {
        Severity::Error
    } else {
        Severity::Warning
    };
    let mut metrics = BTreeMap::new();
    metrics.insert("branch_count".into(), json!(branches));
    metrics.insert("threshold".into(), json!(threshold));
    Finding {
        id: format!("meso-{}-{}", file.rel_path, seq),
        rule_id: "too-many-branches".into(),
        layer: Layer::Meso,
        axis: Axis::Complexity,
        severity: sev,
        message: format!(
            "Too Many Branches: '{}' contains {} branching paths (threshold {}).",
            func.name, branches, threshold
        ),
        fix_hint: format!(
            "Replace repetitive conditional branches in '{}' with a dispatch map/lookup table or domain state handler.",
            func.name
        ),
        location: Location {
            file: file.rel_path.clone(),
            start_line: func.span.start_line,
            end_line: func.span.end_line,
            symbol: Some(func.name.clone()),
        },
        related_locations: Vec::new(),
        metrics,
        context: Vec::new(),
        in_diff: false,
    }
}

pub fn analyze_file_meso(file: &UFile, thresholds: &ThresholdConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 0usize;

    for func in &file.functions {
        if func.effective_lines >= thresholds.long_method_lines && !func.is_declarative_data {
            seq += 1;
            findings.push(build_long_method_finding(file, func, thresholds.long_method_lines, seq));
        }

        let branches = count_branches(&func.node, func.span.start_byte);
        if branches >= thresholds.too_many_branches {
            seq += 1;
            findings.push(build_too_many_branches_finding(
                file,
                func,
                branches,
                thresholds.too_many_branches,
                seq,
            ));
        }

        let ctx = StubScanCtx {
            file,
            func_name: &func.name,
            func_has_control_flow: func.has_control_flow,
            root_start_byte: func.span.start_byte,
        };
        detect_ast_stubs(&ctx, &func.node, false, &mut seq, &mut findings);
    }

    findings
}

fn count_branches(node: &UNode, root_start_byte: usize) -> usize {
    if node.kind == UKind::FunctionDecl && node.span.start_byte != root_start_byte {
        return 0;
    }
    let self_count = match node.kind {
        UKind::IfStmt | UKind::MatchArm | UKind::CatchClause | UKind::TernaryExpr => 1,
        _ => 0,
    };
    self_count
        + node
            .children
            .iter()
            .map(|c| count_branches(c, root_start_byte))
            .sum::<usize>()
}

struct StubScanCtx<'a> {
    file: &'a UFile,
    func_name: &'a str,
    func_has_control_flow: bool,
    root_start_byte: usize,
}

/// Classifies a Ruby `raise`/`fail` call into `Some((stub_kind, abstract_candidate))` if it is a stub,
/// or `None` if it is idiomatic abstract OOP or a normal domain error.
fn classify_ruby_raise_stub(
    ctx: &StubScanCtx<'_>,
    node: &UNode,
    inside_branch: bool,
) -> Option<(&'static str, bool)> {
    let file = ctx.file;
    let slice = &file.source[node.span.start_byte..node.span.end_byte.min(file.source.len())];
    let lower = slice.to_ascii_lowercase();
    if contains_exact_word_ci(slice, "todo") {
        return Some(("ruby_raise_todo", false));
    }

    let has_not_impl_phrase = lower.contains("not implemented");
    let is_abstract_contract_msg = is_ruby_abstract_contract_message(&lower);
    let is_abstract_context =
        is_abstract_base_file(&file.rel_path) || file.is_module_only || is_abstract_contract_msg;

    if contains_exact_identifier(slice, "NotImplementedError") {
        if inside_branch || (ctx.func_has_control_flow && !has_not_impl_phrase) {
            return None;
        }
        if is_abstract_context || has_same_file_subclass(file, ctx.root_start_byte) {
            return None;
        }
        return Some(("ruby_raise_not_implemented", !has_not_impl_phrase));
    }

    if has_not_impl_phrase && !is_abstract_context && !(inside_branch && raises_custom_error_class(slice)) {
        return Some(("ruby_raise_not_implemented", false));
    }
    None
}

fn check_call_expr_stub(
    ctx: &StubScanCtx<'_>,
    node: &UNode,
    inside_branch: bool,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) -> bool {
    let Some(target) = &node.text_snippet else {
        return false;
    };
    let t = target.trim();
    if matches!(t, "todo" | "unimplemented" | "NotImplementedError") {
        push_stub(ctx.file, ctx.func_name, node, t, false, seq, findings);
        return true;
    }
    if matches!(t, "raise" | "fail") {
        if let Some((kind, abstract_candidate)) = classify_ruby_raise_stub(ctx, node, inside_branch) {
            push_stub(ctx.file, ctx.func_name, node, kind, abstract_candidate, seq, findings);
        }
        return true;
    }
    false
}

fn check_throw_statement_stub(
    ctx: &StubScanCtx<'_>,
    node: &UNode,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) -> bool {
    let slice = &ctx.file.source[node.span.start_byte..node.span.end_byte.min(ctx.file.source.len())];
    let lower = slice.to_ascii_lowercase();
    if lower.contains("not implemented")
        || contains_exact_identifier(slice, "NotImplementedError")
        || contains_exact_word_ci(slice, "todo")
    {
        push_stub(ctx.file, ctx.func_name, node, "throw_not_implemented", false, seq, findings);
        return true;
    }
    false
}

fn detect_ast_stubs(
    ctx: &StubScanCtx<'_>,
    node: &UNode,
    inside_branch: bool,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if node.kind == UKind::FunctionDecl && node.span.start_byte != ctx.root_start_byte {
        return;
    }

    if node.kind == UKind::CallExpr && check_call_expr_stub(ctx, node, inside_branch, seq, findings) {
        return;
    }

    if matches!(node.raw_kind.as_str(), "throw_statement" | "raise_statement")
        && check_throw_statement_stub(ctx, node, seq, findings)
    {
        return;
    }

    let next_branch = inside_branch
        || matches!(
            node.kind,
            UKind::IfStmt | UKind::ElseClause | UKind::MatchArm | UKind::CatchClause | UKind::TernaryExpr
        );
    for child in &node.children {
        detect_ast_stubs(ctx, child, next_branch, seq, findings);
    }
}

/// Returns true when the Ruby class enclosing `func_start_byte` is subclassed by another class in the same file
/// (e.g. `class BaseHandler; def call; raise NotImplementedError; end; end; class ConcreteHandler < BaseHandler`).
fn has_same_file_subclass(file: &UFile, func_start_byte: usize) -> bool {
    if file.superclasses.is_empty() {
        return false;
    }
    let Some(enclosing_class) = find_enclosing_class_name(&file.root, func_start_byte) else {
        return false;
    };
    let cls_leaf = enclosing_class
        .trim()
        .rsplit("::")
        .next()
        .unwrap_or(&enclosing_class);
    file.superclasses.iter().any(|sup| {
        let sup_leaf = sup.trim().rsplit("::").next().unwrap_or(sup).trim();
        sup_leaf == cls_leaf
    })
}

fn find_enclosing_class_name(node: &UNode, target_start_byte: usize) -> Option<String> {
    if target_start_byte < node.span.start_byte || target_start_byte > node.span.end_byte {
        return None;
    }
    let mut best: Option<String> = if node.kind == UKind::ClassDecl && node.raw_kind == "class" {
        node.text_snippet.clone()
    } else {
        None
    };
    for child in &node.children {
        if let Some(inner) = find_enclosing_class_name(child, target_start_byte) {
            best = Some(inner);
        }
    }
    best
}

fn contains_exact_identifier(text: &str, ident: &str) -> bool {
    let bytes = text.as_bytes();
    let ident_len = ident.len();
    for (idx, _) in text.match_indices(ident) {
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_idx = idx + ident_len;
        let after_ok = after_idx >= bytes.len() || !is_ident_byte(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn contains_exact_word_ci(text: &str, word_lower: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let wlen = word_lower.len();
    for (idx, _) in lower.match_indices(word_lower) {
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_idx = idx + wlen;
        let after_ok = after_idx >= bytes.len() || !is_ident_byte(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ruby_abstract_contract_message(lower: &str) -> bool {
    lower.contains("must implement")
        || lower.contains("must be implemented")
        || lower.contains("subclass")
        || lower.contains("sub class")
        || lower.contains("need to implement")
        || lower.contains("implement #")
        || lower.contains("is not implemented in class")
        || lower.contains("override")
        || lower.contains("do not call")
}

fn raises_custom_error_class(slice: &str) -> bool {
    let rest = slice
        .trim_start()
        .strip_prefix("raise")
        .or_else(|| slice.trim_start().strip_prefix("fail"))
        .unwrap_or("")
        .trim_start()
        .trim_start_matches('(')
        .trim_start();
    let first_token = rest
        .split([',', ' ', '\t', '\n', ')'])
        .next()
        .unwrap_or("")
        .trim_start_matches("::");
    first_token
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase())
        && first_token != "NotImplementedError"
        && first_token != "RuntimeError"
        && first_token != "StandardError"
}

fn is_abstract_base_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let fname = std::path::Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if fname.ends_with("_spec.rb") || fname.ends_with("_test.rb") {
        return false;
    }
    fname == "base.rb"
        || fname.ends_with("_base.rb")
        || fname.starts_with("base_")
        || fname.ends_with("_base_job.rb")
        || fname.ends_with("_base_controller.rb")
        || fname.ends_with("_base_mailer.rb")
        || fname.starts_with("application_")
        || fname.contains("abstract")
        || lower.contains("/base/")
        || lower.contains("/concerns/")
}

fn push_stub(
    file: &UFile,
    func_name: &str,
    node: &UNode,
    stub_kind: &str,
    abstract_candidate: bool,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    *seq += 1;
    let mut metrics = BTreeMap::new();
    metrics.insert("stub_kind".into(), json!(stub_kind));
    if abstract_candidate {
        metrics.insert("abstract_candidate".into(), json!(true));
    }
    findings.push(Finding {
        id: format!("meso-{}-{}", file.rel_path, *seq),
        rule_id: "ai-slop-stub".into(),
        layer: Layer::Meso,
        axis: Axis::Correctness,
        severity: Severity::Error,
        message: format!(
            "Unimplemented stub ({}) inside '{}' at line {}.",
            stub_kind, func_name, node.span.start_line
        ),
        fix_hint: format!(
            "Implement the missing behavior in '{}' and cover it with a test.",
            func_name
        ),
        location: Location {
            file: file.rel_path.clone(),
            start_line: node.span.start_line,
            end_line: node.span.end_line,
            symbol: Some(func_name.to_string()),
        },
        related_locations: Vec::new(),
        metrics,
        context: Vec::new(),
        in_diff: false,
    });
}
