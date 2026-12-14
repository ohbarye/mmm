use crate::config::ThresholdConfig;
use crate::model::{Axis, Finding, FunctionMetrics, Layer, Location, Severity};
use crate::uast::{UFile, UFunction, UKind, UNode};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoolOpGroup {
    And,
    Or,
}

fn resolve_ruby_cccc_scores(file: &UFile, func: &UFunction) -> Option<(usize, usize)> {
    let short_name = func.name.rsplit('.').next().unwrap_or(&func.name).to_string();
    file.cccc_metrics
        .get(&(func.span.start_line, func.name.clone()))
        .or_else(|| file.cccc_metrics.get(&(func.span.start_line, short_name)))
        .or_else(|| file.cccc_line_metrics.get(&func.span.start_line))
        .copied()
}

fn build_cognitive_finding(
    file: &UFile,
    func: &UFunction,
    cognitive: usize,
    cyclomatic: usize,
    threshold: usize,
    seq: usize,
) -> Finding {
    let mut metrics = BTreeMap::new();
    metrics.insert("cognitive_complexity".into(), json!(cognitive));
    metrics.insert("cyclomatic_complexity".into(), json!(cyclomatic));
    metrics.insert("threshold".into(), json!(threshold));
    let severity = if cognitive >= threshold + 13 {
        Severity::Error
    } else {
        Severity::Warning
    };
    Finding {
        id: format!("micro-{}-{}", file.rel_path, seq),
        rule_id: "cognitive-complexity".into(),
        layer: Layer::Micro,
        axis: Axis::Complexity,
        severity,
        message: format!(
            "Function '{}' has cognitive complexity {} (threshold {}, cyclomatic {}).",
            func.name, cognitive, threshold, cyclomatic
        ),
        fix_hint: format!(
            "Linearize control flow in '{}' by flattening nested branches and isolating independent predicates.",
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

fn build_cyclomatic_finding(
    file: &UFile,
    func: &UFunction,
    cyclomatic: usize,
    cognitive: usize,
    threshold: usize,
    seq: usize,
) -> Finding {
    let mut metrics = BTreeMap::new();
    metrics.insert("cyclomatic_complexity".into(), json!(cyclomatic));
    metrics.insert("cognitive_complexity".into(), json!(cognitive));
    metrics.insert("threshold".into(), json!(threshold));
    let severity = if cyclomatic >= threshold + 8 {
        Severity::Error
    } else {
        Severity::Warning
    };
    Finding {
        id: format!("micro-{}-{}", file.rel_path, seq),
        rule_id: "cyclomatic-complexity".into(),
        layer: Layer::Micro,
        axis: Axis::Complexity,
        severity,
        message: format!(
            "Function '{}' has McCabe cyclomatic complexity {} (threshold {}).",
            func.name, cyclomatic, threshold
        ),
        fix_hint: format!(
            "Reduce independent branch paths in '{}' via lookup tables, guard clauses, or cohesive sub-methods.",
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

pub fn analyze_file_micro(
    file: &UFile,
    thresholds: &ThresholdConfig,
) -> (Vec<Finding>, Vec<FunctionMetrics>) {
    let mut findings = Vec::new();
    let mut fn_metrics = Vec::new();
    let mut seq = 0usize;

    for func in &file.functions {
        let mut cognitive_score = 0usize;
        let mut cyclomatic_score = 1usize; // McCabe base = 1
        let mut max_depth = 0usize;
        compute_complexity(
            &func.node,
            0,
            false,
            None,
            &mut cognitive_score,
            &mut cyclomatic_score,
            &mut max_depth,
            true,
        );

        // For Ruby, use exact Cognitive & Cyclomatic Complexity computed by `cccc-rb` (Prism + cccc-core)
        if let Some((cc_cog, cc_cyc)) = resolve_ruby_cccc_scores(file, func) {
            cognitive_score = cc_cog;
            cyclomatic_score = cc_cyc;
        }

        fn_metrics.push(FunctionMetrics {
            file: file.rel_path.clone(),
            language: file.lang.name().to_string(),
            name: func.name.clone(),
            start_line: func.span.start_line,
            end_line: func.span.end_line,
            effective_lines: func.effective_lines,
            cognitive: cognitive_score,
            cyclomatic: cyclomatic_score,
            max_nesting: max_depth,
        });

        if cognitive_score >= thresholds.max_cognitive {
            seq += 1;
            findings.push(build_cognitive_finding(
                file,
                func,
                cognitive_score,
                cyclomatic_score,
                thresholds.max_cognitive,
                seq,
            ));
        }

        if cyclomatic_score >= thresholds.max_cyclomatic {
            seq += 1;
            findings.push(build_cyclomatic_finding(
                file,
                func,
                cyclomatic_score,
                cognitive_score,
                thresholds.max_cyclomatic,
                seq,
            ));
        }

        detect_complex_boolean_conditions(file, func, &func.node, &mut seq, &mut findings);
    }

    (findings, fn_metrics)
}

fn cyclomatic_increment(node: &UNode) -> usize {
    match node.kind {
        UKind::IfStmt | UKind::LoopStmt | UKind::CatchClause | UKind::TernaryExpr | UKind::BinaryBoolExpr => 1,
        UKind::MatchArm if node.raw_kind != "switch_default" => 1,
        _ => 0,
    }
}

fn step_cognitive_and_nesting(
    node: &UNode,
    nesting: usize,
    parent_is_else: bool,
    parent_bool_op: Option<BoolOpGroup>,
    cognitive: &mut usize,
    max_depth: &mut usize,
) -> (usize, Option<BoolOpGroup>) {
    let is_else_if = node.kind == UKind::IfStmt
        && (parent_is_else || matches!(node.raw_kind.as_str(), "elif_clause" | "elsif"));
    if is_else_if {
        *cognitive += 1;
        return (nesting, None);
    }

    let is_postfix_modifier = matches!(
        node.raw_kind.as_str(),
        "if_modifier" | "unless_modifier" | "while_modifier" | "until_modifier"
    );
    if is_postfix_modifier {
        *cognitive += 1 + nesting;
        return (nesting, None);
    }

    let increments_nesting = matches!(
        node.kind,
        UKind::IfStmt | UKind::LoopStmt | UKind::MatchStmt | UKind::CatchClause | UKind::TernaryExpr
    );
    if increments_nesting {
        *cognitive += 1 + nesting;
        let d = nesting + 1;
        *max_depth = (*max_depth).max(d);
        return (d, None);
    }

    let mut current_bool_op = None;
    match node.kind {
        UKind::ElseClause if !node.children.iter().any(|c| c.kind == UKind::IfStmt) => {
            *cognitive += 1;
        }
        UKind::BreakContinue => {
            *cognitive += 1;
        }
        UKind::BinaryBoolExpr => {
            let op_group = extract_bool_op_group(node);
            current_bool_op = op_group;
            if op_group != parent_bool_op {
                *cognitive += 1;
            }
        }
        _ => {}
    }
    (nesting, current_bool_op)
}

#[allow(clippy::too_many_arguments)]
fn compute_complexity(
    node: &UNode,
    nesting: usize,
    parent_is_else: bool,
    parent_bool_op: Option<BoolOpGroup>,
    cognitive: &mut usize,
    cyclomatic: &mut usize,
    max_depth: &mut usize,
    is_root_func: bool,
) {
    if !is_root_func && node.kind == UKind::FunctionDecl {
        let next = nesting + 1;
        for c in &node.children {
            compute_complexity(c, next, false, None, cognitive, cyclomatic, max_depth, false);
        }
        return;
    }

    *cyclomatic += cyclomatic_increment(node);
    let (next_nesting, current_bool_op) = step_cognitive_and_nesting(
        node,
        nesting,
        parent_is_else,
        parent_bool_op,
        cognitive,
        max_depth,
    );

    let this_is_else = node.kind == UKind::ElseClause;
    let pass_bool = if node.kind == UKind::BinaryBoolExpr {
        current_bool_op
    } else {
        None
    };
    for child in &node.children {
        compute_complexity(
            child,
            next_nesting,
            this_is_else,
            pass_bool,
            cognitive,
            cyclomatic,
            max_depth,
            false,
        );
    }
}

fn extract_bool_op_group(node: &UNode) -> Option<BoolOpGroup> {
    for c in &node.children {
        match c.raw_kind.as_str() {
            "&&" | "and" => return Some(BoolOpGroup::And),
            "||" | "or" => return Some(BoolOpGroup::Or),
            _ => {}
        }
    }
    None
}

fn detect_complex_boolean_conditions(
    file: &UFile,
    func: &UFunction,
    node: &UNode,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if node.kind == UKind::FunctionDecl && node.span.start_byte != func.span.start_byte {
        return;
    }

    if matches!(node.kind, UKind::IfStmt | UKind::LoopStmt)
        && let Some(cond) = node
            .children
            .iter()
            .find(|c| c.field_name.as_deref() == Some("condition"))
    {
        let (and_count, or_count, neg_count) = count_boolean_ops(cond);
        let total_ops = and_count + or_count;
        let mixed_ops = and_count > 0 && or_count > 0;
        let unparenthesized_mixed = has_unparenthesized_mixed_bool_ops(cond, None);
        if unparenthesized_mixed
            || total_ops >= 3
            || (neg_count >= 2 && total_ops >= 2)
            || neg_count >= 3
        {
            *seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("and_ops".into(), json!(and_count));
            metrics.insert("or_ops".into(), json!(or_count));
            metrics.insert("negations".into(), json!(neg_count));
            metrics.insert("mixed_precedence".into(), json!(mixed_ops));
            metrics.insert("unparenthesized_mixed".into(), json!(unparenthesized_mixed));
            findings.push(Finding {
                id: format!("micro-{}-{}", file.rel_path, *seq),
                rule_id: "complex-boolean-condition".into(),
                layer: Layer::Micro,
                axis: Axis::Complexity,
                severity: Severity::Warning,
                message: format!(
                    "Complex boolean condition in '{}' (&&:{}, ||:{}, negations:{}).",
                    func.name, and_count, or_count, neg_count
                ),
                fix_hint: "Extract each logical clause into a positively-named boolean variable, constant, or predicate method.".into(),
                location: Location {
                    file: file.rel_path.clone(),
                    start_line: cond.span.start_line,
                    end_line: cond.span.end_line,
                    symbol: Some(func.name.clone()),
                },
                related_locations: Vec::new(),
                metrics,
                context: Vec::new(),
                in_diff: false,
            });
        }
    }

    for child in &node.children {
        detect_complex_boolean_conditions(file, func, child, seq, findings);
    }
}

fn count_boolean_ops(node: &UNode) -> (usize, usize, usize) {
    // Boolean operators inside a predicate's callback/block (e.g. `items.any? { |x| x.a && x.b }`)
    // belong to the inner predicate scope, not the outer condition.
    if matches!(node.kind, UKind::Block | UKind::FunctionDecl) {
        return (0, 0, 0);
    }
    let mut ands = 0;
    let mut ors = 0;
    let mut negs = 0;
    match node.raw_kind.as_str() {
        "&&" | "and" => ands += 1,
        "||" | "or" => ors += 1,
        "!" | "not" => negs += 1,
        _ => {}
    }
    for c in &node.children {
        let (a, o, n) = count_boolean_ops(c);
        ands += a;
        ors += o;
        negs += n;
    }
    (ands, ors, negs)
}

fn has_unparenthesized_mixed_bool_ops(node: &UNode, parent_op: Option<BoolOpGroup>) -> bool {
    if matches!(node.kind, UKind::Block | UKind::FunctionDecl) {
        return false;
    }
    if matches!(
        node.raw_kind.as_str(),
        "parenthesized_statements" | "parenthesized_expression"
    ) || node.kind == UKind::CallExpr
    {
        return node
            .children
            .iter()
            .any(|c| has_unparenthesized_mixed_bool_ops(c, None));
    }
    if node.kind == UKind::BinaryBoolExpr {
        let op = extract_bool_op_group(node);
        if parent_op.is_some() && op.is_some() && parent_op != op {
            return true;
        }
        return node
            .children
            .iter()
            .any(|c| has_unparenthesized_mixed_bool_ops(c, op));
    }
    node.children
        .iter()
        .any(|c| has_unparenthesized_mixed_bool_ops(c, parent_op))
}
