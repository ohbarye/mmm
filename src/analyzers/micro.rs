use crate::config::ThresholdConfig;
use crate::model::{Finding, FunctionMetrics, Layer, Location, Severity};
use crate::uast::{SourceLang, UFile, UFunction, UKind, UNode};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoolOpGroup {
    And,
    Or,
}

pub fn analyze_file_micro(
    file: &UFile,
    thresholds: &ThresholdConfig,
) -> (Vec<Finding>, Vec<FunctionMetrics>) {
    let mut findings = Vec::new();
    let mut fn_metrics = Vec::new();
    let mut seq = 0usize;

    for func in &file.functions {
        // 1. Cognitive Complexity (with Sonar / cccc logical-operator run folding) + McCabe Cyclomatic Complexity
        let mut cognitive_score = 0usize;
        let mut cyclomatic_score = 1usize; // McCabe base = 1
        let mut max_depth = 0usize;
        let mut deepest_line = func.span.start_line;
        compute_complexity(
            &func.node,
            0,
            false,
            None,
            &mut cognitive_score,
            &mut cyclomatic_score,
            &mut max_depth,
            &mut deepest_line,
            true,
        );

        // Option 2: For Ruby, use exact Cognitive & Cyclomatic Complexity computed by `cccc-rb` (Prism + cccc-core)
        let short_name = func.name.rsplit('.').next().unwrap_or(&func.name).to_string();
        if let Some(&(cc_cog, cc_cyc)) = file
            .cccc_metrics
            .get(&(func.span.start_line, func.name.clone()))
            .or_else(|| file.cccc_metrics.get(&(func.span.start_line, short_name)))
            .or_else(|| file.cccc_line_metrics.get(&func.span.start_line))
        {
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

        if max_depth >= thresholds.max_nesting {
            seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("max_nesting_depth".into(), json!(max_depth));
            metrics.insert("threshold".into(), json!(thresholds.max_nesting));
            let sev = if max_depth >= thresholds.max_nesting + 2 {
                Severity::Error
            } else {
                Severity::Warning
            };
            findings.push(Finding {
                id: format!("micro-{}-{}", file.rel_path, seq),
                rule_id: "deep-nesting".into(),
                layer: Layer::Micro,
                severity: sev,
                impact_score: sev.weight() + (max_depth - thresholds.max_nesting) as f64 * 1.5,
                message: format!(
                    "Function '{}' reaches control-flow nesting depth {} (threshold {}), increasing regressive eye-tracking jumps.",
                    func.name, max_depth, thresholds.max_nesting
                ),
                fix_hint: format!(
                    "Flatten '{}' using early-return guard clauses or extract the inner block at line {} into a cohesive helper in the same module.",
                    func.name, deepest_line
                ),
                location: Location {
                    file: file.rel_path.clone(),
                    start_line: deepest_line,
                    end_line: func.span.end_line.min(deepest_line + 4),
                    symbol: Some(func.name.clone()),
                },
                related_locations: Vec::new(),
                metrics,
                context: Vec::new(),
                in_diff: false,
            });
        }

        if cognitive_score >= thresholds.max_cognitive {
            seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("cognitive_complexity".into(), json!(cognitive_score));
            metrics.insert("cyclomatic_complexity".into(), json!(cyclomatic_score));
            metrics.insert("threshold".into(), json!(thresholds.max_cognitive));
            let sev = if cognitive_score >= thresholds.max_cognitive + 13 {
                Severity::Error
            } else {
                Severity::Warning
            };
            findings.push(Finding {
                id: format!("micro-{}-{}", file.rel_path, seq),
                rule_id: "cognitive-complexity".into(),
                layer: Layer::Micro,
                severity: sev,
                impact_score: sev.weight()
                    + ((cognitive_score - thresholds.max_cognitive) as f64 * 0.4).min(8.0),
                message: format!(
                    "Function '{}' has cognitive complexity {} (threshold {}, cyclomatic {}).",
                    func.name, cognitive_score, thresholds.max_cognitive, cyclomatic_score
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
            });
        }

        if cyclomatic_score >= thresholds.max_cyclomatic {
            seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("cyclomatic_complexity".into(), json!(cyclomatic_score));
            metrics.insert("cognitive_complexity".into(), json!(cognitive_score));
            metrics.insert("threshold".into(), json!(thresholds.max_cyclomatic));
            let sev = if cyclomatic_score >= thresholds.max_cyclomatic + 8 {
                Severity::Error
            } else {
                Severity::Warning
            };
            findings.push(Finding {
                id: format!("micro-{}-{}", file.rel_path, seq),
                rule_id: "cyclomatic-complexity".into(),
                layer: Layer::Micro,
                severity: sev,
                impact_score: sev.weight()
                    + ((cyclomatic_score - thresholds.max_cyclomatic) as f64 * 0.45).min(6.0),
                message: format!(
                    "Function '{}' has McCabe cyclomatic complexity {} (threshold {}).",
                    func.name, cyclomatic_score, thresholds.max_cyclomatic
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
            });
        }

        // 2. Atoms of Confusion inside the function
        detect_atoms_of_confusion(file, func, &func.node, false, &mut seq, &mut findings);

        // 3. Cryptic / overly generic identifiers in non-trivial functions
        if func.effective_lines >= 12 {
            detect_cryptic_identifiers(file, func, &mut seq, &mut findings);
        }
    }

    (findings, fn_metrics)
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
    deepest_line: &mut usize,
    is_root_func: bool,
) {
    if !is_root_func && node.kind == UKind::FunctionDecl {
        let next = nesting + 1;
        for c in &node.children {
            compute_complexity(c, next, false, None, cognitive, cyclomatic, max_depth, deepest_line, false);
        }
        return;
    }

    // Sonar / cccc rule: `else if` / `elif` / Ruby `elsif` counts as +1 hybrid continuation (no nesting bump)
    let is_else_if = node.kind == UKind::IfStmt
        && (parent_is_else || matches!(node.raw_kind.as_str(), "elif_clause" | "elsif"));

    // Cyclomatic decision points (McCabe): if/elsif/unless, loop, case arm (excluding default/else), rescue/catch, ternary, each bool op
    match node.kind {
        UKind::IfStmt | UKind::LoopStmt | UKind::CatchClause | UKind::TernaryExpr => {
            *cyclomatic += 1;
        }
        UKind::MatchArm if node.raw_kind != "switch_default" => {
            *cyclomatic += 1;
        }
        UKind::BinaryBoolExpr => {
            *cyclomatic += 1;
        }
        _ => {}
    }

    let is_postfix_modifier = matches!(
        node.raw_kind.as_str(),
        "if_modifier" | "unless_modifier" | "while_modifier" | "until_modifier"
    );

    let increments_nesting = !is_else_if
        && !is_postfix_modifier
        && matches!(
            node.kind,
            UKind::IfStmt | UKind::LoopStmt | UKind::MatchStmt | UKind::CatchClause | UKind::TernaryExpr
        );

    let mut current_bool_op = None;
    let next_nesting = if is_else_if {
        *cognitive += 1;
        nesting
    } else if is_postfix_modifier {
        // Postfix modifiers (`x = y unless cond`, `return if guard`) add flat cognitive cost without deepening block nesting
        *cognitive += 1 + nesting;
        nesting
    } else if increments_nesting {
        *cognitive += 1 + nesting;
        let d = nesting + 1;
        if d > *max_depth {
            *max_depth = d;
            *deepest_line = node.span.start_line;
        }
        d
    } else {
        if node.kind == UKind::ElseClause {
            let has_if_child = node.children.iter().any(|c| c.kind == UKind::IfStmt);
            if !has_if_child {
                *cognitive += 1;
            }
        } else if node.kind == UKind::BreakContinue {
            *cognitive += 1;
        } else if node.kind == UKind::BinaryBoolExpr {
            // cccc / Sonar logical-operator run folding:
            // `a && b && c` counts as +1 (same operator run), switching to `||` adds +1.
            let op_group = extract_bool_op_group(node);
            current_bool_op = op_group;
            if op_group != parent_bool_op {
                *cognitive += 1;
            }
        }
        nesting
    };

    let this_is_else = node.kind == UKind::ElseClause;
    for child in &node.children {
        let pass_bool = if node.kind == UKind::BinaryBoolExpr {
            current_bool_op
        } else {
            None
        };
        compute_complexity(
            child,
            next_nesting,
            this_is_else,
            pass_bool,
            cognitive,
            cyclomatic,
            max_depth,
            deepest_line,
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

fn detect_atoms_of_confusion(
    file: &UFile,
    func: &UFunction,
    node: &UNode,
    inside_ternary: bool,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if node.kind == UKind::FunctionDecl && node.span.start_byte != func.span.start_byte {
        return;
    }

    // Ruby-specific Atom of Confusion: low-precedence `and`/`or` mixed with assignment or `&&`/`||`
    if file.lang == SourceLang::Ruby && node.kind == UKind::BinaryBoolExpr {
        let uses_keyword_logic = node
            .children
            .iter()
            .any(|c| matches!(c.raw_kind.as_str(), "and" | "or"));
        if uses_keyword_logic {
            let has_assign_or_sym_logic = node
                .children
                .iter()
                .any(|c| contains_kind(c, UKind::AssignmentExpr) || contains_symbolic_logic(c));
            if has_assign_or_sym_logic {
                *seq += 1;
                let mut metrics = BTreeMap::new();
                metrics.insert("atom".into(), json!("ruby_precedence_logic"));
                findings.push(Finding {
                    id: format!("micro-{}-{}", file.rel_path, *seq),
                    rule_id: "ruby-precedence-logic".into(),
                    layer: Layer::Micro,
                    severity: Severity::Warning,
                    impact_score: Severity::Warning.weight() + 2.5,
                    message: format!(
                        "Ruby Atom of Confusion: low-precedence `and`/`or` mixed with assignment or `&&`/`||` in '{}' at line {}.",
                        func.name, node.span.start_line
                    ),
                    fix_hint: "Replace `and`/`or` with `&&`/`||` (or split into explicit `if` statements) to eliminate operator precedence traps.".into(),
                    location: Location {
                        file: file.rel_path.clone(),
                        start_line: node.span.start_line,
                        end_line: node.span.end_line,
                        symbol: Some(func.name.clone()),
                    },
                    related_locations: Vec::new(),
                    metrics,
                    context: Vec::new(),
                    in_diff: false,
                });
            }
        }
    }

    // Atom 1: Nested ternary / conditional expression
    if node.kind == UKind::TernaryExpr {
        if inside_ternary {
            *seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("atom".into(), json!("nested_ternary"));
            findings.push(Finding {
                id: format!("micro-{}-{}", file.rel_path, *seq),
                rule_id: "nested-ternary".into(),
                layer: Layer::Micro,
                severity: Severity::Warning,
                impact_score: Severity::Warning.weight() + 2.0,
                message: format!(
                    "Atom of Confusion: nested conditional/ternary expression in '{}' at line {}.",
                    func.name, node.span.start_line
                ),
                fix_hint: "Replace the nested ternary with an explicit if/else chain or a small named lookup helper.".into(),
                location: Location {
                    file: file.rel_path.clone(),
                    start_line: node.span.start_line,
                    end_line: node.span.end_line,
                    symbol: Some(func.name.clone()),
                },
                related_locations: Vec::new(),
                metrics,
                context: Vec::new(),
                in_diff: false,
            });
        }
        for c in &node.children {
            detect_atoms_of_confusion(file, func, c, true, seq, findings);
        }
        return;
    }

    // Atom 2: Assignment inside condition & Complex boolean condition & Omitted braces
    if matches!(node.kind, UKind::IfStmt | UKind::LoopStmt) {
        if let Some(cond) = node.children.iter().find(|c| c.field_name.as_deref() == Some("condition")) {
            let has_unparenthesized_assign = if file.lang == SourceLang::Ruby {
                // Follow RuboCop `Lint/AssignmentInCondition`: `if (x = expr)` is idiomatic Ruby;
                // only flag unparenthesized `if x = expr` (never assignments nested inside a block/closure).
                contains_unparenthesized_assignment(cond, false)
            } else {
                contains_kind_outside_closures(cond, UKind::AssignmentExpr)
            };
            if has_unparenthesized_assign {
                *seq += 1;
                let mut metrics = BTreeMap::new();
                metrics.insert("atom".into(), json!("assignment_in_condition"));
                findings.push(Finding {
                    id: format!("micro-{}-{}", file.rel_path, *seq),
                    rule_id: "assignment-in-condition".into(),
                    layer: Layer::Micro,
                    severity: Severity::Error,
                    impact_score: Severity::Error.weight() + 1.5,
                    message: format!(
                        "Atom of Confusion: assignment embedded inside condition in '{}' at line {}.",
                        func.name, cond.span.start_line
                    ),
                    fix_hint: "Hoist the assignment to a separate statement before the condition and test the variable explicitly.".into(),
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
                    severity: Severity::Warning,
                    impact_score: Severity::Warning.weight()
                        + if unparenthesized_mixed { 2.0 } else { 1.0 },
                    message: format!(
                        "Atom of Confusion: complex boolean condition in '{}' (&&:{}, ||:{}, negations:{}).",
                        func.name, and_count, or_count, neg_count
                    ),
                    fix_hint: "Extract each logical clause into a positively-named boolean variable or predicate method.".into(),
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

        // Atom 3: Omitted braces in JS/TS control-flow statements
        if matches!(file.lang, SourceLang::TypeScript | SourceLang::Tsx | SourceLang::JavaScript)
            && let Some(body) = node
                .children
                .iter()
                .find(|c| matches!(c.field_name.as_deref(), Some("consequence") | Some("body")))
                && body.kind != UKind::Block && body.kind != UKind::IfStmt {
                    *seq += 1;
                    let mut metrics = BTreeMap::new();
                    metrics.insert("atom".into(), json!("omitted_braces"));
                    findings.push(Finding {
                        id: format!("micro-{}-{}", file.rel_path, *seq),
                        rule_id: "omitted-braces".into(),
                        layer: Layer::Micro,
                        severity: Severity::Warning,
                        impact_score: Severity::Warning.weight(),
                        message: format!(
                            "Atom of Confusion: control-flow statement without braces '{{}}' in '{}' at line {}.",
                            func.name, node.span.start_line
                        ),
                        fix_hint: "Wrap the statement body in explicit curly braces `{ ... }`.".into(),
                        location: Location {
                            file: file.rel_path.clone(),
                            start_line: node.span.start_line,
                            end_line: body.span.end_line,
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
        detect_atoms_of_confusion(file, func, child, inside_ternary, seq, findings);
    }
}

fn contains_symbolic_logic(node: &UNode) -> bool {
    if matches!(node.raw_kind.as_str(), "&&" | "||") {
        return true;
    }
    node.children.iter().any(contains_symbolic_logic)
}

fn contains_kind(node: &UNode, target: UKind) -> bool {
    if node.kind == target {
        return true;
    }
    node.children.iter().any(|c| contains_kind(c, target))
}

fn contains_kind_outside_closures(node: &UNode, target: UKind) -> bool {
    if matches!(node.kind, UKind::Block | UKind::FunctionDecl) {
        return false;
    }
    if node.kind == target {
        return true;
    }
    node.children
        .iter()
        .any(|c| contains_kind_outside_closures(c, target))
}

fn contains_unparenthesized_assignment(node: &UNode, inside_parens: bool) -> bool {
    // Do not descend into Ruby blocks/lambdas or nested closures passed as arguments
    // inside a condition (e.g. `if check(item) { visited = true; ... }`).
    if matches!(node.kind, UKind::Block | UKind::FunctionDecl) {
        return false;
    }
    if node.kind == UKind::AssignmentExpr {
        return !inside_parens;
    }
    let next_parens = inside_parens
        || matches!(
            node.raw_kind.as_str(),
            "parenthesized_statements" | "parenthesized_expression"
        );
    node.children
        .iter()
        .any(|c| contains_unparenthesized_assignment(c, next_parens))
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

fn detect_cryptic_identifiers(file: &UFile, func: &UFunction, seq: &mut usize, findings: &mut Vec<Finding>) {
    let mut bad_names: Vec<(String, usize)> = Vec::new();
    let mut seen = HashSet::new();
    collect_bad_var_names(&func.node, func.span.start_byte, &mut bad_names, &mut seen);

    if bad_names.len() >= 2 {
        *seq += 1;
        let names: Vec<String> = bad_names.iter().map(|(n, _)| n.clone()).collect();
        let first_line = bad_names[0].1;
        let mut metrics = BTreeMap::new();
        metrics.insert("identifiers".into(), json!(names));
        metrics.insert("count".into(), json!(bad_names.len()));
        findings.push(Finding {
            id: format!("micro-{}-{}", file.rel_path, *seq),
            rule_id: "cryptic-identifier".into(),
            layer: Layer::Micro,
            severity: Severity::Info,
            impact_score: Severity::Info.weight() + (bad_names.len() as f64 * 0.5).min(3.0),
            message: format!(
                "Function '{}' uses {} cryptic/generic identifiers ({}), increasing reader working-memory load.",
                func.name,
                bad_names.len(),
                names.join(", ")
            ),
            fix_hint: format!(
                "Rename generic variables ({}) in '{}' to domain-specific names.",
                names.join(", "),
                func.name
            ),
            location: Location {
                file: file.rel_path.clone(),
                start_line: first_line,
                end_line: first_line,
                symbol: Some(func.name.clone()),
            },
            related_locations: Vec::new(),
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }
}

fn collect_bad_var_names(
    node: &UNode,
    root_start_byte: usize,
    out: &mut Vec<(String, usize)>,
    seen: &mut HashSet<String>,
) {
    if node.kind == UKind::FunctionDecl && node.span.start_byte != root_start_byte {
        return;
    }
    let candidate = match node.kind {
        UKind::VarDecl => node.text_snippet.as_deref(),
        UKind::AssignmentExpr => node
            .children
            .iter()
            .find(|c| c.field_name.as_deref() == Some("left") && c.kind == UKind::Identifier)
            .and_then(|c| c.text_snippet.as_deref()),
        _ => None,
    };

    if let Some(raw_name) = candidate {
        let name = raw_name.trim_start_matches("mut ").trim();
        if is_cryptic_name(name) && seen.insert(name.to_string()) {
            out.push((name.to_string(), node.span.start_line));
        }
    }

    for c in &node.children {
        collect_bad_var_names(c, root_start_byte, out, seen);
    }
}

fn is_cryptic_name(name: &str) -> bool {
    if name.is_empty() || name.contains([' ', '{', '[', '(', '.']) {
        return false;
    }
    if matches!(name, "i" | "j" | "k" | "n" | "x" | "y" | "z" | "e" | "err" | "id" | "ok" | "_") {
        return false;
    }
    if name.len() == 1 {
        return true;
    }
    matches!(
        name,
        "tmp"
            | "temp"
            | "tmp1"
            | "tmp2"
            | "val"
            | "val1"
            | "val2"
            | "obj"
            | "obj1"
            | "obj2"
            | "res"
            | "res1"
            | "res2"
            | "data1"
            | "data2"
            | "foo"
            | "bar"
            | "baz"
            | "x1"
            | "x2"
            | "a1"
            | "a2"
    )
}
