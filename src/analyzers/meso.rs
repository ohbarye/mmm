use crate::config::ThresholdConfig;
use crate::model::{Finding, Layer, Location, Severity};
use crate::uast::{UFile, UKind, UNode};
use serde_json::json;
use std::collections::BTreeMap;

pub fn analyze_file_meso(file: &UFile, thresholds: &ThresholdConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 0usize;

    for func in &file.functions {
        // 1. Long Method (arXiv:2605.02741 single-file LLM signature)
        if func.effective_lines >= thresholds.long_method_lines {
            seq += 1;
            let sev = if func.effective_lines >= thresholds.long_method_lines + 40 {
                Severity::Error
            } else {
                Severity::Warning
            };
            let mut metrics = BTreeMap::new();
            metrics.insert("effective_lines".into(), json!(func.effective_lines));
            metrics.insert("threshold".into(), json!(thresholds.long_method_lines));
            findings.push(Finding {
                id: format!("meso-{}-{}", file.rel_path, seq),
                rule_id: "long-method".into(),
                layer: Layer::Meso,
                severity: sev,
                impact_score: sev.weight()
                    + ((func.effective_lines - thresholds.long_method_lines) as f64 * 0.12).min(8.0),
                message: format!(
                    "Long Method: '{}' spans {} effective lines (threshold {}).",
                    func.name, func.effective_lines, thresholds.long_method_lines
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
            });
        }

        // 2. Too Many Branches (arXiv:2605.02741 multi-file AI degradation)
        let branches = count_branches(&func.node, func.span.start_byte);
        if branches >= thresholds.too_many_branches {
            seq += 1;
            let sev = if branches >= thresholds.too_many_branches + 6 {
                Severity::Error
            } else {
                Severity::Warning
            };
            let mut metrics = BTreeMap::new();
            metrics.insert("branch_count".into(), json!(branches));
            metrics.insert("threshold".into(), json!(thresholds.too_many_branches));
            findings.push(Finding {
                id: format!("meso-{}-{}", file.rel_path, seq),
                rule_id: "too-many-branches".into(),
                layer: Layer::Meso,
                severity: sev,
                impact_score: sev.weight()
                    + ((branches - thresholds.too_many_branches) as f64 * 0.8).min(7.0),
                message: format!(
                    "Too Many Branches: '{}' contains {} branching paths (threshold {}).",
                    func.name, branches, thresholds.too_many_branches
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
            });
        }

        // 3. AI Slop Stubs (todo!(), unimplemented!(), NotImplementedError, throw/raise not implemented)
        detect_ast_stubs(
            file,
            &func.name,
            &func.node,
            func.span.start_byte,
            &mut seq,
            &mut findings,
        );
    }

    // 4. AI Deferral Comments (AntiSlop style, MECE with standard linters)
    for comment in &file.comments {
        let lower = comment.text.to_ascii_lowercase();
        let matched_pattern = [
            "todo: implement",
            "todo implement",
            "for now",
            "placeholder implementation",
            "stub implementation",
            "fixme: temporary",
            "not yet implemented",
        ]
        .iter()
        .find(|p| lower.contains(**p));

        if let Some(pat) = matched_pattern {
            seq += 1;
            let mut metrics = BTreeMap::new();
            metrics.insert("pattern".into(), json!(pat));
            findings.push(Finding {
                id: format!("meso-{}-{}", file.rel_path, seq),
                rule_id: "ai-slop-stub".into(),
                layer: Layer::Meso,
                severity: Severity::Warning,
                impact_score: Severity::Warning.weight() + 2.0,
                message: format!(
                    "AI deferral comment detected ('{}') at line {}.",
                    pat, comment.line
                ),
                fix_hint: "Replace the deferred placeholder with a complete implementation or remove dead scaffolding.".into(),
                location: Location {
                    file: file.rel_path.clone(),
                    start_line: comment.line,
                    end_line: comment.line,
                    symbol: None,
                },
                related_locations: Vec::new(),
                metrics,
                context: Vec::new(),
                in_diff: false,
            });
        }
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

fn detect_ast_stubs(
    file: &UFile,
    func_name: &str,
    node: &UNode,
    root_start_byte: usize,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if node.kind == UKind::FunctionDecl && node.span.start_byte != root_start_byte {
        return;
    }

    if node.kind == UKind::CallExpr {
        if let Some(target) = &node.text_snippet {
            let t = target.trim();
            if matches!(t, "todo" | "unimplemented" | "NotImplementedError") {
                push_stub(file, func_name, node, t, seq, findings);
                return;
            }
            // Ruby `raise NotImplementedError` / `fail "not implemented"`
            if matches!(t, "raise" | "fail") {
                let slice = &file.source[node.span.start_byte..node.span.end_byte.min(file.source.len())];
                let lower = slice.to_ascii_lowercase();
                if lower.contains("notimplementederror")
                    || lower.contains("not implemented")
                    || lower.contains("todo")
                {
                    // In Ruby (which has no `abstract def`), a bare `raise NotImplementedError`
                    // inside a `base.rb` / `*_base.rb` / `abstract*.rb` template base class is idiomatic OOP, not AI slop.
                    let is_ruby_abstract_base = is_abstract_base_file(&file.rel_path)
                        && lower.contains("notimplementederror")
                        && !lower.contains("todo");
                    if !is_ruby_abstract_base {
                        push_stub(file, func_name, node, "ruby_raise_not_implemented", seq, findings);
                    }
                    return;
                }
            }
        }
    }

    if node.raw_kind == "throw_statement" || node.raw_kind == "raise_statement" {
        let slice = &file.source[node.span.start_byte..node.span.end_byte.min(file.source.len())];
        let lower = slice.to_ascii_lowercase();
        if lower.contains("not implemented")
            || lower.contains("notimplementederror")
            || lower.contains("todo")
        {
            push_stub(file, func_name, node, "throw_not_implemented", seq, findings);
            return;
        }
    }

    for child in &node.children {
        detect_ast_stubs(file, func_name, child, root_start_byte, seq, findings);
    }
}

fn is_abstract_base_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let fname = std::path::Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    fname == "base.rb"
        || fname.ends_with("_base.rb")
        || fname.starts_with("base_")
        || fname.contains("abstract")
        || lower.contains("/base/")
}

fn push_stub(
    file: &UFile,
    func_name: &str,
    node: &UNode,
    stub_kind: &str,
    seq: &mut usize,
    findings: &mut Vec<Finding>,
) {
    *seq += 1;
    let mut metrics = BTreeMap::new();
    metrics.insert("stub_kind".into(), json!(stub_kind));
    findings.push(Finding {
        id: format!("meso-{}-{}", file.rel_path, *seq),
        rule_id: "ai-slop-stub".into(),
        layer: Layer::Meso,
        severity: Severity::Error,
        impact_score: Severity::Error.weight() + 2.0,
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
