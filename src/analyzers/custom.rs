use crate::config::CustomRuleConfig;
use crate::model::{Finding, Location};
use crate::uast::{SourceLang, UFile, UNode};
use serde_json::json;
use std::collections::BTreeMap;

/// Evaluates declarative custom AST structural rules from `mmm.toml` (`[[custom_rules]]`),
/// supporting ast-grep-style relational matchers (`inside`, `has`, `pattern`).
pub fn analyze_file_custom_rules(file: &UFile, custom_rules: &[CustomRuleConfig]) -> Vec<Finding> {
    if custom_rules.is_empty() {
        return Vec::new();
    }

    let applicable: Vec<&CustomRuleConfig> = custom_rules
        .iter()
        .filter(|r| {
            r.languages.is_empty()
                || r.languages
                    .iter()
                    .filter_map(|l| SourceLang::from_name_or_alias(l))
                    .any(|lang| lang == file.lang)
        })
        .collect();

    if applicable.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut ancestors: Vec<&UNode> = Vec::new();
    let mut seq = 0usize;
    walk(file, &file.root, &applicable, &mut ancestors, &mut seq, &mut findings);
    findings
}

fn walk<'a>(
    file: &'a UFile,
    node: &'a UNode,
    rules: &[&CustomRuleConfig],
    ancestors: &mut Vec<&'a UNode>,
    seq: &mut usize,
    out: &mut Vec<Finding>,
) {
    for rule in rules {
        if !matches_kind(node, &rule.node_kind) {
            continue;
        }
        if let Some(inside_kind) = &rule.inside {
            if !ancestors.iter().any(|a| matches_kind(a, inside_kind)) {
                continue;
            }
        }
        if let Some(has_kind) = &rule.has {
            if !has_descendant(node, has_kind) {
                continue;
            }
        }
        if let Some(pat) = &rule.pattern {
            let slice = &file.source[node.span.start_byte..node.span.end_byte.min(file.source.len())];
            if !slice.contains(pat.as_str()) {
                continue;
            }
        }

        *seq += 1;
        let enclosing_symbol = ancestors
            .iter()
            .rev()
            .find(|a| matches!(a.kind, crate::uast::UKind::FunctionDecl))
            .and_then(|a| a.text_snippet.clone());

        let mut metrics = BTreeMap::new();
        metrics.insert("custom_rule".into(), json!(true));
        metrics.insert("matched_node_kind".into(), json!(node.raw_kind));

        out.push(Finding {
            id: format!("custom-{}-{}-{}", rule.id, file.rel_path, *seq),
            rule_id: rule.id.clone(),
            layer: rule.layer,
            severity: rule.severity,
            impact_score: rule.severity.weight() + 1.0,
            message: rule.message.clone(),
            fix_hint: rule.fix_hint.clone(),
            location: Location {
                file: file.rel_path.clone(),
                start_line: node.span.start_line,
                end_line: node.span.end_line,
                symbol: enclosing_symbol,
            },
            related_locations: Vec::new(),
            metrics,
            context: Vec::new(),
            in_diff: false,
        });
    }

    ancestors.push(node);
    for child in &node.children {
        walk(file, child, rules, ancestors, seq, out);
    }
    ancestors.pop();
}

fn matches_kind(node: &UNode, expected: &str) -> bool {
    if node.raw_kind == expected {
        return true;
    }
    format!("{:?}", node.kind).eq_ignore_ascii_case(expected)
}

fn has_descendant(node: &UNode, expected: &str) -> bool {
    node.children
        .iter()
        .any(|c| matches_kind(c, expected) || has_descendant(c, expected))
}
