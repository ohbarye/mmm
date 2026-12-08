use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceLang {
    Ruby,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Rust,
}

impl SourceLang {
    pub const ALL: &'static [SourceLang] = &[
        SourceLang::Ruby,
        SourceLang::TypeScript,
        SourceLang::Tsx,
        SourceLang::JavaScript,
        SourceLang::Python,
        SourceLang::Rust,
    ];

    pub fn from_path(path: &Path) -> Option<Self> {
        if let Some(fname) = path.file_name().and_then(|s| s.to_str())
            && matches!(fname, "Rakefile" | "Gemfile") {
                return Some(Self::Ruby);
            }
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rb" | "rake" | "gemspec" => Some(Self::Ruby),
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "py" | "pyi" => Some(Self::Python),
            "rs" => Some(Self::Rust),
            _ => None,
        }
    }

    /// Parse canonical name or alias (modeled after `moznion/cccc`'s `--lang` registry).
    pub fn from_name_or_alias(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ruby" | "rb" => Some(Self::Ruby),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "javascript" | "js" | "es" => Some(Self::JavaScript),
            "python" | "py" => Some(Self::Python),
            "rust" | "rs" => Some(Self::Rust),
            _ => None,
        }
    }

    pub fn ts_language(&self) -> Option<Language> {
        match self {
            Self::Ruby => None, // Parsed via official Ruby Prism + cccc-rb
            Self::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
            Self::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
            Self::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
            Self::Python => Some(tree_sitter_python::LANGUAGE.into()),
            Self::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Ruby => "ruby",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Rust => "rust",
        }
    }

    pub fn aliases(&self) -> &'static [&'static str] {
        match self {
            Self::Ruby => &["ruby", "rb"],
            Self::TypeScript => &["typescript", "ts"],
            Self::Tsx => &["tsx"],
            Self::JavaScript => &["javascript", "js", "es"],
            Self::Python => &["python", "py"],
            Self::Rust => &["rust", "rs"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UKind {
    Program,
    FunctionDecl,
    ClassDecl,
    IfStmt,
    ElseClause,
    MatchStmt,
    MatchArm,
    LoopStmt,
    TryStmt,
    CatchClause,
    ReturnStmt,
    BreakContinue,
    TernaryExpr,
    BinaryBoolExpr,
    AssignmentExpr,
    VarDecl,
    CallExpr,
    Block,
    Identifier,
    Literal,
    ImportDecl,
    Comment,
    Other,
}

#[derive(Debug, Clone)]
pub struct Span {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize, // 1-indexed
    pub end_line: usize,   // 1-indexed
}

#[derive(Debug, Clone)]
pub struct UNode {
    pub kind: UKind,
    pub raw_kind: String,
    pub span: Span,
    pub text_snippet: Option<String>,
    pub field_name: Option<String>,
    pub children: Vec<UNode>,
}

#[derive(Debug, Clone)]
pub struct UFunction {
    pub name: String,
    pub span: Span,
    pub effective_lines: usize,
    pub ast_node_count: usize,
    pub has_control_flow: bool,
    pub is_declarative_data: bool,
    pub normalized_hash: u64,
    pub body_fingerprint_tokens: Vec<String>,
    pub node: UNode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UImport {
    pub raw_specifier: String,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct UComment {
    pub text: String,
    pub line: usize,
}

/// Inline suppression directive parsed from comments (inspired by `ast-grep-ignore`).
/// Examples:
///   `# mmm-ignore` (suppresses all rules on same line or next line)
///   `# mmm-ignore: nested-ternary, cryptic-identifier`
///   `// mmm-ignore-next-line: cognitive-complexity`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suppression {
    pub line: usize,
    pub next_line_only: bool,
    /// Empty means suppress all rules
    pub rules: Vec<String>,
}

impl Suppression {
    pub fn matches(&self, target_line: usize, rule_id: &str) -> bool {
        let line_hit = if self.next_line_only {
            target_line == self.line + 1
        } else {
            target_line == self.line || target_line == self.line + 1
        };
        if !line_hit {
            return false;
        }
        self.rules.is_empty() || self.rules.iter().any(|r| r == rule_id || r == "*")
    }
}

#[derive(Debug, Clone)]
pub struct UFile {
    pub rel_path: String,
    pub abs_path: String,
    pub lang: SourceLang,
    pub source: String,
    pub line_count: usize,
    pub has_syntax_error: bool,
    pub error_lines: Vec<usize>,
    pub root: UNode,
    pub functions: Vec<UFunction>,
    pub imports: Vec<UImport>,
    pub comments: Vec<UComment>,
    pub suppressions: Vec<Suppression>,
    /// Exact (cognitive, cyclomatic) metrics supplied by `cccc-rb` / `cccc-core` (keyed by (start_line, name))
    pub cccc_metrics: HashMap<(usize, String), (usize, usize)>,
    /// Line-level fallback map from `cccc-rb` for singleton/renamed method lookups
    pub cccc_line_metrics: HashMap<usize, (usize, usize)>,
    /// Canonical type/module paths defined in this file (e.g. Zeitwerk paths for Ruby).
    pub defined_types: Vec<String>,
    /// Raw superclass names inherited by classes in this file (e.g. `ApplicationRecord`, `BaseRule`).
    pub superclasses: Vec<String>,
    /// Import specifiers arising from class inheritance (`class Sub < Super`).
    pub superclass_imports: Vec<String>,
    /// Import specifiers arising from mixin inclusion (`include` / `extend` / `prepend`).
    pub mixin_imports: Vec<String>,
    /// True when the file defines one or more modules and no classes (e.g. Ruby concerns/mixins).
    pub is_module_only: bool,
}

pub fn parse_file(rel_path: String, abs_path: String, lang: SourceLang, source: String) -> Result<UFile, String> {
    if lang == SourceLang::Ruby {
        return crate::ruby_prism_adapter::parse_ruby_with_prism_and_cccc(rel_path, abs_path, source);
    }

    let ts_lang = lang
        .ts_language()
        .ok_or_else(|| format!("no tree-sitter grammar for {}", lang.name()))?;
    let mut parser = Parser::new();
    parser
        .set_language(&ts_lang)
        .map_err(|e| format!("failed to set tree-sitter language: {e}"))?;

    let tree = parser
        .parse(&source, None)
        .ok_or_else(|| format!("tree-sitter returned no tree for {rel_path}"))?;

    let root_ts = tree.root_node();
    let src_bytes = source.as_bytes();
    let mut error_lines = Vec::new();
    if root_ts.has_error() {
        collect_error_lines(root_ts, lang, src_bytes, &mut error_lines);
        error_lines.sort_unstable();
        error_lines.dedup();
    }
    let has_syntax_error = !error_lines.is_empty();

    let mut imports = Vec::new();
    let mut comments = Vec::new();
    let root = map_node(root_ts, lang, src_bytes, None, &mut imports, &mut comments);

    let suppressions = parse_suppressions(&comments);

    let mut functions = Vec::new();
    extract_functions_from_root(&root, &source, &mut functions);

    let line_count = source.lines().count().max(1);

    Ok(UFile {
        rel_path,
        abs_path,
        lang,
        source,
        line_count,
        has_syntax_error,
        error_lines,
        root,
        functions,
        imports,
        comments,
        suppressions,
        cccc_metrics: HashMap::new(),
        cccc_line_metrics: HashMap::new(),
        defined_types: Vec::new(),
        superclasses: Vec::new(),
        superclass_imports: Vec::new(),
        mixin_imports: Vec::new(),
        is_module_only: false,
    })
}

pub fn parse_suppressions(comments: &[UComment]) -> Vec<Suppression> {
    let mut out = Vec::new();
    for c in comments {
        let lower = c.text.to_ascii_lowercase();
        let (marker, next_only) = if let Some(idx) = lower.find("mmm-ignore-next-line") {
            (Some(idx + "mmm-ignore-next-line".len()), true)
        } else if let Some(idx) = lower.find("mmm-ignore") {
            (Some(idx + "mmm-ignore".len()), false)
        } else {
            (None, false)
        };

        if let Some(after_idx) = marker {
            let rest = c.text[after_idx..].trim();
            let rules = if let Some(list) = rest.strip_prefix(':') {
                // Stop at `--` reason delimiter if present (e.g. `# mmm-ignore: nested-ternary -- intentional`)
                let before_reason = list.split("--").next().unwrap_or(list);
                before_reason
                    .split([',', ' '])
                    .map(|s| s.trim().trim_end_matches("*/").trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            } else {
                Vec::new()
            };
            out.push(Suppression {
                line: c.line,
                next_line_only: next_only,
                rules,
            });
        }
    }
    out
}

fn collect_error_lines(node: Node, lang: SourceLang, src: &[u8], out: &mut Vec<usize>) {
    if node.is_error() || node.is_missing() {
        // Known tree-sitter-ruby 0.23 limitation: valid Ruby 3.1+ multiline anonymous block forwarding (`&`)
        // on its own line inside argument_list (e.g. `foo(\n  a: 1,\n  &\n)`) produces a spurious ERROR("&").
        if lang == SourceLang::Ruby && node.is_error()
            && let Ok(txt) = node.utf8_text(src) {
                let t = txt.trim().trim_matches(',');
                if t == "&" {
                    return;
                }
            }
        out.push(node.start_position().row + 1);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() || child.is_error() || child.is_missing() {
            collect_error_lines(child, lang, src, out);
        }
    }
}

fn map_node(
    node: Node,
    lang: SourceLang,
    src: &[u8],
    field_name: Option<String>,
    imports: &mut Vec<UImport>,
    comments: &mut Vec<UComment>,
) -> UNode {
    let raw_kind = node.kind().to_string();
    let span = Span {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row + 1,
        end_line: node.end_position().row + 1,
    };

    let kind = classify_kind(lang, &raw_kind, node, src);

    if kind == UKind::Comment
        && let Ok(text) = node.utf8_text(src) {
            comments.push(UComment {
                text: text.to_string(),
                line: span.start_line,
            });
        }

    if kind == UKind::ImportDecl {
        extract_import_specifiers(lang, node, src, span.start_line, imports);
    } else if lang == SourceLang::Ruby && kind == UKind::CallExpr {
        extract_ruby_call_imports(node, src, span.start_line, imports);
    }

    let text_snippet = match kind {
        UKind::Identifier | UKind::Literal | UKind::BinaryBoolExpr => node
            .utf8_text(src)
            .ok()
            .map(|s| s.chars().take(64).collect::<String>()),
        UKind::FunctionDecl => extract_function_name(lang, node, src),
        UKind::CallExpr => extract_call_target(lang, node, src),
        UKind::VarDecl => extract_var_name(lang, node, src),
        UKind::AssignmentExpr => node
            .utf8_text(src)
            .ok()
            .map(|s| s.chars().take(64).collect::<String>()),
        _ if matches!(raw_kind.as_str(), "constant" | "scope_resolution") => node
            .utf8_text(src)
            .ok()
            .map(|s| s.chars().take(64).collect::<String>()),
        _ => None,
    };

    let mut children = Vec::new();
    let child_count = node.child_count();
    for i in 0..child_count {
        if let Some(child) = node.child(i) {
            if !child.is_named() {
                if let Ok(tok) = child.utf8_text(src)
                    && matches!(
                        tok,
                        "&&" | "||" | "and" | "or" | "!" | "not" | "==" | "!=" | "===" | "!=="
                    ) {
                        children.push(UNode {
                            kind: UKind::Other,
                            raw_kind: tok.to_string(),
                            span: Span {
                                start_byte: child.start_byte(),
                                end_byte: child.end_byte(),
                                start_line: child.start_position().row + 1,
                                end_line: child.end_position().row + 1,
                            },
                            text_snippet: Some(tok.to_string()),
                            field_name: node.field_name_for_child(i as u32).map(str::to_string),
                            children: Vec::new(),
                        });
                    }
                continue;
            }
            let child_field = node.field_name_for_child(i as u32).map(str::to_string);
            children.push(map_node(child, lang, src, child_field, imports, comments));
        }
    }

    UNode {
        kind,
        raw_kind,
        span,
        text_snippet,
        field_name,
        children,
    }
}

fn classify_kind(lang: SourceLang, raw: &str, node: Node, src: &[u8]) -> UKind {
    match raw {
        "program" | "module" | "source_file" => {
            if lang == SourceLang::Ruby && raw == "module" {
                UKind::ClassDecl
            } else {
                UKind::Program
            }
        }
        "function_declaration"
        | "function_definition"
        | "function_item"
        | "method_definition"
        | "method"
        | "singleton_method"
        | "arrow_function"
        | "function_expression"
        | "closure_expression" => UKind::FunctionDecl,
        "class_declaration" | "class_definition" | "class" | "struct_item" | "impl_item" => {
            UKind::ClassDecl
        }
        "if_statement"
        | "if_expression"
        | "elif_clause"
        | "if"
        | "elsif"
        | "unless"
        | "if_modifier"
        | "unless_modifier" => UKind::IfStmt,
        "else_clause" | "else" => UKind::ElseClause,
        "switch_statement" | "match_statement" | "match_expression" | "case" | "case_match" => {
            UKind::MatchStmt
        }
        "switch_case" | "switch_default" | "case_clause" | "match_arm" | "when" | "in_clause" => {
            UKind::MatchArm
        }
        "for_statement"
        | "for_in_statement"
        | "for_expression"
        | "while_statement"
        | "while_expression"
        | "do_statement"
        | "loop_expression"
        | "while"
        | "while_modifier"
        | "until"
        | "until_modifier"
        | "for" => UKind::LoopStmt,
        "try_statement" | "begin" => UKind::TryStmt,
        "catch_clause" | "except_clause" | "rescue" | "rescue_modifier" => UKind::CatchClause,
        "return_statement" | "return_expression" | "return" => UKind::ReturnStmt,
        "break_statement"
        | "continue_statement"
        | "break_expression"
        | "continue_expression"
        | "break"
        | "next"
        | "redo" => UKind::BreakContinue,
        "ternary_expression" | "conditional_expression" | "conditional" => UKind::TernaryExpr,
        "boolean_operator" => UKind::BinaryBoolExpr,
        "binary_expression" | "binary" => {
            if let Some(op) = node.child_by_field_name("operator")
                && let Ok(t) = op.utf8_text(src)
                    && matches!(t, "&&" | "||" | "and" | "or") {
                        return UKind::BinaryBoolExpr;
                    }
            UKind::Other
        }
        "assignment_expression"
        | "augmented_assignment_expression"
        | "assignment"
        | "augmented_assignment"
        | "operator_assignment" => UKind::AssignmentExpr,
        "variable_declarator" | "let_declaration" => UKind::VarDecl,
        "call_expression" | "call" | "macro_invocation" => UKind::CallExpr,
        "statement_block" | "block" | "body_statement" | "do_block" => UKind::Block,
        "identifier" | "property_identifier" | "shorthand_property_identifier_pattern" => {
            UKind::Identifier
        }
        "string"
        | "string_literal"
        | "number"
        | "integer"
        | "float"
        | "true"
        | "false"
        | "boolean_literal"
        | "simple_symbol" => UKind::Literal,
        "import_statement" | "import_from_statement" | "use_declaration" | "mod_item" => {
            UKind::ImportDecl
        }
        "comment" | "line_comment" | "block_comment" => UKind::Comment,
        _ => UKind::Other,
    }
}

fn extract_function_name(lang: SourceLang, node: Node, src: &[u8]) -> Option<String> {
    if lang == SourceLang::Ruby && node.kind() == "singleton_method" {
        let obj = node
            .child_by_field_name("object")
            .and_then(|n| n.utf8_text(src).ok())
            .unwrap_or("self");
        let name = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(src).ok())
            .unwrap_or("method");
        return Some(format!("{obj}.{name}"));
    }

    if let Some(name_node) = node.child_by_field_name("name")
        && let Ok(text) = name_node.utf8_text(src) {
            return Some(text.to_string());
        }

    if matches!(lang, SourceLang::TypeScript | SourceLang::Tsx | SourceLang::JavaScript)
        && let Some(parent) = node.parent()
            && matches!(parent.kind(), "variable_declarator" | "pair" | "assignment_expression")
                && let Some(name_node) = parent
                    .child_by_field_name("name")
                    .or_else(|| parent.child_by_field_name("key"))
                    .or_else(|| parent.child_by_field_name("left"))
                    && let Ok(text) = name_node.utf8_text(src) {
                        return Some(text.to_string());
                    }
    Some(format!("<anonymous@{}>", node.start_position().row + 1))
}

fn extract_var_name(_lang: SourceLang, node: Node, src: &[u8]) -> Option<String> {
    node.child_by_field_name("name")
        .or_else(|| node.child_by_field_name("pattern"))
        .and_then(|n| n.utf8_text(src).ok())
        .map(|s| s.to_string())
}

fn extract_call_target(lang: SourceLang, node: Node, src: &[u8]) -> Option<String> {
    if lang == SourceLang::Ruby {
        return node
            .child_by_field_name("method")
            .and_then(|n| n.utf8_text(src).ok())
            .map(|s| s.to_string());
    }
    node.child_by_field_name("function")
        .or_else(|| node.child_by_field_name("macro"))
        .and_then(|n| n.utf8_text(src).ok())
        .map(|s| s.to_string())
}

fn extract_ruby_call_imports(node: Node, src: &[u8], line: usize, out: &mut Vec<UImport>) {
    let Some(method_node) = node.child_by_field_name("method") else {
        return;
    };
    let Ok(method_name) = method_node.utf8_text(src) else {
        return;
    };

    if matches!(method_name, "require_relative" | "require") {
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if let Ok(raw) = child.utf8_text(src) {
                    let trimmed = raw.trim_matches(|c| c == '\'' || c == '"').trim();
                    if !trimmed.is_empty() {
                        let spec = if method_name == "require_relative" && !trimmed.starts_with('.') {
                            format!("./{trimmed}")
                        } else {
                            trimmed.to_string()
                        };
                        out.push(UImport {
                            raw_specifier: spec,
                            line,
                        });
                    }
                }
            }
        }
    } else if matches!(method_name, "include" | "extend" | "prepend") {
        // Rails/Zeitwerk convention: `include Billing::TaxHelper` -> `billing/tax_helper`
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if matches!(child.kind(), "constant" | "scope_resolution")
                    && let Ok(raw) = child.utf8_text(src) {
                        let snake = ruby_const_to_path(raw.trim());
                        if !snake.is_empty() {
                            out.push(UImport {
                                raw_specifier: snake,
                                line,
                            });
                        }
                    }
            }
        }
    }
}

fn ruby_const_to_path(const_name: &str) -> String {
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
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower) {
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

fn extract_import_specifiers(lang: SourceLang, node: Node, src: &[u8], line: usize, out: &mut Vec<UImport>) {
    match lang {
        SourceLang::Ruby => {}
        SourceLang::TypeScript | SourceLang::Tsx | SourceLang::JavaScript => {
            if let Some(source_node) = node.child_by_field_name("source")
                && let Ok(raw) = source_node.utf8_text(src) {
                    let trimmed = raw.trim_matches(|c| c == '\'' || c == '"' || c == '`');
                    if !trimmed.is_empty() {
                        out.push(UImport {
                            raw_specifier: trimmed.to_string(),
                            line,
                        });
                    }
                }
        }
        SourceLang::Python => {
            if let Some(module_node) = node.child_by_field_name("module_name") {
                if let Ok(raw) = module_node.utf8_text(src) {
                    out.push(UImport {
                        raw_specifier: raw.trim().to_string(),
                        line,
                    });
                }
            } else if node.kind() == "import_statement" {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if let Ok(raw) = child.utf8_text(src) {
                        let first = raw.split_whitespace().next().unwrap_or("").trim();
                        if !first.is_empty() {
                            out.push(UImport {
                                raw_specifier: first.to_string(),
                                line,
                            });
                        }
                    }
                }
            }
        }
        SourceLang::Rust => {
            if let Ok(raw) = node.utf8_text(src) {
                let cleaned = raw
                    .trim_start_matches("pub ")
                    .trim_start_matches("use ")
                    .trim_start_matches("mod ")
                    .trim_end_matches(';')
                    .trim();
                if !cleaned.is_empty() {
                    out.push(UImport {
                        raw_specifier: cleaned.to_string(),
                        line,
                    });
                }
            }
        }
    }
}

pub fn extract_functions_from_root(node: &UNode, source: &str, out: &mut Vec<UFunction>) {
    if node.kind == UKind::FunctionDecl {
        let name = node
            .text_snippet
            .clone()
            .unwrap_or_else(|| format!("<anonymous@{}>", node.span.start_line));
        let effective_lines = count_effective_lines(source, node.span.start_line, node.span.end_line);
        let ast_node_count = count_nodes(node);

        // Alpha-renamed structural fingerprint of the function body (ignoring function name & local variable names)
        let mut tokens = Vec::new();
        let mut alpha_map = HashMap::new();
        let mut next_id = 0usize;
        let body = node
            .children
            .iter()
            .find(|c| c.field_name.as_deref() == Some("body") || c.kind == UKind::Block)
            .unwrap_or(node);
        collect_normalized_tokens(body, &mut alpha_map, &mut next_id, &mut tokens);

        let mut hasher = DefaultHasher::new();
        tokens.hash(&mut hasher);
        let normalized_hash = hasher.finish();
        let has_control_flow = node_has_control_flow(body);
        let is_declarative_data = !has_control_flow && is_declarative_data_body(body, &node.span);

        out.push(UFunction {
            name,
            span: node.span.clone(),
            effective_lines,
            ast_node_count,
            has_control_flow,
            is_declarative_data,
            normalized_hash,
            body_fingerprint_tokens: tokens,
            node: node.clone(),
        });
    }
    for child in &node.children {
        extract_functions_from_root(child, source, out);
    }
}

fn is_declarative_data_body(body: &UNode, func_span: &Span) -> bool {
    let total_lines = func_span.end_line.saturating_sub(func_span.start_line) + 1;
    if total_lines < 10 {
        return false;
    }

    // 1. Single-statement body returning a data literal or declarative schema (e.g. Hash map, Array, heredoc, params.permit)
    if let Some(stmt_count) = body
        .text_snippet
        .as_deref()
        .and_then(|s| s.strip_prefix("stmts:"))
        .and_then(|n| n.parse::<usize>().ok())
    {
        if stmt_count <= 1 {
            return true;
        }
    } else if body.kind == UKind::Block && body.children.len() <= 1 {
        return true;
    }

    // 2. A single data literal (Hash/Array/Object/String/Heredoc) accounts for >= 70% of the function's lines
    let max_lit_span = max_data_literal_line_span(body);
    max_lit_span * 10 >= total_lines * 7
}

fn max_data_literal_line_span(node: &UNode) -> usize {
    let is_data_literal = matches!(
        node.raw_kind.as_str(),
        "hash_literal"
            | "array_literal"
            | "heredoc_string"
            | "string"
            | "template_string"
            | "object"
            | "array"
            | "dictionary"
            | "list"
    );
    let self_span = if is_data_literal {
        node.span.end_line.saturating_sub(node.span.start_line) + 1
    } else {
        0
    };
    let child_max = node
        .children
        .iter()
        .map(max_data_literal_line_span)
        .max()
        .unwrap_or(0);
    self_span.max(child_max)
}

fn node_has_control_flow(node: &UNode) -> bool {
    if matches!(
        node.kind,
        UKind::IfStmt | UKind::MatchStmt | UKind::LoopStmt | UKind::CatchClause | UKind::TernaryExpr
    ) {
        return true;
    }
    node.children.iter().any(node_has_control_flow)
}

fn count_effective_lines(source: &str, start_line: usize, end_line: usize) -> usize {
    source
        .lines()
        .enumerate()
        .skip(start_line.saturating_sub(1))
        .take(end_line.saturating_sub(start_line) + 1)
        .filter(|(_, line)| {
            let t = line.trim();
            !t.is_empty()
                && !t.starts_with("//")
                && !t.starts_with('#')
                && !t.starts_with("/*")
                && !t.starts_with('*')
        })
        .count()
}

pub fn count_nodes(node: &UNode) -> usize {
    1 + node.children.iter().map(count_nodes).sum::<usize>()
}

fn collect_normalized_tokens(
    node: &UNode,
    alpha_map: &mut HashMap<String, usize>,
    next_id: &mut usize,
    out: &mut Vec<String>,
) {
    if node.kind == UKind::Comment {
        return;
    }
    match node.kind {
        UKind::CallExpr => {
            // Preserve domain method/function call names so unrelated Rails actions (e.g. `FooForm.new` vs `BarForm.new`)
            // do not falsely collide, while keeping local variable α-renaming intact.
            if let Some(target) = &node.text_snippet {
                out.push(format!("CALL:{target}"));
            } else {
                out.push("CALL".to_string());
            }
        }
        UKind::Identifier => {
            // Keep method/property names on calls/member access, α-rename local variables
            let is_method_field = matches!(
                node.field_name.as_deref(),
                Some("method") | Some("property") | Some("function") | Some("key")
            );
            if is_method_field {
                if let Some(id_text) = &node.text_snippet {
                    out.push(format!("MEMBER:{id_text}"));
                } else {
                    out.push("MEMBER".to_string());
                }
            } else if let Some(id_text) = &node.text_snippet {
                let slot = *alpha_map.entry(id_text.clone()).or_insert_with(|| {
                    let v = *next_id;
                    *next_id += 1;
                    v
                });
                out.push(format!("ID${slot}"));
            } else {
                out.push("ID".to_string());
            }
        }
        UKind::Literal => {
            // Preserve Ruby symbols (often domain keys/statuses) while normalizing arbitrary literals
            if node.raw_kind == "simple_symbol" {
                if let Some(sym) = &node.text_snippet {
                    out.push(format!("SYM:{sym}"));
                } else {
                    out.push("SYM".to_string());
                }
            } else {
                out.push("LIT".to_string());
            }
        }
        _ => {
            if node.raw_kind == "constant" || node.raw_kind == "scope_resolution" {
                if let Some(c) = &node.text_snippet {
                    out.push(format!("CONST:{c}"));
                } else {
                    out.push("CONST".to_string());
                }
            } else {
                out.push(format!("{:?}:{}", node.kind, node.raw_kind));
            }
        }
    }
    for child in &node.children {
        collect_normalized_tokens(child, alpha_map, next_id, out);
    }
}
