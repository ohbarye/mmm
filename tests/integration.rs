use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn mmm_bin() -> String {
    env!("CARGO_BIN_EXE_mmm").to_string()
}

fn run_mmm(args: &[&str]) -> std::process::Output {
    Command::new(mmm_bin())
        .args(args)
        .output()
        .expect("failed to execute mmm binary")
}

#[test]
fn detects_all_three_layers_and_returns_agent_first_json() {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sample_ai_repo");
    let out = run_mmm(&["check", sample.to_str().unwrap(), "--no-git", "--limit", "5"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON");
    assert_eq!(v["tool"], "mmm");
    assert!(v["summary"]["files_analyzed"].as_u64().unwrap() >= 6);
    // Grounded SE/math metrics only: no arbitrary synthetic scores, grades, or impact_score
    assert!(v["summary"].get("scores").is_none(), "synthetic scores must not exist");
    assert!(v["summary"].get("grade").is_none(), "arbitrary grade must not exist");
    assert!(v["summary"]["by_layer"]["micro"].as_u64().unwrap() > 0);
    assert!(v["summary"]["by_layer"]["meso"].as_u64().unwrap() > 0);
    assert!(v["summary"]["by_layer"]["macro"].as_u64().unwrap() > 0);
    assert!(v["summary"]["by_rule"].as_object().unwrap().len() >= 5);
    assert!(v["summary"]["function_metrics"]["cognitive_complexity"]["max"].as_u64().unwrap() > 0);
    assert!(v["summary"]["function_metrics"]["cyclomatic_complexity"]["max"].as_u64().unwrap() > 0);
    assert!(v["summary"]["graph_metrics"]["dependency_cycles"].as_u64().unwrap() >= 1);
    assert!(v["summary"]["graph_metrics"]["clone_clusters"].as_u64().unwrap() >= 1);
    assert!(v["findings"][0].get("impact_score").is_none(), "impact_score must not exist");

    // Pagination must cap returned items to 5 while reporting total > 5
    assert_eq!(v["pagination"]["returned"].as_u64().unwrap(), 5);
    assert!(v["pagination"]["total"].as_u64().unwrap() > 5);
    assert_eq!(v["pagination"]["has_more"], true);

    // HATEOAS next_actions must include pagination & snapshot/verify actions
    let actions = v["next_actions"].as_array().unwrap();
    assert!(actions.iter().any(|a| a["id"] == "fetch_next_page"));
    assert!(actions.iter().any(|a| a["id"] == "verify_after_refactor"));

    // Check full findings (limit 100) include specific rules across all 3 layers
    let full = run_mmm(&["check", sample.to_str().unwrap(), "--no-git", "--limit", "100"]);
    let fv: serde_json::Value = serde_json::from_slice(&full.stdout).unwrap();
    let rule_ids: Vec<&str> = fv["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();

    assert!(rule_ids.contains(&"nested-ternary"), "expected nested-ternary in {rule_ids:?}");
    assert!(rule_ids.contains(&"complex-boolean-condition"), "expected complex-boolean-condition in {rule_ids:?}");
    assert!(rule_ids.contains(&"deep-nesting"), "expected deep-nesting in {rule_ids:?}");
    assert!(rule_ids.contains(&"ai-slop-stub"), "expected ai-slop-stub in {rule_ids:?}");
    assert!(rule_ids.contains(&"cross-file-duplicate-ast"), "expected cross-file-duplicate-ast in {rule_ids:?}");
    assert!(rule_ids.contains(&"dependency-cycle"), "expected dependency-cycle in {rule_ids:?}");
}

#[test]
fn syntax_error_is_never_scored_as_clean() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("broken.ts"),
        "export function broken(a: number { if (a > 1 { return ;;;; }\n",
    )
    .unwrap();

    let out = run_mmm(&["check", dir.path().to_str().unwrap(), "--no-git"]);
    // Must exit with code 2 (fail loudly on syntax errors)
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["parse_errors"], 1);
    assert_eq!(v["summary"]["status"], "syntax_error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MMM_FAIL:"));
}

#[test]
fn supports_python_and_rust_cross_file_clones() {
    let dir = TempDir::new().unwrap();
    let py_a = r#"
def process_orders(items, discount):
    total = 0
    for item in items:
        if item > 10:
            if discount > 0:
                total += item * (1 - discount)
            else:
                total += item
        else:
            total += item
    return total
"#;
    let py_b = r#"
def compute_cart(entries, rebate):
    acc = 0
    for entry in entries:
        if entry > 10:
            if rebate > 0:
                acc += entry * (1 - rebate)
            else:
                acc += entry
        else:
            acc += entry
    return acc
"#;
    fs::write(dir.path().join("orders.py"), py_a).unwrap();
    fs::write(dir.path().join("cart.py"), py_b).unwrap();

    let out = run_mmm(&["check", dir.path().to_str().unwrap(), "--no-git", "--layer", "macro"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["rule_id"] == "cross-file-duplicate-ast"),
        "expected Python cross-file alpha-renamed clone detection, got: {findings:?}"
    );
}

#[test]
fn git_diff_and_cochange_and_verify_retention_gate() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let git = |args: &[&str]| {
        let o = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(o.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&o.stderr));
    };

    git(&["init"]);
    // Create 3 commits changing alpha.ts and beta.ts together -> triggers git-cochange-coupling
    for i in 1..=3 {
        fs::write(
            root.join("alpha.ts"),
            format!("export function a(x: number) {{ return x + {i}; }}\n"),
        )
        .unwrap();
        fs::write(
            root.join("beta.ts"),
            format!("export function b(x: number) {{ return x * {i}; }}\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", &format!("commit {i}")]);
    }

    // Check git co-change coupling detected
    let out = run_mmm(&["check", root.to_str().unwrap(), "--layer", "macro"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "git-cochange-coupling"),
        "expected git-cochange-coupling in {:?}",
        v["findings"]
    );

    // Save baseline snapshot
    let snap = run_mmm(&["snapshot", root.to_str().unwrap()]);
    assert!(snap.status.success());

    // Introduce a diff with nested ternary & complex boolean -> verify --diff populates summary.diff counts
    fs::write(
        root.join("alpha.ts"),
        "export function a(x: number, y: boolean, z: boolean) {\n  if (x > 0 && !y || z && x < 10) return x > 5 ? (y ? 1 : 2) : 3;\n  return 0;\n}\n",
    )
    .unwrap();

    let diff_out = run_mmm(&["check", root.to_str().unwrap(), "--diff", "-C", "1"]);
    assert!(diff_out.status.success());
    let dv: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert!(dv["summary"]["diff"]["findings_in_diff"].as_u64().unwrap() > 0);
    assert!(!dv["findings"][0]["context"].as_array().unwrap().is_empty());

    // Verify retention gate REJECTS when test command fails
    let fail_verify = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--verify-cmd",
        "exit 1",
    ]);
    assert_eq!(fail_verify.status.code(), Some(2));
    let fv: serde_json::Value = serde_json::from_slice(&fail_verify.stdout).unwrap();
    assert_eq!(fv["decision"], "REJECT");
    assert_eq!(fv["test_gate"]["passed"], false);

    // Restore clean file and verify retention gate ACCEPTS when test command passes
    fs::write(
        root.join("alpha.ts"),
        "export function a(x: number) { return x + 3; }\n",
    )
    .unwrap();
    let pass_verify = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--verify-cmd",
        "echo tests_ok",
    ]);
    assert!(pass_verify.status.success());
    let pv: serde_json::Value = serde_json::from_slice(&pass_verify.stdout).unwrap();
    assert_eq!(pv["decision"], "ACCEPT");
    assert_eq!(pv["test_gate"]["passed"], true);
}

#[test]
fn schema_and_skill_generation_stay_in_sync() {
    let schema_out = run_mmm(&["schema"]);
    assert!(schema_out.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&schema_out.stdout).unwrap();
    assert_eq!(sv["tool"], "mmm");
    let rules = sv["rules"].as_array().unwrap();
    assert!(rules.len() >= 15);

    let skill_out = run_mmm(&["skill"]);
    assert!(skill_out.status.success());
    let skill_md = String::from_utf8_lossy(&skill_out.stdout);
    assert!(skill_md.contains("mmm verify"));
    assert!(skill_md.contains("cross-file-duplicate-ast"));
}

#[test]
fn verify_rejects_modular_mirage_score_gaming() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Baseline: single file with micro cognitive debt (nested ternary + complex bool), zero macro debt
    fs::write(
        root.join("calc.ts"),
        r#"export function compute(a: number, b: boolean, c: boolean): number {
  if (a > 0 && !b || c && a < 10) return a > 5 ? (b ? 1 : 2) : 3;
  return 0;
}
"#,
    )
    .unwrap();

    let snap = run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]);
    assert!(snap.status.success());

    // Agent "games" micro debt by cleaning calc.ts while creating a circular cross-file dependency + clone!
    fs::write(
        root.join("calc.ts"),
        r#"import { helper } from "./helper";
export function compute(a: number, b: boolean, c: boolean): number {
  if (a > 0) {
    const x = helper(a);
    if (b) { return x + 1; }
    if (c) { return x + 2; }
    return x + 3;
  }
  return 0;
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("helper.ts"),
        r#"import { compute } from "./calc";
export function helper(n: number): number {
  if (n < 0) { return compute(0, false, false); }
  return n * 2;
}
"#,
    )
    .unwrap();

    // Tests pass (`true`), yet verify MUST reject due to Modular Mirage gaming!
    let res = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--verify-cmd",
        "true",
    ]);
    assert_eq!(res.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(v["decision"], "REJECT");
    assert_eq!(v["modular_mirage_regression_detected"], true);
    assert!(v["delta"]["micro_findings"].as_i64().unwrap() < 0);
    assert!(v["delta"]["macro_findings"].as_i64().unwrap() > 0);
    assert!(v["delta"]["dependency_cycles"].as_i64().unwrap() > 0);
    assert_eq!(v["test_gate"]["passed"], true);
}

#[test]
fn ruby_support_mmm_toml_custom_rules_suppression_and_cache() {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sample_ruby_app");

    // 1. Auto-discovers examples/sample_ruby_app/mmm.toml, parses Ruby across all 3 layers + custom rule + inline suppression
    let out = run_mmm(&[
        "check",
        sample.to_str().unwrap(),
        "--no-git",
        "--limit",
        "100",
        "--top-cognitive",
        "3",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert!(v["config_path"].as_str().unwrap().ends_with("mmm.toml"));
    assert!(v["summary"]["files_analyzed"].as_u64().unwrap() >= 5);
    // Inline `# mmm-ignore: nested-ternary` must have suppressed at least 1 finding
    assert!(v["summary"]["suppressed_findings"].as_u64().unwrap() >= 1);

    let findings = v["findings"].as_array().unwrap();
    let rule_ids: Vec<&str> = findings
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();

    assert!(rule_ids.contains(&"ruby-precedence-logic"), "expected ruby-precedence-logic in {rule_ids:?}");
    assert!(rule_ids.contains(&"ruby-inline-rescue-modifier"), "expected custom rule ruby-inline-rescue-modifier in {rule_ids:?}");
    assert!(rule_ids.contains(&"ai-slop-stub"), "expected Ruby raise NotImplementedError stub in {rule_ids:?}");
    assert!(rule_ids.contains(&"cross-file-duplicate-ast"), "expected Ruby cross-file clone in {rule_ids:?}");
    assert!(rule_ids.contains(&"dependency-cycle"), "expected Ruby require_relative cycle in {rule_ids:?}");
    // nested-ternary was suppressed via `# mmm-ignore: nested-ternary`
    assert!(!rule_ids.contains(&"nested-ternary"), "nested-ternary should be suppressed by inline comment");

    // Verify `[rules] cryptic-identifier = "warning"` severity override from mmm.toml
    let cryptic = findings
        .iter()
        .find(|f| f["rule_id"] == "cryptic-identifier")
        .expect("cryptic-identifier finding should exist");
    assert_eq!(cryptic["severity"], "warning");

    // Verify cccc-style top_functions ranking (with both cognitive and cyclomatic)
    let top_fns = v["top_functions"].as_array().unwrap();
    assert_eq!(top_fns.len(), 3);
    assert_eq!(top_fns[0]["language"], "ruby");
    assert!(top_fns[0]["cognitive"].as_u64().unwrap() >= top_fns[1]["cognitive"].as_u64().unwrap());
    assert!(top_fns[0]["cyclomatic"].as_u64().unwrap() >= 1);

    // 2. Verify cccc-style --max-cognitive gate exits with code 2
    let gate = run_mmm(&[
        "check",
        sample.to_str().unwrap(),
        "--no-git",
        "--max-cognitive",
        "5",
        "--compact",
    ]);
    assert_eq!(gate.status.code(), Some(2));
    // Compact JSON must be a single line
    let stdout_str = String::from_utf8_lossy(&gate.stdout);
    assert_eq!(stdout_str.trim().lines().count(), 1);

    // 3. Verify --cache speeds up second run with cache_hits > 0
    let temp = TempDir::new().unwrap();
    fs::write(
        temp.path().join("demo.rb"),
        "def greet(a, b, c)\n  if a && b && c\n    return 1\n  end\n  0\nend\n",
    )
    .unwrap();
    let run1 = run_mmm(&["check", temp.path().to_str().unwrap(), "--no-git", "--cache"]);
    assert!(run1.status.success());
    let v1: serde_json::Value = serde_json::from_slice(&run1.stdout).unwrap();
    assert_eq!(v1["summary"]["cache_hits"], 0);

    let run2 = run_mmm(&["check", temp.path().to_str().unwrap(), "--no-git", "--cache"]);
    assert!(run2.status.success());
    let v2: serde_json::Value = serde_json::from_slice(&run2.stdout).unwrap();
    assert_eq!(v2["summary"]["cache_hits"], 1);

    // 4. Verify --lang and --exclude filtering
    let lang_miss = run_mmm(&[
        "check",
        temp.path().to_str().unwrap(),
        "--no-git",
        "--lang",
        "python",
    ]);
    assert!(lang_miss.status.success());
    let vm: serde_json::Value = serde_json::from_slice(&lang_miss.stdout).unwrap();
    assert_eq!(vm["summary"]["files_analyzed"], 0);

    // 5. Verify --format simple output
    let simple = run_mmm(&[
        "check",
        sample.to_str().unwrap(),
        "--no-git",
        "--format",
        "simple",
        "--limit",
        "3",
    ]);
    assert!(simple.status.success());
    let simple_txt = String::from_utf8_lossy(&simple.stdout);
    assert!(simple_txt.lines().count() == 3);
    assert!(simple_txt.contains(".rb:"));
}

#[test]
fn ruby_rails_real_world_tunings_prevent_false_positives() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("app/models")).unwrap();
    fs::create_dir_all(root.join("spec/models")).unwrap();

    // 1. Ruby 3.1+ multiline anonymous block forwarding `&` must NOT produce parse-error
    // 2. Parenthesized `if (x = expr)` must NOT trigger assignment-in-condition
    // 3. Abstract `base.rb` `raise NotImplementedError` must NOT trigger ai-slop-stub
    fs::write(
        root.join("app/models/base.rb"),
        r#"class BaseRule
  def run(req, &)
    execute!(
      req,
      mode: :auto,
      &
    )
    if (detail = req.detail)
      detail.value
    end
  end

  def assess(criterion)
    raise NotImplementedError
  end
end
"#,
    )
    .unwrap();

    // Spec file should be excluded by default (unless --include-tests)
    fs::write(
        root.join("spec/models/base_spec.rb"),
        r#"def helper
  if x = 1
    raise "not implemented"
  end
end
"#,
    )
    .unwrap();

    let out = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["parse_errors"], 0);
    assert_eq!(v["summary"]["files_analyzed"], 1);
    assert_eq!(v["summary"]["total_findings"], 0, "expected 0 false positives, got: {}", v["findings"]);

    // With --include-tests, the unparenthesized `if x = 1` + `raise "not implemented"` in spec IS detected
    let with_tests = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--include-tests",
    ]);
    assert!(with_tests.status.success());
    let vt: serde_json::Value = serde_json::from_slice(&with_tests.stdout).unwrap();
    assert_eq!(vt["summary"]["files_analyzed"], 2);
    let ids: Vec<&str> = vt["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"assignment-in-condition"));
    assert!(ids.contains(&"ai-slop-stub"));
}

#[test]
fn ruby_prism_zeitwerk_dependencies_and_isolated_boundaries() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("app/models/billing")).unwrap();
    fs::create_dir_all(root.join("app/models/shipping")).unwrap();

    // No `require` statements at all — purely Rails Zeitwerk constant references forming a cycle!
    fs::write(
        root.join("app/models/billing/order.rb"),
        r#"module Billing
  class Order
    def process(amount)
      return 0 if amount <= 0
      Billing::Invoice.generate(amount)
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/billing/invoice.rb"),
        r#"module Billing
  class Invoice
    def self.generate(amount)
      Billing::Order.new.process(amount - 1)
    end
  end
end
"#,
    )
    .unwrap();

    // Cross-boundary clone between billing/ and shipping/
    let shared_body = r#"    def compute_fee(amount, tier, exempt)
      return 0 if exempt
      rate =
        if tier == :gold
          0.02
        elsif tier == :silver
          0.03
        elsif tier == :bronze
          0.04
        else
          0.05
        end
      (amount * rate).round(2)
    end
"#;
    fs::write(
        root.join("app/models/billing/fee_calc.rb"),
        format!("module Billing\n  class FeeCalc\n{shared_body}  end\nend\n"),
    )
    .unwrap();
    fs::write(
        root.join("app/models/shipping/fee_calc.rb"),
        format!("module Shipping\n  class FeeCalc\n{shared_body}  end\nend\n"),
    )
    .unwrap();

    // Without --boundary: detects BOTH Zeitwerk dependency-cycle AND cross-file clone
    let out = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby", "--layer", "macro"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rules: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"dependency-cycle"), "expected Zeitwerk cycle in {rules:?}");
    assert!(rules.contains(&"cross-file-duplicate-ast"), "expected cross-file clone in {rules:?}");

    // With --boundary separating billing/** and shipping/**: clone is suppressed, cycle stays!
    let bounded = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--layer",
        "macro",
        "--boundary",
        "app/**/billing/**",
        "--boundary",
        "app/**/shipping/**",
    ]);
    assert!(bounded.status.success());
    let vb: serde_json::Value = serde_json::from_slice(&bounded.stdout).unwrap();
    let b_rules: Vec<&str> = vb["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(b_rules.contains(&"dependency-cycle"));
    assert!(!b_rules.contains(&"cross-file-duplicate-ast"), "boundary clone should be suppressed");
}

#[test]
fn real_world_rails_precision_and_percentiles_and_fail_on_gate() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("app/models/billing/order")).unwrap();
    fs::create_dir_all(root.join("app/models/tools")).unwrap();
    fs::create_dir_all(root.join("app/jobs")).unwrap();
    fs::create_dir_all(root.join("app/controllers/concerns")).unwrap();

    // 1. Condition with assignment/boolean ops inside a Ruby block + explicitly parenthesized 2-op boolean
    //    must NOT trigger assignment-in-condition or complex-boolean-condition.
    //    Meanwhile, unparenthesized mixed `&&` and `||` MUST trigger complex-boolean-condition.
    fs::write(
        root.join("app/models/auth_check.rb"),
        r#"class AuthCheck
  def verify!(item, items, current, nxt)
    visited = false
    if check_with_callback(item) { visited = true; item.ready? }
      return true
    end
    if items.empty? || items.any? { |it| it.a.nil? && it.b.nil? }
      return false
    end
    if current == :ok && (nxt == :a || nxt == :b)
      return true
    end
    return false if !current && !nxt
    visited
  end

  def ambiguous_logic(a, b, c)
    return true if a && b || c
    false
  end
end
"#,
    )
    .unwrap();

    // 2. Ruby abstract template methods (same-file subclass, cross-file subclass, conditional guard,
    //    fallback after early return, custom domain error) must NOT trigger ai-slop-stub,
    //    whereas a standalone unimplemented stub MUST trigger ai-slop-stub.
    fs::write(
        root.join("app/models/abstract_runner.rb"),
        r#"class AbstractRunner
  def execute
    raise NotImplementedError
  end

  class LocalBase
    def hook
      raise NotImplementedError
    end
  end

  class LocalConcrete < LocalBase
    def hook
      :ok
    end
  end

  def safe_guard(env, kind)
    raise NotImplementedError, "disabled in dev" if env == "dev"
    return :done if kind == :known
    raise NotImplementedError
  end

  def dispatch(handler)
    if handler.nil?
      raise CustomNotImplementedError, "Handler not implemented: #{handler}"
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/concrete_runner.rb"),
        r#"class ConcreteRunner < AbstractRunner
  def execute
    :ran
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/unfinished_service.rb"),
        r#"class UnfinishedService
  def run_later
    raise NotImplementedError, "not implemented"
  end
end
"#,
    )
    .unwrap();

    // 3. Rails dependency-cycle (Tarjan SCC):
    //    - Parent <-> child namespace (`billing/order.rb` <-> `billing/order/validator.rb`) => excluded
    //    - Same-layer `model <-> model` (`billing/order.rb` <-> `billing/invoice.rb`) => downgraded to `info`
    //    - Cross-layer 3-node cycle (`billing/payment.rb` -> `jobs/sync_payment_job.rb` -> `billing/receipt.rb` -> `billing/payment.rb`) => `error`
    fs::write(
        root.join("app/models/billing/order.rb"),
        r#"module Billing
  class Order < ApplicationRecord
    def validate_all
      Billing::Order::Validator.new(self).valid? && Billing::Invoice.for_order(self)
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/billing/order/validator.rb"),
        r#"module Billing
  class Order::Validator
    def valid?
      Billing::Order.table_name.present?
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/billing/invoice.rb"),
        r#"module Billing
  class Invoice < ApplicationRecord
    def self.for_order(order)
      order.is_a?(Billing::Order)
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/billing/payment.rb"),
        r#"module Billing
  class Payment < ApplicationRecord
    def sync!
      SyncPaymentJob.perform_later(id)
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/jobs/sync_payment_job.rb"),
        r#"class SyncPaymentJob < ApplicationJob
  def perform(id)
    Billing::Receipt.issue_for(id)
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/billing/receipt.rb"),
        r#"module Billing
  class Receipt < ApplicationRecord
    def self.issue_for(id)
      Billing::Payment.find(id)
    end
  end
end
"#,
    )
    .unwrap();

    // 4. Scattered functionality: ActiveRecord model & polymorphic subclasses are excluded
    fs::write(
        root.join("app/models/tools/base_tool.rb"),
        r#"module Tools
  class BaseTool
    def call
      raise NotImplementedError
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/tools/alpha_tool.rb"),
        r#"module Tools
  class AlphaTool < BaseTool
    def call
      :alpha
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/tools/beta_tool.rb"),
        r#"module Tools
  class BetaTool < BaseTool
    def call
      :beta
    end
  end
end
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/models/tools/catalog.rb"),
        r#"module Tools
  class Catalog
    def all
      [AlphaTool.new, BetaTool.new]
    end
  end
end
"#,
    )
    .unwrap();

    let out = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby", "--limit", "100"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();

    // Verify grounded function_metrics & graph_metrics rollups exist in summary
    assert!(
        v["summary"]["function_metrics"]["cognitive_complexity"]["max"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        v["summary"]["function_metrics"]["cyclomatic_complexity"]["p95"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(v["summary"]["graph_metrics"]["dependency_cycles"].as_u64().unwrap() >= 2);
    assert_eq!(v["summary"]["graph_metrics"]["cross_layer_cycles"], 1);

    // 1. No assignment-in-condition false positive; complex-boolean-condition ONLY on ambiguous_logic
    assert!(
        !findings.iter().any(|f| f["rule_id"] == "assignment-in-condition"),
        "block assignment should not trigger assignment-in-condition: {findings:?}"
    );
    let bool_findings: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "complex-boolean-condition")
        .collect();
    assert_eq!(bool_findings.len(), 1, "only ambiguous_logic should trigger: {bool_findings:?}");
    assert_eq!(bool_findings[0]["location"]["symbol"], "ambiguous_logic");

    // 2. Only UnfinishedService triggers ai-slop-stub
    let stub_findings: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "ai-slop-stub")
        .collect();
    assert_eq!(stub_findings.len(), 1, "only UnfinishedService should trigger ai-slop-stub: {stub_findings:?}");
    assert_eq!(stub_findings[0]["location"]["file"], "app/models/unfinished_service.rb");

    // 3. Cycles: no parent/child namespace cycle; model<->model is info; model<->job is error
    let cycle_findings: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "dependency-cycle")
        .collect();
    assert!(
        !cycle_findings.iter().any(|f| {
            let msg = f["message"].as_str().unwrap_or("");
            msg.contains("order/validator.rb")
        }),
        "parent/child namespace cycle should be excluded: {cycle_findings:?}"
    );
    let model_cycle = cycle_findings
        .iter()
        .find(|f| f["message"].as_str().unwrap_or("").contains("billing/order.rb"))
        .expect("expected model<->model cycle");
    assert_eq!(model_cycle["severity"], "info");

    let cross_cycle = cycle_findings
        .iter()
        .find(|f| f["message"].as_str().unwrap_or("").contains("sync_payment_job.rb"))
        .expect("expected 3-node cross-layer job<->model SCC");
    assert_eq!(cross_cycle["severity"], "error");
    assert_eq!(cross_cycle["metrics"]["cross_layer"], true);
    assert_eq!(cross_cycle["metrics"]["cycle_length"], 3);
    assert!(
        !cross_cycle["metrics"]["cross_layer_edges"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 4. No scattered-functionality false positives on polymorphic tools or ApplicationRecord
    assert!(
        !findings.iter().any(|f| f["rule_id"] == "scattered-functionality"),
        "polymorphic tools / ActiveRecord should not trigger scattered-functionality: {findings:?}"
    );

    // 5. Verify --fail-on error exits with code 2 and emits MMM_FAIL
    let gate = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--fail-on",
        "error",
    ]);
    assert_eq!(gate.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&gate.stderr);
    assert!(stderr.contains("MMM_FAIL:") && stderr.contains("severity>=error"), "stderr: {stderr}");
}

#[test]
fn findings_sort_within_rule_without_cross_unit_comparison() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Create a 110-line error-level `long-method` (effective_lines = 110) alongside an error-level
    // `assignment-in-condition` (Micro) and two `long-method` functions of different lengths (110 vs 95)
    // so we verify:
    // 1. Micro error appears before Meso error (never outranked by a larger line count across rules).
    // 2. Within `long-method` errors, the longer method (110 lines) appears before the shorter (95 lines).
    let mut long_body_110 = String::from("def huge_method(x)\n  total = 0\n");
    for i in 0..108 {
        long_body_110.push_str(&format!("  total += x + {i}\n"));
    }
    long_body_110.push_str("  total\nend\n");

    let mut long_body_95 = String::from("def big_method(x)\n  total = 0\n");
    for i in 0..93 {
        long_body_95.push_str(&format!("  total += x + {i}\n"));
    }
    long_body_95.push_str("  total\nend\n");

    let assign_fn = "def tricky(a)\n  if x = a\n    x\n  end\nend\n";

    fs::write(
        root.join("sample.rb"),
        format!("{long_body_95}\n{long_body_110}\n{assign_fn}"),
    )
    .unwrap();

    let out = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby", "--limit", "50"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let errors: Vec<&serde_json::Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["severity"] == "error")
        .collect();

    assert_eq!(errors.len(), 3, "expected 3 error findings, got: {errors:?}");
    // Micro error (`assignment-in-condition`) must precede Meso errors (`long-method`)
    assert_eq!(errors[0]["layer"], "micro");
    assert_eq!(errors[0]["rule_id"], "assignment-in-condition");
    // Within Meso `long-method`, 110-line method must precede 95-line method
    assert_eq!(errors[1]["rule_id"], "long-method");
    assert_eq!(errors[1]["location"]["symbol"], "huge_method");
    assert_eq!(errors[2]["rule_id"], "long-method");
    assert_eq!(errors[2]["location"]["symbol"], "big_method");
}

#[test]
fn declarative_data_tables_are_excluded_from_long_method() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // 1. 65-line declarative hash lookup table (0 control flow, 1 statement) -> excluded from long-method
    let mut hash_map = String::from("class Registry\n  def error_map\n    {\n");
    for i in 0..62 {
        hash_map.push_str(&format!("      'Err{i}' => :code_{i},\n"));
    }
    hash_map.push_str("    }\n  end\n\n");

    // 2. 65-line SQL heredoc query (0 control flow, heredoc spans > 70% of lines) -> excluded from long-method
    hash_map.push_str("  def report_sql(limit)\n    sql = <<~SQL\n      SELECT id\n");
    for i in 0..60 {
        hash_map.push_str(&format!("        , col_{i}\n"));
    }
    hash_map.push_str("      FROM items\n      LIMIT ?\n    SQL\n    [sql, limit]\n  end\n\n");

    // 3. 60-line procedural method (many sequential statements) -> MUST still trigger long-method
    hash_map.push_str("  def procedural_work(x)\n    acc = 0\n");
    for i in 0..58 {
        hash_map.push_str(&format!("    acc += x + {i}\n"));
    }
    hash_map.push_str("    acc\n  end\nend\n");

    fs::write(root.join("registry.rb"), hash_map).unwrap();

    let out = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby", "--limit", "50"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let long_methods: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "long-method")
        .filter_map(|f| f["location"]["symbol"].as_str())
        .collect();

    assert_eq!(
        long_methods,
        vec!["procedural_work"],
        "only procedural_work should be flagged as long-method, got: {long_methods:?}"
    );
}

#[test]
fn git_history_tracks_renames_excludes_ridgepole_and_detects_churn_complexity_hotspots() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let git = |args: &[&str]| {
        let o = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&o.stderr)
        );
    };

    git(&["init", "-b", "main"]);
    fs::create_dir_all(root.join("app/services")).unwrap();
    fs::create_dir_all(root.join("app/models")).unwrap();
    fs::create_dir_all(root.join("db/schemata")).unwrap();

    // Complex Ruby service (cognitive >= 15) that will be edited 3 times as legacy_engine.rb,
    // renamed via `git mv` to billing_engine.rb, then edited 2 more times (= 5 total commits).
    let complex_body = |n: usize| {
        format!(
            "class BillingEngine\n  def compute(a, b, c, d, e)\n    res = {n}\n    if a\n      if b\n        if c\n          if d\n            res += 1 if e\n          else\n            res -= 1\n          end\n        elsif d\n          res += 2\n        end\n      elsif c\n        res += 3\n      end\n    elsif b\n      res += 4\n    end\n    res\n  end\nend\n"
        )
    };

    // 1..=3: legacy_engine.rb + simple_tag.rb + Ridgepole schema + co-changing alpha/beta
    for i in 1..=3 {
        fs::write(root.join("app/services/legacy_engine.rb"), complex_body(i)).unwrap();
        fs::write(
            root.join("app/models/simple_tag.rb"),
            format!("class SimpleTag\n  def label\n    'v{i}'\n  end\nend\n"),
        )
        .unwrap();
        fs::write(
            root.join("db/schemata/simple_tags.schema.rb"),
            format!("create_table :simple_tags do |t|\n  t.string :label, default: 'v{i}'\nend\n"),
        )
        .unwrap();
        fs::write(
            root.join("app/services/alpha.rb"),
            format!("class Alpha\n  def run; {i}; end\nend\n"),
        )
        .unwrap();
        fs::write(
            root.join("app/services/beta.rb"),
            format!("class Beta\n  def run; {i}; end\nend\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", &format!("step {i}")]);
    }

    // Rename legacy_engine.rb -> billing_engine.rb (commit 4) and edit once more (commit 5)
    git(&["mv", "app/services/legacy_engine.rb", "app/services/billing_engine.rb"]);
    fs::write(
        root.join("app/models/simple_tag.rb"),
        "class SimpleTag\n  def label\n    'v4'\n  end\nend\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "rename engine"]);

    for i in 5..=6 {
        fs::write(root.join("app/services/billing_engine.rb"), complex_body(i)).unwrap();
        fs::write(
            root.join("app/models/simple_tag.rb"),
            format!("class SimpleTag\n  def label\n    'v{i}'\n  end\nend\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", &format!("step {i}")]);
    }

    let out = run_mmm(&["check", root.to_str().unwrap(), "--layer", "macro", "--limit", "50"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();

    // 1. Ridgepole db/schemata/*.schema.rb must be excluded from production analysis
    assert!(
        !findings
            .iter()
            .any(|f| f["location"]["file"].as_str().unwrap_or("").contains("schemata")),
        "Ridgepole schema files must be excluded by default: {findings:?}"
    );

    // 2. Churn x Complexity Hotspot must fire for renamed complex billing_engine.rb (>= 5 commits)
    //    and MUST NOT fire for high-churn trivial simple_tag.rb (6 commits, 0 complexity)
    let hotspots: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "git-short-term-churn")
        .collect();
    assert_eq!(hotspots.len(), 1, "expected exactly 1 churn hotspot, got: {hotspots:?}");
    assert_eq!(hotspots[0]["location"]["file"], "app/services/billing_engine.rb");
    assert!(
        hotspots[0]["metrics"]["recent_commits"].as_u64().unwrap() >= 5,
        "rename tracking must preserve pre-rename commits: {:?}",
        hotspots[0]["metrics"]
    );
    assert!(hotspots[0]["metrics"]["max_cognitive"].as_u64().unwrap() >= 15);
    assert_eq!(v["summary"]["graph_metrics"]["churn_hotspots"], 1);

    // 3. Co-change must emit Jaccard and Lift metrics for alpha.rb <-> beta.rb
    let cochange = findings
        .iter()
        .find(|f| {
            f["rule_id"] == "git-cochange-coupling"
                && f["location"]["file"] == "app/services/alpha.rb"
        })
        .expect("expected git-cochange-coupling for alpha.rb <-> beta.rb");
    assert!(cochange["metrics"]["jaccard"].as_f64().unwrap() >= 0.99);
    assert!(cochange["metrics"]["lift"].as_f64().unwrap() >= 1.0);
}

#[test]
fn condensed_package_graph_reports_martin_metrics_and_package_cycles_with_sample_edges() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    fs::create_dir_all(root.join("app/models")).unwrap();
    fs::create_dir_all(root.join("app/jobs")).unwrap();
    fs::create_dir_all(root.join("app/controllers")).unwrap();

    // Reverse architectural leak: app/models/order.rb depends on app/jobs/sync_job.rb
    fs::write(
        root.join("app/models/order.rb"),
        "class Order\n  def enqueue\n    SyncJob.perform_later(self)\n  end\nend\n",
    )
    .unwrap();
    fs::write(
        root.join("app/jobs/sync_job.rb"),
        "class SyncJob\n  def perform(id)\n    Order.find(id)\n  end\nend\n",
    )
    .unwrap();
    fs::write(
        root.join("app/controllers/orders_controller.rb"),
        "class OrdersController\n  def show\n    Order.all\n  end\nend\n",
    )
    .unwrap();

    let out = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let gm = &v["summary"]["graph_metrics"];

    assert_eq!(gm["package_cycles_count"], 1);
    let pkgs = gm["packages"].as_array().unwrap();
    let models = pkgs
        .iter()
        .find(|p| p["package"] == "app/models")
        .expect("app/models package metrics missing");
    // 2 external files (sync_job.rb, orders_controller.rb) depend on app/models -> Ca = 2
    // 1 internal file (order.rb) depends on external package (app/jobs) -> Ce = 1
    assert_eq!(models["ca"], 2);
    assert_eq!(models["ce"], 1);

    let cycles = gm["package_cycles"].as_array().unwrap();
    assert_eq!(cycles.len(), 1);
    let cyc_pkgs: Vec<&str> = cycles[0]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert!(cyc_pkgs.contains(&"app/models"));
    assert!(cyc_pkgs.contains(&"app/jobs"));

    let edge_counts = cycles[0]["edge_counts"].as_array().unwrap();
    let reverse = edge_counts
        .iter()
        .find(|e| e["from"] == "app/models" && e["to"] == "app/jobs")
        .expect("expected app/models -> app/jobs edge summary");
    assert_eq!(reverse["edges"], 1);
    assert_eq!(
        reverse["sample_edges"][0],
        "app/models/order.rb -> app/jobs/sync_job.rb"
    );

    // Human output must render the condensed architectural summary
    let human = run_mmm(&["check", root.to_str().unwrap(), "--no-git", "--lang", "ruby", "--human"]);
    assert!(human.status.success());
    let htxt = String::from_utf8_lossy(&human.stdout);
    assert!(htxt.contains("Architectural Package Coupling"));
    assert!(htxt.contains("Package-Level Dependency Cycles"));
    assert!(htxt.contains("app/models/order.rb -> app/jobs/sync_job.rb"));
}





