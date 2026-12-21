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

    assert!(rule_ids.contains(&"complex-boolean-condition"), "expected complex-boolean-condition in {rule_ids:?}");
    assert!(rule_ids.contains(&"ai-slop-stub"), "expected ai-slop-stub in {rule_ids:?}");
    assert!(rule_ids.contains(&"cross-file-duplicate-ast"), "expected cross-file-duplicate-ast in {rule_ids:?}");
    assert!(rule_ids.contains(&"dependency-cycle"), "expected dependency-cycle in {rule_ids:?}");
    assert!(fv["summary"]["function_metrics"]["nesting_depth"]["max"].as_u64().unwrap() >= 4);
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
    assert_eq!(rules.len(), 15);
    assert!(rules.iter().any(|r| r["id"] == "mutable-instance-state" && r["axis"] == "state"));
    assert!(rules.iter().any(|r| r["id"] == "cross-file-mutable-state" && r["axis"] == "state"));
    assert!(rules.iter().any(|r| r["id"] == "shared-mutable-state" && r["axis"] == "state"));

    let skill_out = run_mmm(&["skill"]);
    assert!(skill_out.status.success());
    let skill_md = String::from_utf8_lossy(&skill_out.stdout);
    assert!(skill_md.contains("mmm verify"));
    assert!(skill_md.contains("cross-file-duplicate-ast"));
    assert!(skill_md.contains("mutable-instance-state"));
    assert!(skill_md.contains("cross-file-mutable-state"));
    assert!(skill_md.contains("shared-mutable-state"));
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
fn ruby_support_mmm_toml_suppression_and_cache() {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sample_ruby_app");

    // 1. Auto-discovers examples/sample_ruby_app/mmm.toml, parses Ruby across all 3 layers + inline suppression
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
    // Inline `# mmm-ignore: complex-boolean-condition` must have suppressed at least 1 finding
    assert!(v["summary"]["suppressed_findings"].as_u64().unwrap() >= 1);

    let findings = v["findings"].as_array().unwrap();
    let rule_ids: Vec<&str> = findings
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();

    assert!(rule_ids.contains(&"complex-boolean-condition"), "expected complex-boolean-condition in {rule_ids:?}");
    assert!(rule_ids.contains(&"ai-slop-stub"), "expected Ruby raise NotImplementedError stub in {rule_ids:?}");
    assert!(rule_ids.contains(&"cross-file-duplicate-ast"), "expected Ruby cross-file clone in {rule_ids:?}");
    assert!(rule_ids.contains(&"dependency-cycle"), "expected Ruby require_relative cycle in {rule_ids:?}");

    // Verify `[rules] complex-boolean-condition = "error"` severity override from mmm.toml
    // and that only the unsuppressed complex-boolean-condition remains.
    let bool_findings: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "complex-boolean-condition")
        .collect();
    assert_eq!(bool_findings.len(), 1, "one complex-boolean-condition should be suppressed: {bool_findings:?}");
    assert_eq!(bool_findings[0]["severity"], "error");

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
    // 2. Comments containing "for now" or "todo: implement" must NOT trigger AST-only ai-slop-stub
    // 3. Abstract `base.rb` `raise NotImplementedError` must NOT trigger ai-slop-stub
    fs::write(
        root.join("app/models/base.rb"),
        r#"class BaseRule
  # Keep this simple for now (todo: implement caching later)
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
  raise "not implemented"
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

    // With --include-tests, `raise "not implemented"` in spec IS detected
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
    // `cognitive-complexity` (Micro, cognitive >= 28) and a 95-line `long-method` (Meso)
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

    let complex_fn = r#"def deeply_complex(a, b, c, d, e, f)
  acc = 0
  if a
    if b
      if c
        if d
          if e
            acc += 1 if f
            acc += 2 if a
            acc += 3 if b
          end
        end
      end
    end
  end
  acc
end
"#;

    fs::write(
        root.join("sample.rb"),
        format!("{long_body_95}\n{long_body_110}\n{complex_fn}"),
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
    // Micro error (`cognitive-complexity`) must precede Meso errors (`long-method`)
    assert_eq!(errors[0]["layer"], "micro");
    assert_eq!(errors[0]["rule_id"], "cognitive-complexity");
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

#[test]
fn ruby_state_analysis_detects_instance_and_shared_state_with_idiom_exemptions() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("app/models")).unwrap();
    fs::create_dir_all(root.join("app/controllers")).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();

    // 1. Stateful service with cross-method ivars + receiver mutation
    fs::write(
        root.join("app/models/agent_runner.rb"),
        r#"class AgentRunner
  attr_reader :status

  def initialize(input)
    @input = input
    @items = []
  end

  def call
    @status = :running
    @items << @input
    finalize
  end

  def finalize
    @status = :done
    @items.size
  end
end
"#,
    )
    .unwrap();

    // 2. Idiomatic exemptions: ||= memo, defined?(@x) memo, init-only helper, integer accumulator
    fs::write(
        root.join("app/models/clean_batch.rb"),
        r#"class CleanBatch
  def initialize(rows)
    @rows = rows
    @processed_count = 0
    setup_defaults
  end

  def run
    @rows.each do |_r|
      @processed_count += 1
    end
    @processed_count
  end

  def cached_flag?
    return @cached_flag if defined?(@cached_flag)
    @cached_flag = false
  end

  def helper_client
    @helper_client ||= Object.new
  end

  private

  def setup_defaults
    @mode = :batch
  end
end
"#,
    )
    .unwrap();

    // 3. View layer (controller) should not trigger mutable-instance-state
    fs::write(
        root.join("app/controllers/items_controller.rb"),
        r#"class ItemsController
  def show
    @item = :a
    @meta = :b
    render_item
  end

  def render_item
    [@item, @meta]
  end
end
"#,
    )
    .unwrap();

    // 4. Shared mutable state + synchronized mutex downgrade + mutable constant + File.delete non-FP
    fs::write(
        root.join("lib/runtime_state.rb"),
        r#"class RuntimeState
  CACHE = {}

  def self.record(key, val)
    $GLOBAL_LOG = key
    Thread.current[:req] = key
    CACHE[key] = val
    File.delete("/tmp/nonexistent") if false
  end

  def self.throttle!
    @mutex ||= Mutex.new
    @mutex.synchronize do
      @last_tick = Time.now
    end
  end
end
"#,
    )
    .unwrap();

    // 5. Rails model with persistence callbacks (multi-symbol counts as 2)
    fs::write(
        root.join("app/models/order.rb"),
        r#"class Order < ApplicationRecord
  before_validation :normalize_code
  after_create :sync_ledger, :notify_user
  after_commit :enqueue_job, on: :create
end
"#,
    )
    .unwrap();

    // Cold run with --cache
    let cold = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--cache",
        "--limit",
        "100",
    ]);
    assert!(cold.status.success(), "stderr: {}", String::from_utf8_lossy(&cold.stderr));
    let v: serde_json::Value = serde_json::from_slice(&cold.stdout).unwrap();
    let sm = &v["summary"]["state_metrics"];

    assert_eq!(sm["applicable"], true);
    assert_eq!(sm["measured_files"], 5);
    assert_eq!(sm["accumulator_fields"], 1);
    assert_eq!(sm["rails"]["persistence_callback_registrations"], 3);

    let findings = v["findings"].as_array().unwrap();
    // AgentRunner must be flagged as mutable-instance-state (info, meso, state axis)
    let inst_hits: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "mutable-instance-state")
        .collect();
    assert_eq!(inst_hits.len(), 1, "unexpected instance hits: {inst_hits:#?}");
    assert_eq!(inst_hits[0]["location"]["file"], "app/models/agent_runner.rb");
    assert_eq!(inst_hits[0]["layer"], "meso");
    assert_eq!(inst_hits[0]["axis"], "state");
    assert_eq!(inst_hits[0]["severity"], "info");
    assert!(inst_hits[0]["metrics"]["receiver_mutation_fields"].as_u64().unwrap() >= 1);

    // Shared mutable state checks
    let shared_hits: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "shared-mutable-state")
        .collect();
    assert!(shared_hits.iter().any(|f| f["metrics"]["slot"] == "$GLOBAL_LOG" && f["severity"] == "warning"));
    assert!(shared_hits.iter().any(|f| f["metrics"]["slot"] == "Thread.current" && f["severity"] == "warning"));
    assert!(shared_hits.iter().any(|f| f["metrics"]["slot"] == "CACHE" && f["severity"] == "warning"));
    assert!(shared_hits.iter().any(|f| f["metrics"]["slot"] == "@last_tick" && f["severity"] == "info" && f["metrics"]["synchronized"] == true));
    // File.delete must NOT be flagged as mutable_constant
    assert!(!shared_hits.iter().any(|f| f["metrics"]["slot"] == "File"));

    // Warm cache run must produce identical state_metrics and finding count
    let warm = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--cache",
        "--limit",
        "100",
    ]);
    assert!(warm.status.success());
    let wv: serde_json::Value = serde_json::from_slice(&warm.stdout).unwrap();
    assert!(wv["summary"]["cache_hits"].as_u64().unwrap() >= 5);
    assert_eq!(wv["summary"]["state_metrics"], v["summary"]["state_metrics"]);
    assert_eq!(wv["summary"]["by_axis"], v["summary"]["by_axis"]);
}

#[test]
fn verify_dominance_gate_rewards_state_reduction_and_blocks_gaming() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("app/models")).unwrap();

    let stateful_rb = r#"class Processor
  def initialize(items)
    @items = items
  end

  def call
    @total = 0
    @errors = []
    @items.each { |x| process_item(x) }
    [@total, @errors]
  end

  private

  def process_item(x)
    if x > 0
      @total = @total + x
    else
      @errors << x
    end
  end
end
"#;
    fs::write(root.join("app/models/processor.rb"), stateful_rb).unwrap();

    // Save v2 baseline
    let snap = run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]);
    assert!(snap.status.success());

    // 1. Legitimate stateless refactor (removes @total/@errors ivars, adds a few lines with Data.define)
    //    -> MUST ACCEPT under `traded:state->complexity,code`!
    fs::write(
        root.join("app/models/processor.rb"),
        r#"class Processor
  Result = Data.define(:total, :errors)

  def initialize(items)
    @items = items
  end

  def call
    total = 0
    errors = []
    @items.each do |x|
      if x > 0
        total += x
      else
        errors << x
      end
    end
    res = Result.new(total: total, errors: errors)
    [res.total, res.errors]
  end
end
"#,
    )
    .unwrap();

    let trade_ok = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--verify-cmd",
        "true",
    ]);
    assert!(
        trade_ok.status.success(),
        "expected ACCEPT for stateless refactor, stdout={}",
        String::from_utf8_lossy(&trade_ok.stdout)
    );
    let tv: serde_json::Value = serde_json::from_slice(&trade_ok.stdout).unwrap();
    assert_eq!(tv["decision"], "ACCEPT");
    assert!(
        matches!(
            tv["decision_rule"].as_str(),
            Some("pareto") | Some("traded:state->complexity,code")
        ),
        "unexpected decision_rule: {:?}",
        tv["decision_rule"]
    );
    assert!(tv["delta"]["axes"]["state"]["cross_method_flow_fields"].as_i64().unwrap() < 0);

    // 2. Gaming vector A: move instance ivars to $global -> Pareto State check MUST REJECT!
    fs::write(
        root.join("app/models/processor.rb"),
        r#"class Processor
  def initialize(items)
    @items = items
  end

  def call
    $GLOBAL_TOTAL = 0
    @items.each { |x| $GLOBAL_TOTAL += x }
    $GLOBAL_TOTAL
  end
end
"#,
    )
    .unwrap();
    let global_rej = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--verify-cmd",
        "true",
    ]);
    assert_eq!(global_rej.status.code(), Some(2));
    let gv: serde_json::Value = serde_json::from_slice(&global_rej.stdout).unwrap();
    assert_eq!(gv["decision"], "REJECT");
    assert_eq!(gv["decision_rule"], "rejected:state_regression");

    // 3. Gaming vector B: add `# mmm-ignore` -> integrity check MUST REJECT!
    fs::write(
        root.join("app/models/processor.rb"),
        format!("# mmm-ignore: mutable-instance-state\n{stateful_rb}"),
    )
    .unwrap();
    let supp_rej = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--verify-cmd",
        "true",
    ]);
    assert_eq!(supp_rej.status.code(), Some(2));
    let sv: serde_json::Value = serde_json::from_slice(&supp_rej.stdout).unwrap();
    assert_eq!(sv["decision"], "REJECT");
    assert_eq!(sv["decision_rule"], "rejected:integrity");

    // 4. Gaming vector C: edit mmm.toml to exclude files -> config_hash mismatch MUST REJECT!
    fs::write(root.join("app/models/processor.rb"), stateful_rb).unwrap();
    fs::write(root.join("mmm.toml"), "exclude = [\"app/models/**\"]\n").unwrap();
    let cfg_rej = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--verify-cmd",
        "true",
    ]);
    assert_eq!(cfg_rej.status.code(), Some(2));
    let cv: serde_json::Value = serde_json::from_slice(&cfg_rej.stdout).unwrap();
    assert_eq!(cv["decision"], "REJECT");
    assert_eq!(cv["decision_rule"], "rejected:integrity");
    let _ = fs::remove_file(root.join("mmm.toml"));

    // 5. Corrupt baseline JSON -> MUST exit 1 (never silently ACCEPT as missing baseline)
    let corrupt_path = root.join("corrupt_baseline.json");
    fs::write(&corrupt_path, "{ not valid json").unwrap();
    let corrupt_res = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--baseline",
        corrupt_path.to_str().unwrap(),
        "--verify-cmd",
        "true",
    ]);
    assert_eq!(corrupt_res.status.code(), Some(1));

    // 6. Legacy v0.1.0 baseline JSON (no state_metrics field) -> State axis is null/unknown, no false reject
    let legacy_path = root.join("legacy_baseline.json");
    let current_snap_txt = fs::read_to_string(root.join(".mmm/baseline.json")).unwrap();
    let mut legacy_val: serde_json::Value = serde_json::from_str(&current_snap_txt).unwrap();
    legacy_val.as_object_mut().unwrap().remove("state_metrics");
    legacy_val.as_object_mut().unwrap().remove("schema_version");
    legacy_val.as_object_mut().unwrap().remove("config_hash");
    legacy_val.as_object_mut().unwrap().remove("rule_catalog_hash");
    fs::write(&legacy_path, serde_json::to_string_pretty(&legacy_val).unwrap()).unwrap();
    let legacy_res = run_mmm(&[
        "verify",
        root.to_str().unwrap(),
        "--no-git",
        "--baseline",
        legacy_path.to_str().unwrap(),
        "--verify-cmd",
        "true",
    ]);
    assert!(
        legacy_res.status.success(),
        "legacy baseline should be accepted gracefully, stdout={}",
        String::from_utf8_lossy(&legacy_res.stdout)
    );
    let lv: serde_json::Value = serde_json::from_slice(&legacy_res.stdout).unwrap();
    assert_eq!(lv["decision"], "ACCEPT");
    assert!(lv["delta"]["axes"]["state"].is_null());
}

#[test]
fn check_prioritizes_axes_and_filters_by_axis_with_field_flows() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("app/services")).unwrap();
    fs::create_dir_all(root.join("app/jobs")).unwrap();

    // 1. State (shared + instance with clear writers/readers)
    fs::write(
        root.join("app/services/stateful_billing.rb"),
        r#"class StatefulBilling
  def initialize(items)
    @items = items
  end

  def run
    $BILLING_AUDIT = :started
    compute_subtotal
    format_invoice
  end

  private

  def compute_subtotal
    @subtotal = @items.sum
    @notes = []
    @notes << :computed
  end

  def format_invoice
    [@subtotal, @notes.size]
  end
end
"#,
    )
    .unwrap();

    // 2. Coupling (cross-layer cycle: job <-> service)
    fs::write(
        root.join("app/jobs/sync_job.rb"),
        r#"class SyncJob
  def perform
    SyncService.new.call
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/services/sync_service.rb"),
        r#"class SyncService
  def call
    SyncJob.new.perform
  end
end
"#,
    )
    .unwrap();

    // 3. Complexity (high cognitive complexity -> Error severity) + Code (exact cross-file clone)
    let clone_body = r#"  def shared_formula(a, b, c)
    x = a + b
    y = b + c
    z = x * y
    w = z + a
    u = w - b
    v = u + c
    r = v * 2
    r + x + y
  end"#;
    fs::write(
        root.join("app/services/complex_a.rb"),
        format!(
            r#"class ComplexA
  def gnarly(a, b, c, d, e, f)
    acc = 0
    if a
      if b
        if c
          if d
            if e
              acc += 1 if f
              acc += 2 if a
              acc += 3 if b
            end
          end
        end
      end
    end
    acc
  end

{clone_body}
end
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("app/services/complex_b.rb"),
        format!("class ComplexB\n{clone_body}\nend\n"),
    )
    .unwrap();

    let out = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--limit",
        "100",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();

    // Axis order MUST be strictly monotonic: state -> coupling -> complexity -> code
    let axis_rank = |a: &str| match a {
        "correctness" => 5,
        "state" => 4,
        "coupling" => 3,
        "complexity" => 2,
        "code" => 1,
        _ => 0,
    };
    let ranks: Vec<u8> = findings
        .iter()
        .map(|f| axis_rank(f["axis"].as_str().unwrap()))
        .collect();
    assert!(
        ranks.windows(2).all(|w| w[0] >= w[1]),
        "findings must be ordered Correctness > State > Coupling > Complexity > Code, got axes: {:?}",
        findings
            .iter()
            .map(|f| (f["axis"].as_str(), f["rule_id"].as_str(), f["severity"].as_str()))
            .collect::<Vec<_>>()
    );
    assert_eq!(findings[0]["axis"], "state");

    // Clone severity MUST be warning/info (never error), with conditional fix_hint
    let clone_f = findings
        .iter()
        .find(|f| f["rule_id"] == "cross-file-duplicate-ast")
        .expect("expected clone finding");
    assert_eq!(clone_f["severity"], "warning");
    assert!(
        clone_f["fix_hint"]
            .as_str()
            .unwrap()
            .contains("ONLY if doing so does not increase State, Coupling, or Complexity")
    );

    // Instance state finding MUST expose exact per-field writers & readers in metrics.field_flows
    let inst_f = findings
        .iter()
        .find(|f| f["rule_id"] == "mutable-instance-state")
        .expect("expected mutable-instance-state");
    let flows = inst_f["metrics"]["field_flows"].as_array().unwrap();
    let sub_flow = flows
        .iter()
        .find(|ff| ff["field"] == "@subtotal")
        .expect("expected @subtotal flow");
    assert_eq!(sub_flow["writers"], serde_json::json!(["compute_subtotal"]));
    assert_eq!(sub_flow["readers"], serde_json::json!(["format_invoice"]));

    // next_actions MUST prioritize --axis state
    let actions = v["next_actions"].as_array().unwrap();
    assert!(
        actions.iter().any(|a| a["id"] == "focus_state_axis"),
        "expected focus_state_axis next action, got: {actions:?}"
    );

    // --axis state filter returns ONLY state findings
    let state_out = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--axis",
        "state",
    ]);
    assert!(state_out.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&state_out.stdout).unwrap();
    let sf = sv["findings"].as_array().unwrap();
    assert_eq!(sf.len(), 2);
    assert!(sf.iter().all(|f| f["axis"] == "state"));
}

#[test]
fn verify_policy_a_article_tradeoffs_and_guardrails() {
    // --- Scenario 1A: Rule 1 (State↓, Acyclic Coupling↑ / Queue isolation) -> ACCEPT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(
            root.join("app/services/order_processor.rb"),
            r#"class OrderProcessor
  def initialize
    @queue = []
    @total = 0
    @errors = []
  end

  def enqueue(item)
    @queue << item
    @total = @total + item
  end

  def drain
    item = @queue.shift
    @errors << :empty if item.nil?
    item
  end

  def summary
    [@total, @errors]
  end
end
"#,
        )
        .unwrap();

        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        // Move @queue out to dedicated JobQueue (max_cross_method_fields_per_class: 3 -> 2, internal_edges: 0 -> 1)
        fs::write(
            root.join("app/services/job_queue.rb"),
            r#"class JobQueue
  def initialize
    @items = []
  end

  def enqueue(item)
    @items << item
  end

  def dequeue
    @items.shift
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/services/order_processor.rb"),
            r#"class OrderProcessor
  def initialize(queue = JobQueue.new)
    @queue = queue
    @total = 0
    @errors = []
  end

  def enqueue(item)
    @queue.enqueue(item)
    @total = @total + item
  end

  def drain
    item = @queue.dequeue
    @errors << :empty if item.nil?
    item
  end

  def summary
    [@total, @errors]
  end
end
"#,
        )
        .unwrap();

        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(
            res.status.success(),
            "Rule 1 queue isolation must ACCEPT, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "ACCEPT");
        assert_eq!(v["decision_rule"], "traded:state->coupling,complexity,code");
        assert_eq!(
            v["delta"]["axes"]["state"]["max_cross_method_fields_per_class"],
            -1
        );
        assert!(v["delta"]["axes"]["coupling"]["internal_edges"].as_i64().unwrap() > 0);
    }

    // --- Scenario 1B: State visibility demotion ($global -> @ivar) -> ACCEPT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(
            root.join("app/services/counter.rb"),
            r#"class Counter
  def bump(n)
    $GLOBAL_VAL = ($GLOBAL_VAL || 0) + n
  end

  def current
    $GLOBAL_VAL
  end
end
"#,
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(
            root.join("app/services/counter.rb"),
            r#"class Counter
  def initialize
    @val = 0
  end

  def bump(n)
    @val = @val + n
  end

  def current
    @val
  end
end
"#,
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(
            res.status.success(),
            "Demoting $global to @ivar must ACCEPT, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "ACCEPT");
        assert!(v["delta"]["axes"]["state"]["shared_write_sites"].as_i64().unwrap() < 0);
    }

    // --- Scenario 2: Rule 2 (Coupling↓, modest Complexity/Code↑ within threshold) -> ACCEPT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();
        fs::create_dir_all(root.join("app/jobs")).unwrap();

        fs::write(
            root.join("app/jobs/dispatch_job.rb"),
            r#"class DispatchJob
  def perform(flag)
    DispatchService.new.run(flag)
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/services/dispatch_service.rb"),
            r#"class DispatchService
  def run(flag)
    return DispatchJob.new.perform(false) if flag
    :done
  end
end
"#,
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        // Break cycle by handling retry locally (adds modest branching below threshold)
        fs::write(
            root.join("app/services/dispatch_service.rb"),
            r#"class DispatchService
  def run(flag)
    if flag
      step_one = :retry
      step_one == :retry ? :retried : :done
    else
      :done
    end
  end
end
"#,
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(
            res.status.success(),
            "Rule 2 cycle break with modest complexity increase must ACCEPT, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "ACCEPT");
        assert_eq!(v["decision_rule"], "traded:coupling->complexity,code");
        assert!(v["delta"]["axes"]["coupling"]["dependency_cycle_files"].as_i64().unwrap() < 0);
    }

    // --- Scenario 3: Rule 3 (Sandi Metz Wrong Abstraction: Complexity↓, Clone/Code↑) -> ACCEPT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(
            root.join("app/services/report_a.rb"),
            r#"class ReportA
  def compute(mode, a, b, c, d, e)
    res = a + b
    if mode == :a
      if a > 0
        if b > 0
          res += c if d
          res += d if e
        end
      end
    elsif mode == :b
      if c > 0
        if d > 0
          res += a if e
          res += b if a > 1
        end
      end
    end
    res + b + c
  end
end
"#,
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        // Un-abstract into two clean, duplicated use-case files -> Complexity drops sharply, 1 clone cluster appears
        let simple_dup = r#"  def compute(a, b, c)
    x = a + b
    y = b + c
    z = x * y
    w = z + a
    u = w - b
    v = u + c
    r = v * 2
    r + x + y
  end"#;
        fs::write(
            root.join("app/services/report_a.rb"),
            format!("class ReportA\n{simple_dup}\nend\n"),
        )
        .unwrap();
        fs::write(
            root.join("app/services/report_b.rb"),
            format!("class ReportB\n{simple_dup}\nend\n"),
        )
        .unwrap();

        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(
            res.status.success(),
            "Rule 3 complexity-reducing duplication must ACCEPT, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "ACCEPT");
        assert_eq!(v["decision_rule"], "traded:complexity->code");
        assert!(v["delta"]["axes"]["complexity"]["cognitive_sum"].as_i64().unwrap() < 0);
        assert!(v["delta"]["axes"]["code"]["clone_clusters"].as_i64().unwrap() > 0);
    }

    // --- Scenario 4A: Unjustified copy-paste clone (no higher-axis improvement) -> REJECT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        let body = r#"  def calc(a, b, c)
    x = a + b
    y = b + c
    z = x * y
    w = z + a
    u = w - b
    v = u + c
    r = v * 2
    r + x + y
  end"#;
        fs::write(
            root.join("app/services/one.rb"),
            format!("class One\n{body}\nend\n"),
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        // Copy-paste into two.rb without improving State, Coupling, or Complexity
        fs::write(
            root.join("app/services/two.rb"),
            format!("class Two\n{body}\nend\n"),
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:clone_regression");
        assert!(v["next_actions"][0]["command"].as_str().unwrap().contains("--axis code"));
    }

    // --- Scenario 4B: Rule 4 (DRYing code by adding acyclic Coupling) -> REJECT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        let body = r#"  def calc(a, b, c)
    x = a + b
    y = b + c
    z = x * y
    w = z + a
    u = w - b
    v = u + c
    r = v * 2
    r + x + y
  end"#;
        fs::write(
            root.join("app/services/one.rb"),
            format!("class One\n{body}\nend\n"),
        )
        .unwrap();
        fs::write(
            root.join("app/services/two.rb"),
            format!("class Two\n{body}\nend\n"),
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        // Deduplicate into SharedCalc (Code↓, Coupling internal_edges 0 -> 2, max_fan_out 0 -> 1)
        fs::write(
            root.join("app/services/shared_calc.rb"),
            format!("class SharedCalc\n{body}\nend\n"),
        )
        .unwrap();
        fs::write(
            root.join("app/services/one.rb"),
            "class One\n  def calc(a, b, c)\n    SharedCalc.new.calc(a, b, c)\n  end\nend\n",
        )
        .unwrap();
        fs::write(
            root.join("app/services/two.rb"),
            "class Two\n  def calc(a, b, c)\n    SharedCalc.new.calc(a, b, c)\n  end\nend\n",
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:coupling_regression");
        assert_eq!(v["modular_mirage_regression_detected"], true);
        assert!(v["next_actions"][0]["command"].as_str().unwrap().contains("--axis coupling"));
    }

    // --- Scenario 5: SCC-merge anti-gaming (2x 2-file SCCs -> 1x 4-file SCC) -> REJECT ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(root.join("app/services/alpha.rb"), "class Alpha\n  def run; Beta.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/beta.rb"), "class Beta\n  def run; Alpha.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/gamma.rb"), "class Gamma\n  def run; Delta.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/delta.rb"), "class Delta\n  def run; Gamma.new; end\nend\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        // Merge both 2-file SCCs into one 4-file SCC: dependency_cycles 2->1, dependency_cycle_files 4->4, edges 4->6
        fs::write(root.join("app/services/beta.rb"), "class Beta\n  def run; Alpha.new; Gamma.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/delta.rb"), "class Delta\n  def run; Gamma.new; Alpha.new; end\nend\n").unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:coupling_regression");
        assert_eq!(v["delta"]["axes"]["coupling"]["dependency_cycles"], -1);
        assert_eq!(v["delta"]["axes"]["coupling"]["dependency_cycle_files"], 0);
    }

    // --- Scenario 6: Non-Ruby scope transparency ---
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(root.join("ok.ts"), "export function add(a: number, b: number) { return a + b; }\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(res.status.success());
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        let reasons = v["reasons"].as_array().unwrap();
        assert!(
            reasons
                .iter()
                .any(|r| r.as_str().unwrap_or("").contains("State axis is unmeasured")),
            "expected explicit non-Ruby scope note in reasons: {reasons:?}"
        );
    }
}

#[test]
fn verify_hardening_regression_guards() {
    // 1. Cross-layer SCC merge (2x 2-file job<->service SCCs -> 1x 4-file cross-layer SCC) -> REJECT
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/jobs")).unwrap();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(root.join("app/jobs/alpha_job.rb"), "class AlphaJob\n  def perform; AlphaService.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/alpha_service.rb"), "class AlphaService\n  def run; AlphaJob.new; end\nend\n").unwrap();
        fs::write(root.join("app/jobs/beta_job.rb"), "class BetaJob\n  def perform; BetaService.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/beta_service.rb"), "class BetaService\n  def run; BetaJob.new; end\nend\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(root.join("app/services/alpha_service.rb"), "class AlphaService\n  def run; AlphaJob.new; BetaJob.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/beta_service.rb"), "class BetaService\n  def run; BetaJob.new; AlphaJob.new; end\nend\n").unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:coupling_regression");
        assert_eq!(v["delta"]["axes"]["coupling"]["cross_layer_cycles"], -1);
        assert_eq!(v["delta"]["axes"]["coupling"]["cross_layer_cycle_files"], 0);
    }

    // 2. Reopening the same Ruby class across 2 files MUST NOT reduce max_cross_method_fields_per_class
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(
            root.join("app/services/order_processor.rb"),
            r#"class OrderProcessor
  def step_a; @a = 1; @b = 2; end
  def read_a; [@a, @b]; end
  def step_c; @c = 3; @d = 4; end
  def read_c; [@c, @d]; end
end
"#,
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(
            root.join("app/services/order_processor.rb"),
            "class OrderProcessor\n  def step_a; @a = 1; @b = 2; end\n  def read_a; [@a, @b]; end\nend\n",
        )
        .unwrap();
        fs::write(
            root.join("app/services/order_processor_part2.rb"),
            "class OrderProcessor\n  def step_c; @c = 3; @d = 4; end\n  def read_c; [@c, @d]; end\n  def extra_line; x = 1; y = 2; x + y; end\nend\n",
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(
            v["delta"]["axes"]["state"]["max_cross_method_fields_per_class"],
            0,
            "reopened class must merge fields by owner name"
        );
    }

    // 3. State demotion conservation bound: deleting 1 $global while adding 3 class-level @ivar writes -> REJECT
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        fs::write(
            root.join("app/services/cache.rb"),
            "class Cache\n  def bump; $HITS = 1; end\nend\n",
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(
            root.join("app/services/cache.rb"),
            "class Cache\n  def self.bump; @a = 1; @b = 2; @c = 3; end\nend\n",
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:state_regression");
    }

    // 4. Complexity symbol-offset anti-gaming: simplifying method B while introducing new complex method C -> REJECT
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();

        let gnarly = |name: &str| {
            format!(
                r#"  def {name}(a, b, c, d, e)
    acc = 0
    if a
      if b
        if c
          if d
            acc += 1 if e
            acc += 2 if a
          end
        end
      end
    end
    acc
  end"#
            )
        };
        fs::write(
            root.join("app/services/engine.rb"),
            format!(
                "class Engine\n{}\n{}\n  def method_c(x); x + 1; end\nend\n",
                gnarly("method_a"),
                gnarly("method_b")
            ),
        )
        .unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(
            root.join("app/services/engine.rb"),
            format!(
                "class Engine\n{}\n  def method_b(x); x + 1; end\n{}\nend\n",
                gnarly("method_a"),
                gnarly("method_c")
            ),
        )
        .unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:complexity_regression");
    }

    // 5. Non-Ruby v3 baseline + newly added Ruby file with $GLOBAL = [] -> REJECT (State regression)
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(root.join("ok.ts"), "export function add(a: number, b: number) { return a + b; }\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(root.join("leak.rb"), "class Leak\n  def run; $GLOBAL = []; end\nend\n").unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:state_regression");
    }

    // 6. --no-git mismatch vs baseline -> REJECT (integrity)
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(root.join("ok.rb"), "class Ok\n  def run; 1; end\nend\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap()]).status.success());
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:integrity");
    }

    // 7. State improvement + newly introduced cycle -> REJECT with --axis coupling next_action
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();
        fs::write(root.join("app/services/alpha.rb"), "class Alpha\n  def run; $STATE = 1; end\nend\n").unwrap();
        fs::write(root.join("app/services/beta.rb"), "class Beta\n  def run; 2; end\nend\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());

        fs::write(root.join("app/services/alpha.rb"), "class Alpha\n  def run; Beta.new; end\nend\n").unwrap();
        fs::write(root.join("app/services/beta.rb"), "class Beta\n  def run; Alpha.new; end\nend\n").unwrap();
        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert_eq!(res.status.code(), Some(2));
        let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(v["decision"], "REJECT");
        assert_eq!(v["decision_rule"], "rejected:state_tradeoff_cycle");
        assert!(v["next_actions"][0]["command"].as_str().unwrap().contains("--axis coupling"));
    }

    // 8. Pagination next_action preserves --axis filter
    {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sample_ruby_app");
        let out = run_mmm(&[
            "check",
            sample.to_str().unwrap(),
            "--no-git",
            "--axis",
            "complexity",
            "--limit",
            "1",
        ]);
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let page_action = v["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "fetch_next_page")
            .expect("expected fetch_next_page");
        assert!(
            page_action["command"]
                .as_str()
                .unwrap()
                .contains("--axis complexity"),
            "fetch_next_page must preserve --axis filter: {page_action:?}"
        );
    }

    // 9. Schema v2 baseline compatibility emits explicit migration note and accepts gracefully
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(root.join("ok.rb"), "class Ok\n  def run; 1; end\nend\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());
        let snap_path = root.join(".mmm/baseline.json");
        let mut v2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&snap_path).unwrap()).unwrap();
        v2["schema_version"] = serde_json::json!(2);
        fs::write(&snap_path, serde_json::to_string_pretty(&v2).unwrap()).unwrap();

        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(res.status.success());
        let out: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(out["decision"], "ACCEPT");
        assert!(
            out["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap_or("").contains("schema v2")),
            "expected explicit v2 migration note: {:?}",
            out["reasons"]
        );
    }
}

#[test]
fn rubydex_resolves_value_constants_lexical_scoping_and_excludes_namespace_shells() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // 1. Cross-layer cycle via VALUE constant (`TokensController::SCOPE`) — missed by Zeitwerk heuristics,
    //    caught accurately by Rubydex constant resolution.
    fs::create_dir_all(root.join("app/controllers/api")).unwrap();
    fs::create_dir_all(root.join("app/serializers/api")).unwrap();
    fs::write(
        root.join("app/controllers/api/tokens_controller.rb"),
        r#"module Api
  class TokensController
    SCOPE = "read:tokens"

    def create
      Api::TokenSerializer.new.render
    end
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/serializers/api/token_serializer.rb"),
        r#"module Api
  class TokenSerializer
    def render
      { scope: Api::TokensController::SCOPE }
    end
  end
end
"#,
    )
    .unwrap();

    // 2. Lexical scoping disambiguation: `module Ledger; class Entry < Record` MUST resolve to
    //    `Ledger::Record`, NOT top-level `::Record`, so `app/models/record.rb` does NOT form a false cycle!
    fs::create_dir_all(root.join("app/models/ledger")).unwrap();
    fs::write(
        root.join("app/models/record.rb"),
        r#"class Record
  def entry_class
    Ledger::Entry
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/models/ledger/record.rb"),
        r#"module Ledger
  class Record
    def execute
      raise NotImplementedError
    end
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/models/ledger/entry.rb"),
        r#"module Ledger
  class Entry < Record
    def execute
      42
    end
  end
end
"#,
    )
    .unwrap();

    // 3. Pure class namespace shell exclusion: `class Report; class Monthly; ...; end; end`
    //    must NOT make `report/monthly.rb` a dependency target of references to `Report`.
    fs::create_dir_all(root.join("app/models/report")).unwrap();
    fs::create_dir_all(root.join("app/services")).unwrap();
    fs::write(
        root.join("app/models/report.rb"),
        r#"class Report
  def title
    "summary"
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/models/report/monthly.rb"),
        r#"class Report
  class Monthly
    def export
      ReportExporter.run
    end
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/services/report_exporter.rb"),
        r#"class ReportExporter
  def self.run
    Report.new.title
  end
end
"#,
    )
    .unwrap();

    let out = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--limit",
        "100",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();

    let cycles: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "dependency-cycle")
        .collect();

    // Must detect ONLY the real cross-layer controller <-> serializer cycle via ::SCOPE
    assert_eq!(
        cycles.len(),
        1,
        "expected exactly 1 real cycle (tokens_controller <-> token_serializer), got: {cycles:#?}"
    );
    let members: Vec<&str> = cycles[0]["metrics"]["cycle_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    assert_eq!(
        members,
        vec![
            "app/controllers/api/tokens_controller.rb",
            "app/serializers/api/token_serializer.rb"
        ]
    );
    assert_eq!(cycles[0]["metrics"]["cross_layer"], true);

    // Must NOT flag `Ledger::Record#execute` (`raise NotImplementedError`) as ai-slop-stub because
    // Rubydex resolved `Ledger::Entry < Record` to `app/models/ledger/record.rb`.
    let stubs: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "ai-slop-stub")
        .collect();
    assert!(
        stubs.is_empty(),
        "expected abstract inherited Ledger::Record#execute to be exempt from ai-slop-stub, got: {stubs:#?}"
    );
}

#[test]
fn phase2_cross_file_mutable_state_detects_mixin_inheritance_and_reopened_couplings() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // 1. Mixin <-> Host implicit @ivar coupling (Admin::Closure + DepositTerminable sharing @callbacks)
    fs::create_dir_all(root.join("app/models/admin/closure")).unwrap();
    fs::write(
        root.join("app/models/admin/closure/deposit_terminable.rb"),
        r#"module Admin
  class Closure
    module DepositTerminable
      def cancel_deposits!
        @callbacks << :cancel_deposit
      end
    end
  end
end
"#,
    )
    .unwrap();
    // Clean memoizing concern whose @memo_client is NEVER directly touched by host -> must NOT flag
    fs::write(
        root.join("app/models/admin/closure/clean_memo.rb"),
        r#"module Admin
  class Closure
    module CleanMemo
      def memo_client
        @memo_client ||= Object.new
      end
    end
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/models/admin/closure.rb"),
        r#"module Admin
  class Closure
    include DepositTerminable
    include CleanMemo

    def initialize
      @callbacks = []
    end

    def run!
      cancel_deposits!
      memo_client
      @callbacks.each(&:to_s)
    end
  end
end
"#,
    )
    .unwrap();

    // 2. Superclass <-> Subclass post-ctor @ivar flow (BaseLoader <-> FileLoader sharing @rows;
    //    init-only @source read by subclass must NOT flag!)
    fs::create_dir_all(root.join("app/lib/loaders")).unwrap();
    fs::write(
        root.join("app/lib/loaders/base_loader.rb"),
        r#"module Loaders
  class BaseLoader
    def initialize(source)
      @source = source
      @rows = []
    end

    def each_row
      @rows.each { |r| r }
    end
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/lib/loaders/file_loader.rb"),
        r#"module Loaders
  class FileLoader < BaseLoader
    def load!
      @rows = [@source]
    end
  end
end
"#,
    )
    .unwrap();

    // 3. Reopened substantive class sharing post-ctor @stage across 2 files
    //    (pure namespace shell `class Pipeline; class Helper; end; end` must NOT trigger!)
    fs::create_dir_all(root.join("app/services/pipeline")).unwrap();
    fs::write(
        root.join("app/services/pipeline.rb"),
        r#"class Pipeline
  def start
    @stage = :started
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/services/pipeline_ext.rb"),
        r#"class Pipeline
  def current_stage
    @stage
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/services/pipeline/helper.rb"),
        r#"class Pipeline
  class Helper
    def help
      1
    end
  end
end
"#,
    )
    .unwrap();

    // 4. View-layer Controller + Concern sharing @current_user must stay exempt
    fs::create_dir_all(root.join("app/controllers/concerns")).unwrap();
    fs::write(
        root.join("app/controllers/concerns/authenticatable.rb"),
        r#"module Authenticatable
  def authenticate!
    @current_user = :user
  end
end
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/controllers/orders_controller.rb"),
        r#"class OrdersController
  include Authenticatable

  def index
    @current_user
  end
end
"#,
    )
    .unwrap();

    let out = run_mmm(&[
        "check",
        root.to_str().unwrap(),
        "--no-git",
        "--lang",
        "ruby",
        "--axis",
        "state",
        "--limit",
        "100",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    let cf: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "cross-file-mutable-state")
        .collect();

    assert_eq!(
        cf.len(),
        3,
        "expected exactly 3 cross-file-mutable-state findings (mixin, inheritance, reopened), got: {cf:#?}"
    );
    assert_eq!(v["summary"]["state_metrics"]["cross_file_ivar_couplings"], 3);

    assert!(cf.iter().any(|f| {
        f["metrics"]["coupling_kind"] == "mixin_host_ivar_coupling"
            && f["metrics"]["owner"] == "Admin::Closure"
            && f["metrics"]["peer_owner"] == "Admin::Closure::DepositTerminable"
            && f["metrics"]["fields"] == serde_json::json!(["@callbacks"])
    }));
    assert!(cf.iter().any(|f| {
        f["metrics"]["coupling_kind"] == "inheritance_ivar_coupling"
            && f["metrics"]["owner"] == "Loaders::FileLoader"
            && f["metrics"]["peer_owner"] == "Loaders::BaseLoader"
            && f["metrics"]["fields"] == serde_json::json!(["@rows"])
    }));
    assert!(cf.iter().any(|f| {
        f["metrics"]["coupling_kind"] == "reopened_class_ivar_flow"
            && f["metrics"]["owner"] == "Pipeline"
            && f["metrics"]["fields"] == serde_json::json!(["@stage"])
    }));
}

#[test]
fn phase3_multilevel_inheritance_class_attribute_mutation_and_verify_v4() {
    // 1. Multi-level inheritance + transitive mixin abstract exemption + inherited class_attribute mutation
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("app/lib/jobs")).unwrap();
        fs::write(
            root.join("app/lib/jobs/root_job.rb"),
            r#"module Jobs
  class RootJob
    class_attribute :handlers, default: [].freeze

    def run
      raise NotImplementedError
    end
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/lib/jobs/mid_job.rb"),
            r#"module Jobs
  class MidJob < RootJob
    def log_start
      "start"
    end
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/lib/jobs/leaf_job.rb"),
            r#"module Jobs
  class LeafJob < MidJob
    handlers << :audit

    def run
      :ok
    end
  end
end
"#,
        )
        .unwrap();
        // Transitive mixin: LeafMixin <- MidMixin <- Consumer
        fs::write(
            root.join("app/lib/jobs/leaf_mixin.rb"),
            r#"module Jobs
  module LeafMixin
    def hook
      raise NotImplementedError
    end
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/lib/jobs/mid_mixin.rb"),
            r#"module Jobs
  module MidMixin
    include LeafMixin
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/lib/jobs/consumer.rb"),
            r#"module Jobs
  class Consumer
    include MidMixin

    def hook
      :done
    end
  end
end
"#,
        )
        .unwrap();

        let out = run_mmm(&[
            "check",
            root.to_str().unwrap(),
            "--no-git",
            "--lang",
            "ruby",
            "--limit",
            "100",
        ]);
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let findings = v["findings"].as_array().unwrap();

        // Both multi-level inherited RootJob#run and transitively mixed-in LeafMixin#hook are exempt
        assert!(
            !findings.iter().any(|f| f["rule_id"] == "ai-slop-stub"),
            "expected multi-level inherited and transitive mixin abstract methods to be exempt, got: {findings:#?}"
        );

        // LeafJob mutating RootJob's class_attribute :handlers in place MUST be flagged as shared-mutable-state
        let ca_mut = findings
            .iter()
            .find(|f| {
                f["rule_id"] == "shared-mutable-state"
                    && f["metrics"]["state_kind"] == "inherited_class_attribute_mutation"
            })
            .unwrap_or_else(|| panic!("expected inherited_class_attribute_mutation, got: {findings:#?}"));
        assert_eq!(ca_mut["metrics"]["declared_on"], "Jobs::RootJob");
        assert_eq!(ca_mut["metrics"]["slot"], "class_attribute:handlers");
        assert_eq!(ca_mut["location"]["file"], "app/lib/jobs/leaf_job.rb");
    }

    // 2. Verify v4 rejects hiding instance state by splitting into a Concern sharing @ivar,
    //    and accepts eliminating a cross-file Concern @ivar coupling.
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/services")).unwrap();
        fs::write(
            root.join("app/services/order_processor.rb"),
            r#"class OrderProcessor
  def compute
    @total = 100
  end

  def render
    @total.to_s
  end
end
"#,
        )
        .unwrap();

        let snap = run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]);
        assert!(snap.status.success());
        let sv: serde_json::Value = serde_json::from_slice(&snap.stdout).unwrap();
        assert_eq!(sv["schema_version"], 4);

        // Attempt to hide @total by splitting `compute` into a Concern -> cross_file_ivar_couplings 0 -> 1 -> REJECT!
        fs::write(
            root.join("app/services/order_compute.rb"),
            r#"module OrderCompute
  def compute
    @total = 100
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/services/order_processor.rb"),
            r#"class OrderProcessor
  include OrderCompute

  def render
    @total.to_s
  end
end
"#,
        )
        .unwrap();

        let rej = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(!rej.status.success(), "splitting into a stateful Concern must be REJECTED");
        let rv: serde_json::Value = serde_json::from_slice(&rej.stdout).unwrap();
        assert_eq!(rv["decision"], "REJECT");
        assert_eq!(rv["delta"]["axes"]["state"]["cross_file_ivar_couplings"], 1);

        // Now re-snapshot the Concern-coupled state, then eliminate cross-file @total sharing -> ACCEPT!
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());
        fs::write(
            root.join("app/services/order_compute.rb"),
            r#"module OrderCompute
  def compute
    100
  end
end
"#,
        )
        .unwrap();
        fs::write(
            root.join("app/services/order_processor.rb"),
            r#"class OrderProcessor
  include OrderCompute

  def render
    compute.to_s
  end
end
"#,
        )
        .unwrap();

        let acc = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(acc.status.success(), "eliminating cross-file Concern @ivar coupling must be ACCEPTED");
        let av: serde_json::Value = serde_json::from_slice(&acc.stdout).unwrap();
        assert_eq!(av["decision"], "ACCEPT");
        assert_eq!(av["delta"]["axes"]["state"]["cross_file_ivar_couplings"], -1);
    }

    // 3. Schema v3 baseline compatibility emits explicit migration note and accepts gracefully
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(root.join("ok.rb"), "class Ok\n  def run; 1; end\nend\n").unwrap();
        assert!(run_mmm(&["snapshot", root.to_str().unwrap(), "--no-git"]).status.success());
        let snap_path = root.join(".mmm/baseline.json");
        let mut v3: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&snap_path).unwrap()).unwrap();
        v3["schema_version"] = serde_json::json!(3);
        fs::write(&snap_path, serde_json::to_string_pretty(&v3).unwrap()).unwrap();

        let res = run_mmm(&["verify", root.to_str().unwrap(), "--no-git", "--verify-cmd", "true"]);
        assert!(res.status.success());
        let out: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(out["decision"], "ACCEPT");
        assert!(
            out["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.as_str().unwrap_or("").contains("schema v3")),
            "expected explicit v3 migration note: {:?}",
            out["reasons"]
        );
    }
}


