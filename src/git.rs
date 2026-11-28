use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct DiffScope {
    /// Relative path -> changed 1-indexed line numbers (empty set means whole file changed/added)
    pub changed_lines: HashMap<String, BTreeSet<usize>>,
}

impl DiffScope {
    pub fn contains_span(&self, rel_path: &str, start_line: usize, end_line: usize) -> bool {
        let Some(lines) = self.changed_lines.get(rel_path) else {
            return false;
        };
        if lines.is_empty() {
            return true;
        }
        lines.range(start_line..=end_line).next().is_some()
    }

    pub fn touches_file(&self, rel_path: &str) -> bool {
        self.changed_lines.contains_key(rel_path)
    }
}

#[derive(Debug, Clone)]
pub struct CoChangePair {
    pub file_a: String,
    pub file_b: String,
    pub co_commits: usize,
    pub total_a: usize,
    pub total_b: usize,
    pub coupling_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct GitHistorySignals {
    pub commits_scanned: usize,
    pub co_changes: Vec<CoChangePair>,
    pub file_churn_commits: BTreeMap<String, usize>,
}

pub fn is_git_repo(root: &Path) -> bool {
    Command::new("git")
        .args(["rev-parse", "--is-inside-work-tree"])
        .current_dir(root)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn collect_diff_scope(root: &Path, base: Option<&str>) -> Result<DiffScope, String> {
    let mut scope = DiffScope::default();
    if !is_git_repo(root) {
        return Err("target directory is not inside a git repository (required for --diff)".to_string());
    }

    let mut args = vec!["diff", "--unified=0", "--no-color"];
    let base_ref;
    if let Some(b) = base {
        if !b.is_empty() {
            base_ref = b.to_string();
            args.push(&base_ref);
        }
    }

    let output = Command::new("git")
        .args(&args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run git diff: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git diff failed: {}", stderr.trim()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_unified_diff(&stdout, &mut scope);

    // Also include untracked files when diffing working tree (base is None)
    if base.is_none() {
        if let Ok(untracked) = Command::new("git")
            .args(["ls-files", "--others", "--exclude-standard"])
            .current_dir(root)
            .output()
        {
            if untracked.status.success() {
                for line in String::from_utf8_lossy(&untracked.stdout).lines() {
                    let p = line.trim();
                    if !p.is_empty() {
                        scope.changed_lines.entry(p.to_string()).or_default();
                    }
                }
            }
        }
    }

    Ok(scope)
}

fn parse_unified_diff(diff_text: &str, scope: &mut DiffScope) {
    let mut current_file: Option<String> = None;
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            current_file = Some(rest.trim().to_string());
            scope.changed_lines.entry(rest.trim().to_string()).or_default();
        } else if line.starts_with("@@ ") {
            if let Some(file) = &current_file {
                // Parse `@@ -old,cnt +new_start,new_cnt @@`
                if let Some(plus_part) = line.split('+').nth(1) {
                    let range_part = plus_part.split_whitespace().next().unwrap_or("");
                    let mut parts = range_part.split(',');
                    if let Ok(start) = parts.next().unwrap_or("0").parse::<usize>() {
                        let count = parts
                            .next()
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(1);
                        let entry = scope.changed_lines.entry(file.clone()).or_default();
                        if count == 0 {
                            if start > 0 {
                                entry.insert(start);
                            }
                        } else {
                            for l in start..(start + count) {
                                entry.insert(l);
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn collect_git_history(root: &Path, max_commits: usize) -> Option<GitHistorySignals> {
    if !is_git_repo(root) {
        return None;
    }

    let output = Command::new("git")
        .args([
            "log",
            &format!("-n{max_commits}"),
            "--name-only",
            "--pretty=format:---COMMIT---",
        ])
        .current_dir(root)
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut file_commits: BTreeMap<String, usize> = BTreeMap::new();
    let mut pair_commits: HashMap<(String, String), usize> = HashMap::new();
    let mut commits_scanned = 0usize;

    for block in stdout.split("---COMMIT---") {
        let mut files: Vec<String> = block
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        files.sort();
        files.dedup();
        if files.is_empty() {
            continue;
        }
        commits_scanned += 1;

        // Ignore huge mechanical commits (> 20 files) for co-change noise suppression
        for f in &files {
            *file_commits.entry(f.clone()).or_insert(0) += 1;
        }
        if files.len() <= 20 {
            for i in 0..files.len() {
                for j in (i + 1)..files.len() {
                    let key = (files[i].clone(), files[j].clone());
                    *pair_commits.entry(key).or_insert(0) += 1;
                }
            }
        }
    }

    let mut co_changes = Vec::new();
    for ((a, b), co) in pair_commits {
        if co < 3 {
            continue;
        }
        let total_a = *file_commits.get(&a).unwrap_or(&co);
        let total_b = *file_commits.get(&b).unwrap_or(&co);
        let denom = total_a.min(total_b).max(1) as f64;
        let ratio = (co as f64) / denom;
        if ratio >= 0.6 {
            co_changes.push(CoChangePair {
                file_a: a,
                file_b: b,
                co_commits: co,
                total_a,
                total_b,
                coupling_ratio: ratio,
            });
        }
    }
    co_changes.sort_by(|x, y| {
        y.coupling_ratio
            .partial_cmp(&x.coupling_ratio)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| y.co_commits.cmp(&x.co_commits))
    });

    Some(GitHistorySignals {
        commits_scanned,
        co_changes,
        file_churn_commits: file_commits,
    })
}
