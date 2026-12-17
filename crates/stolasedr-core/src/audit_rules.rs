//! Declarative audit checks loaded from TOML files.
//!
//! The built-in checks in [`crate::audit`] cover the basics. Further checks
//! (web servers, PHP, databases, containers, kernel hardening) come as data:
//! `*.toml` files in the feed directory (`/var/lib/stolasedr/feed/audit`)
//! and in `/etc/stolasedr/audit.d` for checks of one's own.
//!
//! A check only **reads** the system. It can match a pattern in files or in
//! the output of a fixed set of read-only configuration dumps (`sshd -T`,
//! `nginx -T`, ...), compare sysctl values, check permissions and ownership,
//! and ask systemd whether a unit is active. It cannot run arbitrary
//! commands: a rule file is data, never code.
//!
//! ```toml
//! [[check]]
//! id = "nginx_server_tokens"
//! weight = "low"                 # low | medium | high | critical
//! on_fail = "warn"               # warn | fail (default fail)
//! when = ["/etc/nginx/nginx.conf"]   # applies only if one of these exists
//! title = { en = "nginx version disclosure", ru = "nginx раскрывает версию" }
//! recommendation = { en = "Set `server_tokens off;`.", ru = "Укажите `server_tokens off;`." }
//! [check.test]
//! kind = "source_regex"
//! source = "nginx"
//! pattern = '(?m)^\s*server_tokens\s+off\s*;'
//! expect = "present"
//! ```

use std::{
    collections::HashSet,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
};

use regex::Regex;
use serde::Deserialize;

use crate::{
    audit::{Check, Status, Weight},
    i18n::Language,
    paths,
};

pub const USER_DIR: &str = "/etc/stolasedr/audit.d";
/// Largest file a check reads.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// Files matched by one glob.
const MAX_GLOB: usize = 256;
const MAX_DETAIL: usize = 300;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default)]
    pub check: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Text {
    pub en: String,
    #[serde(default)]
    pub ru: Option<String>,
}

impl Text {
    fn get(&self, language: Language) -> String {
        match (language, &self.ru) {
            (Language::Ru, Some(ru)) => ru.clone(),
            _ => self.en.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OnFail {
    Warn,
    #[default]
    Fail,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub weight: Weight,
    #[serde(default)]
    pub on_fail: OnFail,
    /// The check applies only when one of these paths exists.
    #[serde(default)]
    pub when: Vec<String>,
    pub title: Text,
    pub recommendation: Text,
    pub test: Test,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    /// Passes when the pattern is found.
    #[default]
    Present,
    /// Passes when the pattern is found nowhere.
    Absent,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Test {
    /// A regular expression over the contents of files (globs allowed in the
    /// last path component). Lines starting with `comment` are ignored.
    FileRegex {
        files: Vec<String>,
        pattern: String,
        #[serde(default)]
        expect: Expect,
        #[serde(default = "default_comment")]
        comment: String,
    },
    /// A regular expression over a read-only configuration dump.
    SourceRegex {
        source: Source,
        pattern: String,
        #[serde(default)]
        expect: Expect,
    },
    /// A kernel parameter equals one of the values.
    Sysctl { key: String, equals: Vec<String> },
    /// Permissions of files: no bits beyond `max_mode`, optional owner.
    FileMode {
        files: Vec<String>,
        max_mode: String,
        #[serde(default)]
        owner: Option<String>,
    },
    /// Whether any of the systemd units is active.
    Service {
        units: Vec<String>,
        #[serde(default = "default_true")]
        active: bool,
    },
    /// Whether any of the paths exists.
    PathExists {
        paths: Vec<String>,
        #[serde(default)]
        expect: Expect,
    },
}

/// Read-only configuration dumps a check may look at. The command lines are
/// fixed here; a rule file only names the source.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Sshd,
    Nginx,
    Apache,
    Php,
    Docker,
    Mounts,
    Listening,
}

impl Source {
    fn command(self) -> Option<(&'static str, &'static [&'static str])> {
        Some(match self {
            Source::Sshd => ("sshd", &["-T"]),
            Source::Nginx => ("nginx", &["-T"]),
            Source::Apache => ("apachectl", &["-S"]),
            Source::Php => ("php", &["-i"]),
            Source::Docker => ("docker", &["info"]),
            Source::Mounts | Source::Listening => return None,
        })
    }

    fn read(self) -> Option<String> {
        match self {
            Source::Mounts => fs::read_to_string("/proc/mounts").ok(),
            Source::Listening => Some(listening_text()),
            _ => {
                let (program, args) = self.command()?;
                let output = Command::new(program)
                    .args(args)
                    .stdin(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .ok()?;
                if !output.status.success() {
                    return None;
                }
                // nginx -T prints the configuration on stdout, some versions
                // on stderr.
                let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&output.stderr));
                Some(text)
            }
        }
    }
}

/// Listening TCP sockets as lines `<address> <port>`.
fn listening_text() -> String {
    crate::procscan::read_tcp_sockets()
        .into_iter()
        .filter(|s| s.state == crate::procscan::TCP_LISTEN)
        .map(|s| {
            format!(
                "{} {}\n",
                s.local_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                s.local_port
            )
        })
        .collect()
}

fn default_comment() -> String {
    "#".to_owned()
}

fn default_true() -> bool {
    true
}

/// Loads every rule file. Invalid files are skipped with their error, so one
/// broken file does not disable the rest. Later directories override earlier
/// ones by `id`.
pub fn load() -> (Vec<Rule>, Vec<String>) {
    let mut rules: Vec<Rule> = Vec::new();
    let mut errors = Vec::new();
    for dir in [
        paths::state_dir().join("feed").join("audit"),
        PathBuf::from(USER_DIR),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "toml"))
            .collect();
        files.sort();
        for file in files {
            match parse_file(&file) {
                Ok(parsed) => {
                    for rule in parsed {
                        rules.retain(|r| r.id != rule.id);
                        rules.push(rule);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", file.display())),
            }
        }
    }
    (rules, errors)
}

fn parse_file(path: &Path) -> Result<Vec<Rule>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    parse(&text)
}

pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    let file: RuleFile = toml::from_str(text).map_err(|e| e.to_string())?;
    for rule in &file.check {
        validate(rule)?;
    }
    Ok(file.check)
}

fn validate(rule: &Rule) -> Result<(), String> {
    let valid_id = !rule.id.is_empty()
        && rule
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !valid_id {
        return Err(format!("invalid check id {:?}", rule.id));
    }
    match &rule.test {
        Test::FileRegex { pattern, .. } | Test::SourceRegex { pattern, .. } => {
            Regex::new(pattern).map_err(|e| format!("{}: {e}", rule.id))?;
        }
        Test::FileMode { max_mode, .. } => {
            u32::from_str_radix(max_mode, 8).map_err(|e| format!("{}: max_mode: {e}", rule.id))?;
        }
        Test::Service { units, .. } => {
            let ok = units.iter().all(|u| {
                !u.is_empty()
                    && u.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "@._-".contains(c))
            });
            if !ok {
                return Err(format!("{}: invalid unit name", rule.id));
            }
        }
        Test::Sysctl { key, .. } => {
            if key.contains("..") || key.contains('/') {
                return Err(format!("{}: invalid sysctl key", rule.id));
            }
        }
        Test::PathExists { .. } => {}
    }
    Ok(())
}

/// Result of one test: `None` when the check does not apply (the software
/// is not installed, a file is unreadable).
struct Outcome {
    passed: bool,
    detail: String,
}

/// Runs the rules whose `when` paths exist. Ids already produced by the
/// built-in checks are skipped. Blocking.
pub fn evaluate(rules: &[Rule], language: Language, skip_ids: &HashSet<String>) -> Vec<Check> {
    let mut sources = SourceCache::default();
    rules
        .iter()
        .filter(|r| !skip_ids.contains(&r.id))
        .filter(|r| r.when.is_empty() || r.when.iter().any(|p| !expand(p).is_empty()))
        .filter_map(|rule| {
            let outcome = run_test(&rule.test, &mut sources)?;
            let status = match (outcome.passed, rule.on_fail) {
                (true, _) => Status::Pass,
                (false, OnFail::Warn) => Status::Warn,
                (false, OnFail::Fail) => Status::Fail,
            };
            Some(Check {
                id: rule.id.clone(),
                status,
                weight: rule.weight,
                title: rule.title.get(language),
                detail: clip(&outcome.detail),
                recommendation: if status == Status::Pass {
                    String::new()
                } else {
                    rule.recommendation.get(language)
                },
            })
        })
        .collect()
}

#[derive(Default)]
struct SourceCache {
    loaded: std::collections::HashMap<Source, Option<String>>,
}

impl SourceCache {
    fn get(&mut self, source: Source) -> Option<&str> {
        self.loaded
            .entry(source)
            .or_insert_with(|| source.read())
            .as_deref()
    }
}

fn run_test(test: &Test, sources: &mut SourceCache) -> Option<Outcome> {
    match test {
        Test::FileRegex {
            files,
            pattern,
            expect,
            comment,
        } => {
            let re = compiled(pattern)?;
            let paths: Vec<PathBuf> = files.iter().flat_map(|f| expand(f)).collect();
            if paths.is_empty() {
                return None;
            }
            let mut hits = Vec::new();
            let mut read_any = false;
            for path in &paths {
                let Some(text) = read_small(path) else {
                    continue;
                };
                read_any = true;
                let text = strip_comments(&text, comment);
                if let Some(m) = re.find(&text) {
                    hits.push(format!("{}: {}", path.display(), m.as_str().trim()));
                }
            }
            if !read_any {
                return None;
            }
            Some(regex_outcome(hits, *expect, &paths))
        }
        Test::SourceRegex {
            source,
            pattern,
            expect,
        } => {
            let re = compiled(pattern)?;
            let text = sources.get(*source)?;
            let hits: Vec<String> = re
                .find_iter(text)
                .take(5)
                .map(|m| m.as_str().trim().to_owned())
                .collect();
            Some(regex_outcome(hits, *expect, &[]))
        }
        Test::Sysctl { key, equals } => {
            let path = Path::new("/proc/sys").join(key.replace('.', "/"));
            let value = fs::read_to_string(path).ok()?;
            let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
            Some(Outcome {
                passed: equals.contains(&value),
                detail: format!("{key} = {value}"),
            })
        }
        Test::FileMode {
            files,
            max_mode,
            owner,
        } => {
            let max = u32::from_str_radix(max_mode, 8).ok()?;
            let paths: Vec<PathBuf> = files.iter().flat_map(|f| expand(f)).collect();
            if paths.is_empty() {
                return None;
            }
            let owner_uid = match owner.as_deref() {
                Some(name) => Some(crate::users::uid_of(name)?),
                None => None,
            };
            let mut bad = Vec::new();
            for path in &paths {
                let Ok(meta) = fs::symlink_metadata(path) else {
                    continue;
                };
                let mode = meta.permissions().mode() & 0o7777;
                let extra = mode & !max;
                let wrong_owner = owner_uid.is_some_and(|uid| meta.uid() != uid);
                if extra != 0 || wrong_owner {
                    bad.push(format!(
                        "{} {:04o} uid {}",
                        path.display(),
                        mode,
                        meta.uid()
                    ));
                }
            }
            Some(Outcome {
                passed: bad.is_empty(),
                detail: if bad.is_empty() {
                    format!("{} ≤ {max_mode}", list_paths(&paths))
                } else {
                    bad.join(", ")
                },
            })
        }
        Test::Service { units, active } => {
            let running: Vec<&String> = units.iter().filter(|u| unit_active(u)).collect();
            let any = !running.is_empty();
            Some(Outcome {
                passed: any == *active,
                detail: if any {
                    format!(
                        "active: {}",
                        running
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                } else {
                    format!("not active: {}", units.join(", "))
                },
            })
        }
        Test::PathExists { paths, expect } => {
            let found: Vec<PathBuf> = paths.iter().flat_map(|p| expand(p)).collect();
            let exists = !found.is_empty();
            Some(Outcome {
                passed: exists == (*expect == Expect::Present),
                detail: if exists {
                    list_paths(&found)
                } else {
                    format!("absent: {}", paths.join(", "))
                },
            })
        }
    }
}

fn regex_outcome(hits: Vec<String>, expect: Expect, paths: &[PathBuf]) -> Outcome {
    let found = !hits.is_empty();
    let passed = found == (expect == Expect::Present);
    let detail = if found {
        hits.join("; ")
    } else if paths.is_empty() {
        "not set".to_owned()
    } else {
        format!("not set in {}", list_paths(paths))
    };
    Outcome { passed, detail }
}

fn compiled(pattern: &str) -> Option<Regex> {
    static CACHE: OnceLock<std::sync::Mutex<std::collections::HashMap<String, Regex>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(re) = cache.get(pattern) {
        return Some(re.clone());
    }
    let re = Regex::new(pattern).ok()?;
    cache.insert(pattern.to_owned(), re.clone());
    Some(re)
}

fn unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn read_small(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    fs::read(path)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn strip_comments(text: &str, comment: &str) -> String {
    if comment.is_empty() {
        return text.to_owned();
    }
    text.lines()
        .filter(|l| !l.trim_start().starts_with(comment))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Expands `*` and `?` in the last component of a path (and `*` in one
/// directory component, e.g. `/etc/php/*/fpm/php.ini`).
pub fn expand(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains(['*', '?']) {
        let path = PathBuf::from(pattern);
        return if path.exists() {
            vec![path]
        } else {
            Vec::new()
        };
    }
    let mut current = vec![PathBuf::from("/")];
    for component in Path::new(pattern).components().skip(1) {
        let part = component.as_os_str().to_string_lossy();
        let mut next = Vec::new();
        for base in &current {
            if part.contains(['*', '?']) {
                let Ok(entries) = fs::read_dir(base) else {
                    continue;
                };
                let mut matched: Vec<PathBuf> = entries
                    .filter_map(Result::ok)
                    .filter(|e| wildcard(&part, &e.file_name().to_string_lossy()))
                    .map(|e| e.path())
                    .collect();
                matched.sort();
                next.extend(matched);
            } else {
                let path = base.join(part.as_ref());
                if path.exists() {
                    next.push(path);
                }
            }
            if next.len() >= MAX_GLOB {
                break;
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current.truncate(MAX_GLOB);
    current
}

/// Shell-style match with `*` and `?`; hidden files need an explicit dot.
fn wildcard(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    fn go(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

fn list_paths(paths: &[PathBuf]) -> String {
    let mut shown: Vec<String> = paths
        .iter()
        .take(3)
        .map(|p| p.display().to_string())
        .collect();
    if paths.len() > 3 {
        shown.push(format!("+{}", paths.len() - 3));
    }
    shown.join(", ")
}

fn clip(s: &str) -> String {
    if s.chars().count() <= MAX_DETAIL {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(MAX_DETAIL).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_rules() {
        let text = r#"
[[check]]
id = "demo_regex"
weight = "low"
on_fail = "warn"
title = { en = "Demo", ru = "Демо" }
recommendation = { en = "Fix it" }
[check.test]
kind = "file_regex"
files = ["/etc/hostname"]
pattern = '\w'

[[check]]
id = "demo_sysctl"
weight = "medium"
title = { en = "ASLR" }
recommendation = { en = "Enable" }
[check.test]
kind = "sysctl"
key = "kernel.randomize_va_space"
equals = ["2"]
"#;
        let rules = parse(text).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].on_fail, OnFail::Warn);
        assert_eq!(rules[0].title.get(Language::Ru), "Демо");
        assert_eq!(rules[1].title.get(Language::Ru), "ASLR");

        let bad = r#"
[[check]]
id = "x"
weight = "low"
title = { en = "x" }
recommendation = { en = "x" }
[check.test]
kind = "command"
argv = ["rm", "-rf", "/"]
"#;
        assert!(parse(bad).is_err(), "arbitrary commands must be rejected");
        let bad_regex = bad
            .replace(
                "kind = \"command\"",
                "kind = \"source_regex\"\nsource = \"nginx\"\npattern = \"(\"",
            )
            .replace("argv = [\"rm\", \"-rf\", \"/\"]\n", "");
        assert!(parse(&bad_regex).is_err());
    }

    #[test]
    fn evaluates_file_rules_with_globs() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("app");
        fs::create_dir_all(conf.join("8.2")).unwrap();
        fs::write(
            conf.join("8.2/php.ini"),
            "; expose_php = Off\nexpose_php = On\n",
        )
        .unwrap();
        let rules = parse(&format!(
            r#"
[[check]]
id = "php_expose"
weight = "low"
title = {{ en = "PHP version disclosure" }}
recommendation = {{ en = "expose_php = Off" }}
[check.test]
kind = "file_regex"
files = ["{}/*/php.ini"]
pattern = '(?mi)^\s*expose_php\s*=\s*on'
expect = "absent"
comment = ";"

[[check]]
id = "missing_software"
weight = "high"
when = ["{}/nonexistent"]
title = {{ en = "x" }}
recommendation = {{ en = "x" }}
[check.test]
kind = "path_exists"
paths = ["/"]
"#,
            conf.display(),
            conf.display()
        ))
        .unwrap();
        let checks = evaluate(&rules, Language::En, &HashSet::new());
        assert_eq!(checks.len(), 1, "rules for absent software are skipped");
        assert_eq!(checks[0].status, Status::Fail);
        assert!(checks[0].detail.contains("expose_php = On"));
        assert_eq!(checks[0].recommendation, "expose_php = Off");
    }

    /// Validates rule packs kept elsewhere (the feed sources):
    /// `STOLAS_RULES_DIR=/path/to/feed/audit cargo test external_rule_files`.
    #[test]
    fn external_rule_files_parse() {
        let Ok(dir) = std::env::var("STOLAS_RULES_DIR") else {
            return;
        };
        let mut ids = HashSet::new();
        let mut all = Vec::new();
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "toml") {
                let rules = parse_file(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                for rule in rules {
                    assert!(ids.insert(rule.id.clone()), "duplicate id {}", rule.id);
                    assert!(rule.title.ru.is_some(), "{} has no Russian title", rule.id);
                    assert!(
                        rule.recommendation.ru.is_some(),
                        "{} has no Russian text",
                        rule.id
                    );
                    all.push(rule);
                }
            }
        }
        assert!(!all.is_empty());
        // Evaluating must not panic on a real system.
        let checks = evaluate(&all, Language::En, &HashSet::new());
        eprintln!("{} rules, {} applicable here", all.len(), checks.len());
        for c in &checks {
            eprintln!("{:?} {} — {}", c.status, c.id, c.detail);
        }
    }

    #[test]
    fn wildcard_matching() {
        assert!(wildcard("*.conf", "default.conf"));
        assert!(wildcard("php?.?", "php8.2"));
        assert!(!wildcard("*.conf", ".hidden.conf"));
        assert!(!wildcard("*.conf", "default.conf.bak"));
    }
}
