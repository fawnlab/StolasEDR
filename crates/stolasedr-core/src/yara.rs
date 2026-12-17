//! YARA rule engine (feature `yara`), built on YARA-X.
//!
//! The built-in rules (`rules/stolasedr.yar`) are compiled into the
//! binary. Administrators can add their own `*.yar` / `*.yara` files to the
//! configured rules directory; each file gets its own namespace, and a file
//! that fails to compile is skipped with a warning instead of disabling the
//! whole engine.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

/// Built-in rules shipped with StolasEDR.
pub const BUILTIN_RULES: &str = include_str!("../rules/stolasedr.yar");

/// Score used for third-party rules without a `score` metadata entry.
const DEFAULT_SCORE: u32 = 10;

/// Per-file scan time limit, so a pathological file cannot stall the scanner.
const SCAN_TIMEOUT: Duration = Duration::from_secs(10);

/// One matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraMatch {
    /// `namespace:rule` for third-party rules, plain rule name for built-ins.
    pub rule: String,
    pub score: u32,
}

/// Compiled rules. Cheap to share between threads.
pub struct YaraEngine {
    rules: yara_x::Rules,
    rule_count: usize,
}

/// Outcome of loading the rules.
pub struct Loaded {
    pub engine: Option<YaraEngine>,
    pub warnings: Vec<String>,
}

impl YaraEngine {
    /// Compiles the built-in rules plus every rule file in `extra_dir`.
    pub fn load(extra_dir: Option<&Path>) -> Loaded {
        Self::load_dirs(&extra_dir.map(|d| ("", d)).into_iter().collect::<Vec<_>>())
    }

    /// Compiles the built-in rules plus the rule files of several
    /// directories; each directory's namespaces get its prefix so that
    /// files with the same name do not clash (feed and local rules).
    pub fn load_dirs(dirs: &[(&str, &Path)]) -> Loaded {
        let mut warnings = Vec::new();

        // Each source is first test-compiled on its own, so that a broken
        // third-party file never poisons the main compiler.
        let mut sources: Vec<(String, String)> =
            vec![("default".to_owned(), BUILTIN_RULES.to_owned())];
        for (prefix, dir) in dirs {
            for path in rule_files(dir) {
                match fs::read_to_string(&path) {
                    Ok(text) => {
                        let mut probe = yara_x::Compiler::new();
                        match probe.add_source(text.as_str()) {
                            Ok(_) => {
                                sources.push((format!("{prefix}{}", namespace_for(&path)), text))
                            }
                            Err(e) => warnings.push(format!("{}: {e}", path.display())),
                        }
                    }
                    Err(e) => warnings.push(format!("{}: {e}", path.display())),
                }
            }
        }

        let mut compiler = yara_x::Compiler::new();
        for (namespace, text) in &sources {
            compiler.new_namespace(namespace);
            if let Err(e) = compiler.add_source(text.as_str()) {
                warnings.push(format!("namespace {namespace}: {e}"));
            }
        }
        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Loaded {
            engine: (rule_count > 0).then_some(YaraEngine { rules, rule_count }),
            warnings,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// A scanner bound to these rules. Reuse it for many files: creating one
    /// is more expensive than scanning a small file.
    pub fn scanner(&self) -> YaraScanner<'_> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(SCAN_TIMEOUT);
        YaraScanner { inner: scanner }
    }
}

pub struct YaraScanner<'r> {
    inner: yara_x::Scanner<'r>,
}

impl YaraScanner<'_> {
    /// Scans an in-memory buffer.
    pub fn scan_bytes(&mut self, data: &[u8]) -> Vec<YaraMatch> {
        match self.inner.scan(data) {
            Ok(results) => collect(results.matching_rules()),
            Err(_) => Vec::new(),
        }
    }

    /// Scans a file through a memory map, without loading it on the heap.
    /// Used for large binaries to keep the agent's memory flat.
    pub fn scan_file(&mut self, path: &Path) -> Vec<YaraMatch> {
        match self.inner.scan_file(path) {
            Ok(results) => collect(results.matching_rules()),
            Err(_) => Vec::new(),
        }
    }
}

fn collect<'a, 'r: 'a>(rules: impl Iterator<Item = yara_x::Rule<'a, 'r>>) -> Vec<YaraMatch> {
    rules
        .map(|rule| {
            let score = rule
                .metadata()
                .find_map(|(key, value)| match (key, value) {
                    ("score", yara_x::MetaValue::Integer(v)) => Some(v.clamp(0, 100) as u32),
                    _ => None,
                })
                .unwrap_or(DEFAULT_SCORE);
            let name = if rule.namespace() == "default" {
                rule.identifier().to_owned()
            } else {
                format!("{}:{}", rule.namespace(), rule.identifier())
            };
            YaraMatch { rule: name, score }
        })
        .collect()
}

fn rule_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara")
                })
        })
        .collect();
    files.sort();
    files
}

fn namespace_for(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .map(|s| {
            s.chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect()
        })
        .unwrap_or_else(|| "custom".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> YaraEngine {
        let loaded = YaraEngine::load(None);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        loaded.engine.expect("built-in rules compile")
    }

    #[test]
    fn builtin_rules_compile_and_match() {
        let engine = engine();
        assert!(engine.rule_count() >= 10);
        let mut scanner = engine.scanner();
        let hits = scanner.scan_bytes(b"<?php @eval(base64_decode('ZWNobyAxOw==')); ?>");
        assert!(hits
            .iter()
            .any(|m| m.rule == "STOLAS_PHP_Webshell_Encoded_Eval"));
        assert!(scanner
            .scan_bytes(b"<?php echo 'hello world'; ?>")
            .is_empty());
    }

    #[test]
    fn ransom_note_is_detected() {
        let engine = engine();
        let note = b"ALL YOUR FILES ARE ENCRYPTED!\nTo decrypt your files send 0.1 bitcoin to ...";
        let hits = engine.scanner().scan_bytes(note);
        assert!(hits.iter().any(|m| m.rule == "STOLAS_Ransom_Note"));
    }

    #[test]
    fn broken_custom_rules_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("bad.yar"), "rule broken { condition: }").unwrap();
        fs::write(
            dir.path().join("good-one.yar"),
            "rule Custom { strings: $a = \"stolasedr-test\" condition: $a }",
        )
        .unwrap();
        let loaded = YaraEngine::load(Some(dir.path()));
        assert_eq!(loaded.warnings.len(), 1);
        let engine = loaded.engine.unwrap();
        let hits = engine.scanner().scan_bytes(b"xx stolasedr-test xx");
        assert_eq!(
            hits,
            vec![YaraMatch {
                rule: "good_one:Custom".into(),
                score: 10
            }]
        );
    }

    /// Rule-author check, skipped unless `STOLAS_YARA_DIR` is set: every rule
    /// file there must compile, and when `STOLAS_YARA_CORPUS` lists clean
    /// directories (colon-separated) every hit in them is printed and fails
    /// the test as a false positive.
    #[test]
    fn external_rules_compile_and_stay_quiet_on_clean_files() {
        let Ok(dir) = std::env::var("STOLAS_YARA_DIR") else {
            return;
        };
        let loaded = YaraEngine::load_dirs(&[("feed_", Path::new(&dir))]);
        assert!(loaded.warnings.is_empty(), "{:#?}", loaded.warnings);
        let engine = loaded.engine.expect("rules loaded");
        let Ok(corpus) = std::env::var("STOLAS_YARA_CORPUS") else {
            return;
        };
        let mut scanner = engine.scanner();
        let (mut files, mut hits) = (0usize, Vec::new());
        let mut stack: Vec<PathBuf> = corpus.split(':').map(PathBuf::from).collect();
        while let Some(path) = stack.pop() {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if let Ok(rd) = fs::read_dir(&path) {
                    stack.extend(rd.flatten().map(|e| e.path()));
                }
            } else if meta.is_file() && meta.len() < 8 * 1024 * 1024 {
                let Ok(data) = fs::read(&path) else { continue };
                files += 1;
                for m in scanner.scan_bytes(&data) {
                    hits.push(format!("{} {} {}", m.score, m.rule, path.display()));
                }
            }
        }
        println!("scanned {files} files");
        for hit in &hits {
            println!("HIT {hit}");
        }
        assert!(hits.is_empty(), "{} false positives", hits.len());
    }

    /// Throughput check, skipped unless `STOLAS_PERF_CORPUS` is set: times
    /// the built-in patterns, the built-in YARA rules and every rule file of
    /// `STOLAS_YARA_DIR` separately over the files the scanner reads.
    #[test]
    fn scan_throughput() {
        use std::time::{Duration, Instant};
        let Ok(corpus) = std::env::var("STOLAS_PERF_CORPUS") else {
            return;
        };
        let mut files = Vec::new();
        let mut held = 0usize;
        let mut stack = vec![PathBuf::from(corpus)];
        // Kept in memory to time the engines alone; capped at 768 MB.
        while let Some(path) = stack.pop().filter(|_| held < 768 * 1_048_576) {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if let Ok(rd) = fs::read_dir(&path) {
                    stack.extend(rd.flatten().map(|e| e.path()));
                }
            } else if meta.is_file()
                && meta.len() <= 2 * 1024 * 1024
                && crate::webshell::classify(&path).is_some()
            {
                if let Ok(data) = fs::read(&path) {
                    held += data.len();
                    files.push((path, data));
                }
            }
        }
        let bytes: usize = files.iter().map(|(_, d)| d.len()).sum();
        println!("{} files, {} MB", files.len(), bytes / 1_048_576);
        let report = |name: &str, took: Duration| {
            println!(
                "PERF {name:<40} {:>8.1} s {:>8.1} MB/s",
                took.as_secs_f64(),
                bytes as f64 / 1_048_576.0 / took.as_secs_f64().max(0.001)
            );
        };

        let start = Instant::now();
        for (path, data) in &files {
            let class = crate::webshell::classify(path).unwrap();
            std::hint::black_box(crate::webshell::score_bytes(data, class));
        }
        report("built-in patterns", start.elapsed());

        let time_engine = |engine: &YaraEngine| {
            let mut scanner = engine.scanner();
            let start = Instant::now();
            for (_, data) in &files {
                std::hint::black_box(scanner.scan_bytes(data));
            }
            start.elapsed()
        };
        let builtin = YaraEngine::load(None).engine.unwrap();
        let base = time_engine(&builtin);
        report("yara built-in", base);
        let Ok(dir) = std::env::var("STOLAS_YARA_DIR") else {
            return;
        };
        for path in rule_files(Path::new(&dir)) {
            let single = tempfile::tempdir().unwrap();
            fs::copy(&path, single.path().join(path.file_name().unwrap())).unwrap();
            let engine = YaraEngine::load(Some(single.path())).engine.unwrap();
            let took = time_engine(&engine);
            report(
                &format!("+ {}", path.file_name().unwrap().to_string_lossy()),
                took.saturating_sub(base),
            );
        }
    }
}
