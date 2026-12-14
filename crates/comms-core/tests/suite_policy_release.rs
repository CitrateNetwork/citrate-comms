//! Owner decision 2026-12-14: a release build always creates post-quantum groups. The
//! `CITRATE_COMMS_PQ_MLS` off values are refused at start-up (fail closed, with the variable
//! named) instead of being honoured. The former behaviour is kept for development and tests only,
//! behind the cargo feature `dev-classic-opt-out`, which nothing in this repository enables.

use comms_core::suite_policy::{self, SuitePolicy};

#[cfg(not(feature = "dev-classic-opt-out"))]
#[test]
fn a_release_build_refuses_the_classic_opt_out() {
    for off in ["0", "false", "off", " OFF ", "False"] {
        let e = SuitePolicy::from_env_values(Some(off), None).unwrap_err();
        assert!(e.contains(suite_policy::PQ_MLS_ENV), "{off}: {e}");
        assert!(e.contains("not available"), "{off}: {e}");
        // The refusal does not depend on the cutoff value.
        let e = SuitePolicy::from_env_values(Some(off), Some("2027-01-01")).unwrap_err();
        assert!(e.contains(suite_policy::PQ_MLS_ENV), "{off}: {e}");
    }
}

#[test]
fn every_accepted_value_means_post_quantum_groups_in_a_release_build() {
    for on in [None, Some(""), Some("1"), Some("true"), Some("on")] {
        let p = SuitePolicy::from_env_values(on, None).unwrap();
        assert!(p.pq_default, "{on:?}");
        assert!(p.new_group_is_pq(0), "{on:?}");
    }
}

#[cfg(feature = "dev-classic-opt-out")]
#[test]
fn the_dev_feature_keeps_the_opt_out_for_tests() {
    let p = SuitePolicy::from_env_values(Some("0"), None).unwrap();
    assert!(!p.pq_default);
    // Still only until the cutoff.
    assert!(p.new_group_is_pq(p.classic_cutoff_ms));
}

/// Every file that decides how a shipped binary is built: the manifests, the release and deploy
/// recipes. None of them may name the dev feature (its definition in comms-core aside).
#[test]
fn nothing_in_the_repository_enables_the_dev_feature() {
    use std::path::{Path, PathBuf};
    const FEATURE: &str = "dev-classic-opt-out";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let core_manifest = std::fs::read_to_string(root.join("crates/comms-core/Cargo.toml")).unwrap();

    // Defined exactly once, with no dependencies, and not part of the default set.
    let defs: Vec<&str> = core_manifest
        .lines()
        .filter(|l| l.split('#').next().unwrap_or("").contains(FEATURE))
        .collect();
    assert_eq!(defs, vec![format!("{FEATURE} = []").as_str()], "{defs:?}");
    let default_line = core_manifest
        .lines()
        .find(|l| l.trim_start().starts_with("default ="))
        .expect("comms-core declares its default features");
    assert_eq!(default_line.trim(), r#"default = ["mls", "store"]"#);

    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !matches!(name.as_str(), "target" | "node_modules" | ".git" | "dist") {
                    walk(&p, out);
                }
            } else {
                out.push(p);
            }
        }
    }
    let mut files = vec![
        root.join("Cargo.toml"),
        root.join("Dockerfile.builder"),
    ];
    for d in ["crates", ".github", "deploy", "scripts"] {
        walk(&root.join(d), &mut files);
    }
    let mut scanned = 0;
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        let build_file = name == "Cargo.toml"
            || name == "Dockerfile.builder"
            || [".yml", ".yaml", ".sh", ".json", ".py"]
                .iter()
                .any(|ext| name.ends_with(ext));
        if !build_file || f.ends_with("crates/comms-core/Cargo.toml") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        scanned += 1;
        assert!(
            !text.contains(FEATURE),
            "{} names {FEATURE}: a shipped binary must never be built with it",
            f.display()
        );
    }
    // The workspace has ten crate manifests, the root manifest and the release workflow.
    assert!(scanned >= 12, "scanned only {scanned} build files");
}
