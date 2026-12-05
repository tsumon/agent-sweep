//! Cross-platform 4-category AI agent, project build, tool cache, and local model/Docker
//! discovery rule catalog for AgentSweep.

pub mod agents;
pub mod artifacts;
pub mod caches;
pub mod models_docker;
pub mod paths;

use std::collections::HashSet;
use std::sync::atomic::Ordering;

use cleaner_core::deduplicate_candidates;
use rayon::prelude::*;

pub use agents::AgentDataDetector;
pub use artifacts::{ParsedWorktree, ProjectBuildDetector, parse_git_worktree_porcelain};
pub use caches::ToolCacheDetector;
pub use cleaner_core::{Category, DiscoveryContext, RuleCandidate, RuleDetector};
pub use models_docker::{
    CliRuntimeProbe, DockerBuildxDuSummary, DockerDfRow, ModelsDockerDetector, NoopRuntimeProbe,
    OllamaModelInfo, RuntimeProbe, parse_docker_buildx_du, parse_docker_system_df,
    parse_human_size_bytes, parse_ollama_list, parse_ollama_models,
};
pub use paths::{TargetOs, VsCodeFork, vscode_family_data_dirs, vscode_family_data_dirs_for_os};

/// Registry owning the active set of discovery detectors across all 4 AgentSweep categories.
pub struct RuleRegistry {
    detectors: Vec<Box<dyn RuleDetector>>,
}

impl Default for RuleRegistry {
    fn default() -> Self {
        Self::default_registry()
    }
}

impl RuleRegistry {
    /// Builds the default cross-platform registry containing all 4 canonical category detectors.
    pub fn default_registry() -> Self {
        Self {
            detectors: vec![
                Box::new(AgentDataDetector::new()),
                Box::new(ProjectBuildDetector::new()),
                Box::new(ToolCacheDetector::new()),
                Box::new(ModelsDockerDetector::new()),
            ],
        }
    }

    /// Builds a registry from a custom list of detectors (useful for tests or specialized scans).
    pub fn with_detectors(detectors: Vec<Box<dyn RuleDetector>>) -> Self {
        Self { detectors }
    }

    /// Returns the registered rule detectors.
    pub fn detectors(&self) -> &[Box<dyn RuleDetector>] {
        &self.detectors
    }

    /// Runs all enabled category detectors in parallel, enforcing canonical single-owner
    /// deduplication across detectors while merging overlapping tags and active process names.
    pub fn discover_all(&self, ctx: &DiscoveryContext<'_>) -> Vec<RuleCandidate> {
        if ctx.cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let enabled: HashSet<Category> = ctx
            .options
            .effective_categories(ctx.config)
            .into_iter()
            .collect();

        let active_detectors: Vec<&dyn RuleDetector> = self
            .detectors
            .iter()
            .map(AsRef::as_ref)
            .filter(|d| enabled.contains(&d.category()))
            .collect();

        let nested: Vec<Vec<RuleCandidate>> = active_detectors
            .par_iter()
            .map(|detector| {
                if ctx.cancel.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                detector.detect(ctx)
            })
            .collect();

        if ctx.cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let flattened: Vec<RuleCandidate> = nested.into_iter().flatten().collect();
        deduplicate_candidates(flattened)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use cleaner_core::{
        AllowAllEvaluator, AppConfig, FixedClock, MountGuard, NoopSink, ScanCoordinator,
        ScanOptions, StaticPathProvider,
    };
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn default_registry_exposes_all_four_categories() {
        let reg = RuleRegistry::default_registry();
        assert_eq!(reg.detectors().len(), 4);
        let cats: Vec<Category> = reg.detectors().iter().map(|d| d.category()).collect();
        assert_eq!(cats, Category::all());
    }

    #[test]
    fn discover_all_deduplicates_across_categories_and_integrates_with_scan_coordinator() {
        let tmp = TempDir::new().unwrap();
        let codex_home = tmp.path().join("codex-home");
        let hf_home = tmp.path().join("hf-home");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("CODEX_HOME", codex_home.to_string_lossy())
            .with_env("HF_HOME", hf_home.to_string_lossy());

        // Overlapping worktree detected by both AgentDataDetector (priority 110)
        // and ProjectBuildDetector (priority 50) -> MUST collapse to single canonical owner!
        let codex_wt = codex_home.join("worktrees").join("task-42");
        fs::create_dir_all(&codex_wt).unwrap();
        fs::write(codex_wt.join("file.txt"), vec![1u8; 4096]).unwrap();

        // Category 1: Claude debug
        let claude_debug = provider.home.join(".claude").join("debug");
        fs::create_dir_all(&claude_debug).unwrap();
        fs::write(claude_debug.join("session.log"), vec![2u8; 1024]).unwrap();

        // Category 2: Rust target
        let projects = provider.home.join("Projects");
        let rs_proj = projects.join("demo");
        fs::create_dir_all(rs_proj.join("target")).unwrap();
        fs::write(rs_proj.join("Cargo.toml"), b"[package]\nname = \"demo\"").unwrap();
        fs::write(rs_proj.join("target").join("bin"), vec![3u8; 2048]).unwrap();

        // Category 3: npm _npx (MCP-tagged)
        let npx_dir = provider.home.join(".npm").join("_npx");
        fs::create_dir_all(&npx_dir).unwrap();
        fs::write(npx_dir.join("pkg.js"), vec![4u8; 512]).unwrap();

        // Category 4: HuggingFace xet
        let xet_dir = hf_home.join("xet");
        fs::create_dir_all(&xet_dir).unwrap();
        fs::write(xet_dir.join("chunk.bin"), vec![5u8; 4096]).unwrap();

        let registry = RuleRegistry::with_detectors(vec![
            Box::new(AgentDataDetector::for_os(TargetOs::MacOs)),
            Box::new(ProjectBuildDetector::for_os(TargetOs::MacOs)),
            Box::new(ToolCacheDetector::for_os(TargetOs::MacOs)),
            Box::new(ModelsDockerDetector::with_probe(
                TargetOs::MacOs,
                Arc::new(NoopRuntimeProbe),
            )),
        ]);

        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = DiscoveryContext {
            paths: &provider,
            config: &cfg,
            options: &opts,
            mount_guard: &mg,
            cancel: &cancel,
        };

        let candidates = registry.discover_all(&ctx);

        // Codex worktree deduplicated to a single canonical item with merged `"codex"` + `"worktree"` tags.
        let wt_matches: Vec<_> = candidates.iter().filter(|c| c.path == codex_wt).collect();
        assert_eq!(wt_matches.len(), 1);
        assert_eq!(wt_matches[0].category, Category::ProjectBuilds);
        assert!(wt_matches[0].tags.iter().any(|t| t == "codex"));
        assert!(wt_matches[0].tags.iter().any(|t| t == "worktree"));

        // Verify category filter works cleanly
        let opts_only_caches = ScanOptions {
            categories: Some(vec![Category::ToolCaches]),
            ..ScanOptions::default()
        };
        let ctx_caches = DiscoveryContext {
            paths: &provider,
            config: &cfg,
            options: &opts_only_caches,
            mount_guard: &mg,
            cancel: &cancel,
        };
        let cache_only = registry.discover_all(&ctx_caches);
        assert!(!cache_only.is_empty());
        assert!(
            cache_only
                .iter()
                .all(|c| c.category == Category::ToolCaches)
        );

        // End-to-end measurement via `ScanCoordinator::run`
        let report = ScanCoordinator::run(
            candidates,
            &opts,
            &cfg,
            &provider,
            &AllowAllEvaluator,
            &NoopSink,
            &cancel,
            &FixedClock::from_ms(1_700_000_000_000),
            &mg,
        )
        .unwrap();

        assert_eq!(report.categories.len(), 4);
        assert!(report.items.len() >= 5);
        assert!(report.totals.physical_bytes > 0);
    }
}
