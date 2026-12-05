use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use cleaner_core::{
    Category, CleanStrategy, DiscoveryContext, RiskTier, RuleCandidate, RuleDetector,
    SizeBreakdown, deduplicate_candidates, metadata_mtime_ms, physical_file_size,
};
use serde::Deserialize;
use serde_json::Value;
use walkdir::WalkDir;

use crate::paths::{
    TargetOs, dedup_paths, env_path, is_real_dir, is_real_file, measure_advisory_dir,
    measure_advisory_file, os_app_support_bases, os_cache_bases, resolve_env_or_defaults,
    windows_local_appdata_dir, xdg_cache_home,
};

/// Injectable runtime CLI probe for Docker & Ollama so unit tests never invoke host daemons.
pub trait RuntimeProbe: Send + Sync {
    /// Runs `docker system df --format json` with a short timeout and returns stdout if available.
    fn docker_system_df(&self) -> Option<String>;
    /// Runs `docker buildx du` with a short timeout to surface non-default Buildx
    /// container-builder caches invisible to `docker system df`.
    fn docker_buildx_du(&self) -> Option<String> {
        None
    }
    /// Runs `ollama list` with a short timeout as a fallback when no local manifests were parsed.
    fn ollama_list(&self) -> Option<String>;
}

/// Production runtime probe invoking host `docker` and `ollama` binaries with strict timeouts.
#[derive(Debug, Default, Clone, Copy)]
pub struct CliRuntimeProbe;

impl RuntimeProbe for CliRuntimeProbe {
    fn docker_system_df(&self) -> Option<String> {
        run_cli_with_timeout(
            "docker",
            &["system", "df", "--format", "json"],
            Duration::from_secs(3),
        )
    }

    fn docker_buildx_du(&self) -> Option<String> {
        run_cli_with_timeout("docker", &["buildx", "du"], Duration::from_secs(3))
    }

    fn ollama_list(&self) -> Option<String> {
        run_cli_with_timeout("ollama", &["list"], Duration::from_secs(2))
    }
}

/// Deterministic no-op runtime probe used in isolated tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRuntimeProbe;

impl RuntimeProbe for NoopRuntimeProbe {
    fn docker_system_df(&self) -> Option<String> {
        None
    }

    fn docker_buildx_du(&self) -> Option<String> {
        None
    }

    fn ollama_list(&self) -> Option<String> {
        None
    }
}

/// Parsed Ollama model discovered from `manifests/` + deduplicated `blobs/sha256-*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OllamaModelInfo {
    pub model_ref: String,
    pub manifest_path: PathBuf,
    pub size: SizeBreakdown,
    pub last_modified_ms: i64,
}

/// Parsed row from `docker system df --format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerDfRow {
    pub kind: String,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub total_count: u64,
    pub active_count: u64,
}

/// Parsed disk usage summary from `docker buildx du`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerBuildxDuSummary {
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub entry_count: u64,
}

/// Discovers local LLM weights/caches (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM),
/// Docker daemon reclaimables (`docker system df`), and read-only VM disk compaction advisories
/// (`Category::ModelsDocker`).
pub struct ModelsDockerDetector {
    os: TargetOs,
    probe: Arc<dyn RuntimeProbe>,
}

impl Default for ModelsDockerDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelsDockerDetector {
    pub fn new() -> Self {
        Self {
            os: TargetOs::current(),
            probe: Arc::new(CliRuntimeProbe),
        }
    }

    pub fn with_probe(os: TargetOs, probe: Arc<dyn RuntimeProbe>) -> Self {
        Self { os, probe }
    }
}

impl RuleDetector for ModelsDockerDetector {
    fn id(&self) -> &str {
        "models-docker"
    }

    fn category(&self) -> Category {
        Category::ModelsDocker
    }

    fn detect(&self, ctx: &DiscoveryContext<'_>) -> Vec<RuleCandidate> {
        if ctx.cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let probe = self.probe.as_ref();
        let os = self.os;

        // Run Ollama and Docker (`system df` + `buildx du`) probes concurrently via `rayon::join`.
        let (mut ollama_items, mut docker_items) = rayon::join(
            || {
                let mut local = Vec::new();
                detect_ollama(ctx, os, probe, &mut local);
                local
            },
            || {
                let mut local = Vec::new();
                detect_docker_cli(probe, &mut local);
                local
            },
        );

        let mut out = Vec::new();
        out.append(&mut ollama_items);
        detect_huggingface(ctx, self.os, &mut out);
        detect_lm_studio(ctx, self.os, &mut out);
        detect_llama_cpp(ctx, self.os, &mut out);
        detect_vllm(ctx, self.os, &mut out);
        detect_pytorch_triton_and_audio_vision(ctx, self.os, &mut out);
        out.append(&mut docker_items);
        detect_vm_disks_advisory(ctx, self.os, &mut out);

        deduplicate_candidates(out)
    }
}

#[derive(Debug, Deserialize)]
struct OllamaManifestJson {
    config: Option<OllamaLayerJson>,
    #[serde(default)]
    layers: Vec<OllamaLayerJson>,
}

#[derive(Debug, Deserialize)]
struct OllamaLayerJson {
    digest: String,
    #[serde(default)]
    size: u64,
}

/// Parses Ollama `manifests/` JSON files under `models_root` and maps per-model sizes to
/// `blobs/sha256-*`, distinguishing unique (`reclaimable_now_bytes`) vs shared (`shared_hardlink_bytes`)
/// blobs across multiple models.
pub fn parse_ollama_models(models_root: &Path) -> Vec<OllamaModelInfo> {
    let manifests_dir = models_root.join("manifests");
    if !is_real_dir(&manifests_dir) {
        return Vec::new();
    }
    let blobs_dir = models_root.join("blobs");

    struct RawModel {
        model_ref: String,
        manifest_path: PathBuf,
        mtime_ms: i64,
        // Unique (digest -> fallback JSON size) referenced by this model.
        digests: Vec<(String, u64)>,
    }

    let mut raw_models: Vec<RawModel> = Vec::new();
    let mut digest_ref_count: HashMap<String, usize> = HashMap::new();

    for entry in WalkDir::new(&manifests_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let manifest_path = entry.path();
        let Ok(rel) = manifest_path.strip_prefix(&manifests_dir) else {
            continue;
        };
        let Some(model_ref) = format_ollama_model_ref(rel) else {
            continue;
        };
        let Ok(content) = fs::read_to_string(manifest_path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<OllamaManifestJson>(&content) else {
            continue;
        };

        let mut seen_in_model = HashSet::new();
        let mut digests = Vec::new();
        let mut add_layer = |layer: &OllamaLayerJson| {
            if !layer.digest.is_empty() && seen_in_model.insert(layer.digest.clone()) {
                *digest_ref_count.entry(layer.digest.clone()).or_insert(0) += 1;
                digests.push((layer.digest.clone(), layer.size));
            }
        };

        if let Some(ref cfg) = parsed.config {
            add_layer(cfg);
        }
        for layer in &parsed.layers {
            add_layer(layer);
        }

        let mtime_ms = fs::symlink_metadata(manifest_path)
            .map(|m| metadata_mtime_ms(&m))
            .unwrap_or(0);

        raw_models.push(RawModel {
            model_ref,
            manifest_path: manifest_path.to_path_buf(),
            mtime_ms,
            digests,
        });
    }

    let mut models = Vec::with_capacity(raw_models.len());
    for raw in raw_models {
        let mut reclaimable_now: u64 = 0;
        let mut shared: u64 = 0;
        let mut logical_total: u64 = 0;
        let mut file_count: u64 = 0;

        for (digest, json_size) in &raw.digests {
            let blob_name = digest.replace(':', "-");
            let blob_path = blobs_dir.join(&blob_name);
            let (phys, logical) = match fs::symlink_metadata(&blob_path) {
                Ok(meta) if meta.file_type().is_file() => {
                    (physical_file_size(&blob_path, &meta), meta.len())
                }
                _ => (*json_size, *json_size),
            };

            logical_total = logical_total.saturating_add(logical);
            file_count = file_count.saturating_add(1);

            let refs = digest_ref_count.get(digest).copied().unwrap_or(1);
            if refs > 1 {
                shared = shared.saturating_add(phys);
            } else {
                reclaimable_now = reclaimable_now.saturating_add(phys);
            }
        }

        models.push(OllamaModelInfo {
            model_ref: raw.model_ref,
            manifest_path: raw.manifest_path,
            size: SizeBreakdown {
                physical_bytes: reclaimable_now.saturating_add(shared),
                logical_bytes: logical_total,
                reclaimable_now_bytes: reclaimable_now,
                shared_hardlink_bytes: shared,
                cow_estimated: false,
                file_count,
            },
            last_modified_ms: raw.mtime_ms,
        });
    }

    models.sort_by(|a, b| a.model_ref.cmp(&b.model_ref));
    models
}

fn format_ollama_model_ref(rel: &Path) -> Option<String> {
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    match parts.as_slice() {
        ["registry.ollama.ai", "library", model, tag] => Some(format!("{model}:{tag}")),
        ["registry.ollama.ai", ns, model, tag] => Some(format!("{ns}/{model}:{tag}")),
        [registry, ns, model, tag] => Some(format!("{registry}/{ns}/{model}:{tag}")),
        [model, tag] => Some(format!("{model}:{tag}")),
        _ => None,
    }
}

/// Parses `ollama list` tabular stdout into `(model_ref, size_bytes)` pairs.
pub fn parse_ollama_list(output: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for (idx, line) in output.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.starts_with("NAME")) {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 4 {
            let name = cols[0].to_string();
            let size_str = format!("{} {}", cols[2], cols[3]);
            let bytes = parse_human_size_bytes(&size_str);
            out.push((name, bytes));
        }
    }
    out
}

/// 4.1 Ollama models (`DelegateCli(ollama rm <model:tag>)` — NEVER raw blob delete!)
fn detect_ollama(
    ctx: &DiscoveryContext<'_>,
    os: TargetOs,
    probe: &dyn RuntimeProbe,
    out: &mut Vec<RuleCandidate>,
) {
    let procs = ["ollama", "ollama_llama_server"];
    let has_override = env_path(ctx.paths, "OLLAMA_MODELS").is_some();

    let mut defaults = Vec::new();
    if let Some(home) = ctx.paths.home_dir() {
        defaults.push(home.join(".ollama").join("models"));
    }
    if os == TargetOs::Linux {
        defaults.push(PathBuf::from("/usr/share/ollama/.ollama/models"));
    }

    let roots = resolve_env_or_defaults(ctx.paths, &["OLLAMA_MODELS"], defaults);
    let mut found_any = false;

    for root in roots {
        for model in parse_ollama_models(&root) {
            found_any = true;
            let model_ref = model.model_ref;
            out.push(
                RuleCandidate::new(
                    "models.ollama.model",
                    format!("Ollama model {model_ref}"),
                    Category::ModelsDocker,
                    RiskTier::HighRiskExternal,
                    model.manifest_path,
                    CleanStrategy::DelegateCli {
                        program: "ollama".to_string(),
                        args: vec!["rm".to_string(), model_ref.clone()],
                        preview_cmd: format!("ollama rm {model_ref}"),
                    },
                )
                .with_tags(["models", "ollama"])
                .with_active_processes(procs)
                .with_precomputed_size(model.size)
                .with_precomputed_mtime_ms(model.last_modified_ms)
                .with_selected_by_default(false),
            );
        }
    }

    // Fallback to `ollama list` only when no local manifests were found and no explicit override dir was set.
    if !found_any
        && !has_override
        && let Some(stdout) = probe.ollama_list()
    {
        for (model_ref, bytes) in parse_ollama_list(&stdout) {
            out.push(
                RuleCandidate::new(
                    "models.ollama.model",
                    format!("Ollama model {model_ref}"),
                    Category::ModelsDocker,
                    RiskTier::HighRiskExternal,
                    PathBuf::from(format!("ollama://{model_ref}")),
                    CleanStrategy::DelegateCli {
                        program: "ollama".to_string(),
                        args: vec!["rm".to_string(), model_ref.clone()],
                        preview_cmd: format!("ollama rm {model_ref}"),
                    },
                )
                .with_display_path(format!("ollama://{model_ref}"))
                .with_tags(["models", "ollama"])
                .with_active_processes(procs)
                .with_virtual(true)
                .with_precomputed_size(SizeBreakdown {
                    physical_bytes: bytes,
                    logical_bytes: bytes,
                    reclaimable_now_bytes: bytes,
                    shared_hardlink_bytes: 0,
                    cow_estimated: false,
                    file_count: 1,
                })
                .with_selected_by_default(false),
            );
        }
    }
}

/// 4.2 HuggingFace Hub (`models--*`, `datasets--*` T3) & Xet / `.incomplete` (T1).
/// Strictly protects `<HF_HOME>/token` and `<HF_HOME>/stored_tokens`.
fn detect_huggingface(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut hf_home_defaults = Vec::new();
    match os {
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                hf_home_defaults.push(cache.join("huggingface"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                hf_home_defaults.push(home.join(".cache").join("huggingface"));
            }
        }
        TargetOs::Windows => {
            if let Some(home) = ctx.paths.home_dir() {
                hf_home_defaults.push(home.join(".cache").join("huggingface"));
            }
        }
    }
    let hf_homes = resolve_env_or_defaults(ctx.paths, &["HF_HOME"], hf_home_defaults);

    // Hub cache dirs (`$HF_HUB_CACHE` / `$HUGGINGFACE_HUB_CACHE` / `<HF_HOME>/hub`)
    let hub_defaults: Vec<PathBuf> = hf_homes.iter().map(|h| h.join("hub")).collect();
    let hub_dirs = resolve_env_or_defaults(
        ctx.paths,
        &["HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"],
        hub_defaults,
    );

    for hub_dir in hub_dirs {
        if !is_real_dir(&hub_dir) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&hub_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();

                // Top-level partial downloads
                if is_real_file(&path) && name.ends_with(".incomplete") {
                    out.push(
                        RuleCandidate::new(
                            "models.huggingface.incomplete",
                            format!("HuggingFace partial download ({name})"),
                            Category::ModelsDocker,
                            RiskTier::SafeRebuildable,
                            path,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["models", "huggingface", "incomplete"]),
                    );
                    continue;
                }

                if !is_real_dir(&path) {
                    continue;
                }

                let is_model = name.starts_with("models--");
                let is_dataset = name.starts_with("datasets--");
                if !is_model && !is_dataset {
                    continue;
                }

                // Check `<repo>/blobs/*.incomplete` partial downloads -> T1
                let blobs_dir = path.join("blobs");
                let mut incomplete_files = Vec::new();
                let mut has_completed_blob = false;
                if is_real_dir(&blobs_dir)
                    && let Ok(blob_entries) = fs::read_dir(&blobs_dir)
                {
                    for blob_entry in blob_entries.flatten() {
                        let bp = blob_entry.path();
                        if !is_real_file(&bp) {
                            continue;
                        }
                        if blob_entry
                            .file_name()
                            .to_str()
                            .is_some_and(|s| s.ends_with(".incomplete"))
                        {
                            incomplete_files.push(bp);
                        } else {
                            has_completed_blob = true;
                        }
                    }
                }

                for inc in &incomplete_files {
                    let fname = inc
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("partial.incomplete");
                    out.push(
                        RuleCandidate::new(
                            "models.huggingface.incomplete",
                            format!("HuggingFace partial download ({name}/{fname})"),
                            Category::ModelsDocker,
                            RiskTier::SafeRebuildable,
                            inc,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["models", "huggingface", "incomplete"]),
                    );
                }

                let has_snapshots = is_real_dir(&path.join("snapshots"));
                // Only emit the T3 repo if it is not solely an aborted `.incomplete`-only folder.
                if incomplete_files.is_empty() || has_completed_blob || has_snapshots {
                    let pretty = format_hf_repo_name(&name);
                    let (rule_id, kind_label) = if is_model {
                        ("models.huggingface.model", "HuggingFace model")
                    } else {
                        ("models.huggingface.dataset", "HuggingFace dataset")
                    };
                    out.push(
                        RuleCandidate::new(
                            rule_id,
                            format!("{kind_label} ({pretty})"),
                            Category::ModelsDocker,
                            RiskTier::HighRiskExternal,
                            path,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["models", "huggingface"])
                        .with_selected_by_default(false),
                    );
                }
            }
        }
    }

    // Xet chunk cache (`$HF_XET_CACHE` / `<HF_HOME>/xet`) -> T1
    let xet_defaults: Vec<PathBuf> = hf_homes.iter().map(|h| h.join("xet")).collect();
    for xet_dir in resolve_env_or_defaults(ctx.paths, &["HF_XET_CACHE"], xet_defaults) {
        if is_real_dir(&xet_dir) {
            out.push(
                RuleCandidate::new(
                    "models.huggingface.xet",
                    "HuggingFace Xet chunk cache",
                    Category::ModelsDocker,
                    RiskTier::SafeRebuildable,
                    xet_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "huggingface", "xet"]),
            );
        }
    }
}

fn format_hf_repo_name(dir_name: &str) -> String {
    dir_name
        .strip_prefix("models--")
        .or_else(|| dir_name.strip_prefix("datasets--"))
        .unwrap_or(dir_name)
        .replace("--", "/")
}

/// 4.3 LM Studio models (T3) & app caches (T1).
fn detect_lm_studio(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = ["LM Studio", "lms"];
    let mut model_roots = Vec::new();

    if let Some(home) = ctx.paths.home_dir() {
        let concrete_cfg = home
            .join(".lmstudio")
            .join(".internal")
            .join("user-concrete-path.json");
        if let Some(custom) = read_lmstudio_custom_models_path(&concrete_cfg) {
            model_roots.push(custom);
        }
        model_roots.push(home.join(".lmstudio").join("models"));
        model_roots.push(home.join(".cache").join("lm-studio").join("models"));
    }
    if let Some(cache) = xdg_cache_home(ctx.paths) {
        model_roots.push(cache.join("lm-studio").join("models"));
    }

    for root in dedup_paths(model_roots) {
        if !is_real_dir(&root) {
            continue;
        }
        collect_lm_studio_model_dirs(&root, procs, out);
    }

    // App caches/logs -> T1
    for app_base in os_app_support_bases(ctx.paths, os) {
        let lms_app = app_base.join("LM Studio");
        if !is_real_dir(&lms_app) {
            continue;
        }
        for sub in ["Cache", "Code Cache", "GPUCache", "logs"] {
            let dir = lms_app.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        "models.lmstudio.app_cache",
                        format!("LM Studio {sub}"),
                        Category::ModelsDocker,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["models", "lmstudio", "cache"])
                    .with_active_processes(procs),
                );
            }
        }
    }
}

fn read_lmstudio_custom_models_path(cfg_path: &Path) -> Option<PathBuf> {
    let content = fs::read_to_string(cfg_path).ok()?;
    let val: Value = serde_json::from_str(&content).ok()?;
    let raw = match val {
        Value::String(s) => Some(s),
        Value::Object(map) => map
            .get("path")
            .or_else(|| map.get("modelsDir"))
            .or_else(|| map.get("modelsPath"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        _ => None,
    }?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn collect_lm_studio_model_dirs(root: &Path, procs: [&str; 2], out: &mut Vec<RuleCandidate>) {
    let Ok(publishers) = fs::read_dir(root) else {
        return;
    };
    for pub_entry in publishers.flatten() {
        let pub_path = pub_entry.path();
        if !is_real_dir(&pub_path) {
            continue;
        }
        let pub_name = pub_entry.file_name().to_string_lossy().into_owned();
        if pub_name.starts_with('.') {
            continue;
        }

        // Standard LM Studio layout is `<models>/<publisher>/<model-repo>/`.
        let mut emitted_nested = false;
        if let Ok(repos) = fs::read_dir(&pub_path) {
            for repo_entry in repos.flatten() {
                let repo_path = repo_entry.path();
                if is_real_dir(&repo_path) {
                    emitted_nested = true;
                    let repo_name = repo_entry.file_name().to_string_lossy().into_owned();
                    out.push(
                        RuleCandidate::new(
                            "models.lmstudio.model",
                            format!("LM Studio model ({pub_name}/{repo_name})"),
                            Category::ModelsDocker,
                            RiskTier::HighRiskExternal,
                            repo_path,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["models", "lmstudio"])
                        .with_active_processes(procs)
                        .with_selected_by_default(false),
                    );
                }
            }
        }
        if !emitted_nested {
            out.push(
                RuleCandidate::new(
                    "models.lmstudio.model",
                    format!("LM Studio model ({pub_name})"),
                    Category::ModelsDocker,
                    RiskTier::HighRiskExternal,
                    pub_path,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "lmstudio"])
                .with_active_processes(procs)
                .with_selected_by_default(false),
            );
        }
    }
}

/// 4.4 llama.cpp (`$LLAMA_CACHE`) GGUF download cache (T3).
fn detect_llama_cpp(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = ["llama-server", "llama-cli"];
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                defaults.push(base.join("llama.cpp"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("llama.cpp"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                defaults.push(local.join("llama.cpp").join("cache"));
            }
        }
    }

    for dir in resolve_env_or_defaults(ctx.paths, &["LLAMA_CACHE"], defaults) {
        if !is_real_dir(&dir) {
            continue;
        }
        let mut emitted_gguf = false;
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if is_real_file(&p)
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("gguf"))
                {
                    emitted_gguf = true;
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    out.push(
                        RuleCandidate::new(
                            "models.llamacpp.gguf",
                            format!("llama.cpp cached model ({fname})"),
                            Category::ModelsDocker,
                            RiskTier::HighRiskExternal,
                            p,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["models", "llama.cpp", "gguf"])
                        .with_active_processes(procs)
                        .with_selected_by_default(false),
                    );
                }
            }
        }
        if !emitted_gguf {
            out.push(
                RuleCandidate::new(
                    "models.llamacpp.cache",
                    "llama.cpp model download cache",
                    Category::ModelsDocker,
                    RiskTier::HighRiskExternal,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "llama.cpp"])
                .with_active_processes(procs)
                .with_selected_by_default(false),
            );
        }
    }
}

/// 4.4 vLLM compile/inductor/xformers cache (`$VLLM_CACHE_ROOT` -> T1).
fn detect_vllm(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("vllm"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                defaults.push(home.join(".cache").join("vllm"));
            }
        }
        TargetOs::Windows => {
            if let Some(home) = ctx.paths.home_dir() {
                defaults.push(home.join(".cache").join("vllm"));
            }
        }
    }

    for dir in resolve_env_or_defaults(ctx.paths, &["VLLM_CACHE_ROOT"], defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "models.vllm.cache",
                    "vLLM compile / inductor cache",
                    Category::ModelsDocker,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "vllm", "cache"])
                .with_active_processes(["vllm", "python", "python3"]),
            );
        }
    }
}

/// 4.4b PyTorch / TorchInductor (`T1`), Triton GPU kernel cache (`T1`),
/// and OpenAI Whisper / CLIP model weight caches (`T3`).
fn detect_pytorch_triton_and_audio_vision(
    ctx: &DiscoveryContext<'_>,
    os: TargetOs,
    out: &mut Vec<RuleCandidate>,
) {
    // PyTorch (`$TORCH_HOME` / `~/.cache/torch`) -> T1
    let mut torch_defaults = Vec::new();
    match os {
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                torch_defaults.push(cache.join("torch"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                torch_defaults.push(home.join(".cache").join("torch"));
            }
        }
        TargetOs::Windows => {
            if let Some(home) = ctx.paths.home_dir() {
                torch_defaults.push(home.join(".cache").join("torch"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["TORCH_HOME"], torch_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "models.pytorch.cache",
                    "PyTorch hub & compiled extensions cache",
                    Category::ModelsDocker,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "pytorch", "cache"])
                .with_active_processes(["python", "python3"]),
            );
        }
    }

    // TorchInductor compile cache (`$TORCHINDUCTOR_CACHE_DIR` or `<temp_dir>/torchinductor_*`) -> T1
    let mut inductor_dirs = Vec::new();
    if let Some(override_dir) = env_path(ctx.paths, "TORCHINDUCTOR_CACHE_DIR") {
        inductor_dirs.push(override_dir);
    } else {
        let temp = ctx.paths.temp_dir();
        if is_real_dir(&temp)
            && let Ok(entries) = fs::read_dir(&temp)
        {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                if fname
                    .to_str()
                    .is_some_and(|s| s.starts_with("torchinductor_"))
                {
                    let path = entry.path();
                    if is_real_dir(&path) {
                        inductor_dirs.push(path);
                    }
                }
            }
        }
    }
    for dir in dedup_paths(inductor_dirs) {
        if is_real_dir(&dir) {
            let label = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("torchinductor");
            out.push(
                RuleCandidate::new(
                    "models.pytorch.inductor",
                    format!("PyTorch TorchInductor cache ({label})"),
                    Category::ModelsDocker,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "pytorch", "inductor", "cache"])
                .with_active_processes(["python", "python3"]),
            );
        }
    }

    // Triton GPU kernel compile cache (`$TRITON_CACHE_DIR` / `~/.triton/cache`) -> T1
    let triton_defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".triton").join("cache")])
        .unwrap_or_default();
    for dir in resolve_env_or_defaults(ctx.paths, &["TRITON_CACHE_DIR"], triton_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "models.triton.cache",
                    "Triton GPU kernel compile cache",
                    Category::ModelsDocker,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["models", "triton", "cache"])
                .with_active_processes(["python", "python3"]),
            );
        }
    }

    // OpenAI Whisper & CLIP cached model weights (`~/.cache/whisper`, `~/.cache/clip`) -> T3
    for (subdir, rule_id, label, tag, procs) in [
        (
            "whisper",
            "models.whisper.cache",
            "OpenAI Whisper cached model weights",
            "whisper",
            &["whisper", "python", "python3"][..],
        ),
        (
            "clip",
            "models.clip.cache",
            "CLIP cached model weights",
            "clip",
            &["python", "python3"][..],
        ),
    ] {
        let mut defaults = Vec::new();
        match os {
            TargetOs::MacOs | TargetOs::Linux => {
                if let Some(cache) = xdg_cache_home(ctx.paths) {
                    defaults.push(cache.join(subdir));
                }
                if let Some(home) = ctx.paths.home_dir() {
                    defaults.push(home.join(".cache").join(subdir));
                }
            }
            TargetOs::Windows => {
                if let Some(home) = ctx.paths.home_dir() {
                    defaults.push(home.join(".cache").join(subdir));
                }
            }
        }
        for dir in dedup_paths(defaults) {
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::ModelsDocker,
                        RiskTier::HighRiskExternal,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["models", tag])
                    .with_active_processes(procs.iter().copied())
                    .with_selected_by_default(false),
                );
            }
        }
    }
}

/// Pure parser for `docker buildx du` tabular output, supporting both summary lines
/// (`Reclaimable:` / `Total:`) and individual `ID RECLAIMABLE SIZE ...` cache records.
pub fn parse_docker_buildx_du(output: &str) -> Option<DockerBuildxDuSummary> {
    let mut summary_reclaimable: Option<u64> = None;
    let mut summary_total: Option<u64> = None;
    let mut row_reclaimable: u64 = 0;
    let mut row_total: u64 = 0;
    let mut entry_count: u64 = 0;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("id ") || lower.starts_with("id\t") {
            continue;
        }
        if let Some(rest) = strip_ascii_prefix_ci(line, "reclaimable:") {
            summary_reclaimable = Some(parse_human_size_bytes(rest.trim()));
            continue;
        }
        if let Some(rest) = strip_ascii_prefix_ci(line, "total:") {
            summary_total = Some(parse_human_size_bytes(rest.trim()));
            continue;
        }

        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3
            && (cols[1].eq_ignore_ascii_case("true") || cols[1].eq_ignore_ascii_case("false"))
        {
            let size_bytes =
                if cols.len() >= 4 && cols[2].chars().all(|c| c.is_ascii_digit() || c == '.') {
                    parse_human_size_bytes(&format!("{} {}", cols[2], cols[3]))
                } else {
                    parse_human_size_bytes(cols[2])
                };
            entry_count = entry_count.saturating_add(1);
            row_total = row_total.saturating_add(size_bytes);
            if cols[1].eq_ignore_ascii_case("true") {
                row_reclaimable = row_reclaimable.saturating_add(size_bytes);
            }
        }
    }

    if summary_reclaimable.is_none() && summary_total.is_none() && entry_count == 0 {
        return None;
    }

    let reclaimable_bytes = summary_reclaimable.unwrap_or(row_reclaimable);
    let total_bytes = summary_total.unwrap_or(row_total).max(reclaimable_bytes);

    Some(DockerBuildxDuSummary {
        total_bytes,
        reclaimable_bytes,
        entry_count,
    })
}

fn strip_ascii_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn matches_default_docker_builder(
    df_build_cache: Option<(u64, u64)>,
    buildx: &DockerBuildxDuSummary,
) -> bool {
    let Some((df_total, df_reclaim)) = df_build_cache else {
        return false;
    };
    if df_reclaim == 0 {
        return false;
    }
    let approx_eq = |a: u64, b: u64| -> bool {
        let diff = a.abs_diff(b);
        let tol = (a.max(b) / 50).max(1_000_000);
        diff <= tol
    };
    approx_eq(df_reclaim, buildx.reclaimable_bytes)
        && (df_total == 0 || approx_eq(df_total, buildx.total_bytes))
}

/// Parses `docker system df --format json` (both NDJSON lines and JSON array formats).
pub fn parse_docker_system_df(output: &str) -> Vec<DockerDfRow> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut values = Vec::new();
    if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(trimmed) {
            values = arr;
        }
    } else {
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(l) {
                values.push(val);
            }
        }
    }

    let mut rows = Vec::with_capacity(values.len());
    for val in values {
        let Some(kind) = val.get("Type").and_then(Value::as_str) else {
            continue;
        };
        let total_bytes = val
            .get("Size")
            .and_then(Value::as_str)
            .map(parse_human_size_bytes)
            .unwrap_or(0);
        let reclaimable_bytes = val
            .get("Reclaimable")
            .and_then(Value::as_str)
            .map(parse_human_size_bytes)
            .unwrap_or(0);
        let total_count = val
            .get("TotalCount")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let active_count = val
            .get("Active")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);

        rows.push(DockerDfRow {
            kind: kind.to_string(),
            total_bytes,
            reclaimable_bytes,
            total_count,
            active_count,
        });
    }
    rows
}

/// Parses human-formatted Docker / Ollama sizes (e.g. `"1.2GB (50%)"`, `"450 MiB"`, `"0B"`, `"32.5kB"`).
pub fn parse_human_size_bytes(raw: &str) -> u64 {
    // Strip trailing percentage annotation such as `"1.2GB (50%)"` -> `"1.2GB"`.
    let cleaned = raw.split('(').next().unwrap_or(raw).trim();
    if cleaned.is_empty() {
        return 0;
    }

    let mut num_end = 0usize;
    for (idx, ch) in cleaned.char_indices() {
        if ch.is_ascii_digit() || ch == '.' {
            num_end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return 0;
    }
    let Ok(value) = cleaned[..num_end].parse::<f64>() else {
        return 0;
    };
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    let unit = cleaned[num_end..].trim().to_ascii_lowercase();
    let multiplier: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1_024.0,
        "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };
    (value * multiplier).round().clamp(0.0, u64::MAX as f64) as u64
}

/// 4.5 Docker CLI reclaimable resources via concurrent `docker system df --format json`
/// and `docker buildx du` (deduplicating Buildx when it matches the default Docker Builder).
fn detect_docker_cli(probe: &dyn RuntimeProbe, out: &mut Vec<RuleCandidate>) {
    let (df_stdout, buildx_stdout) =
        rayon::join(|| probe.docker_system_df(), || probe.docker_buildx_du());

    let mut default_build_cache: Option<(u64, u64)> = None;

    if let Some(stdout) = df_stdout {
        for row in parse_docker_system_df(&stdout) {
            let kind_lower = row.kind.to_ascii_lowercase();
            if kind_lower.contains("build") {
                default_build_cache = Some((row.total_bytes, row.reclaimable_bytes));
            }
            if row.reclaimable_bytes == 0 {
                continue;
            }
            let size = SizeBreakdown {
                physical_bytes: row.reclaimable_bytes,
                logical_bytes: row.total_bytes.max(row.reclaimable_bytes),
                reclaimable_now_bytes: row.reclaimable_bytes,
                shared_hardlink_bytes: 0,
                cow_estimated: false,
                file_count: row.total_count.max(1),
            };

            let (rule_id, name, risk, args, preview, tags, selected_default): (
                &str,
                &str,
                RiskTier,
                Vec<String>,
                &str,
                Vec<&str>,
                Option<bool>,
            ) = if kind_lower.contains("build") {
                (
                    "docker.build_cache",
                    "Docker BuildKit / Buildx cache",
                    RiskTier::SafeRebuildable,
                    vec!["builder".into(), "prune".into(), "-f".into()],
                    "docker builder prune -f",
                    vec!["docker", "build-cache"],
                    None,
                )
            } else if kind_lower.contains("image") {
                (
                    "docker.dangling_images",
                    "Docker dangling images (<none>)",
                    RiskTier::SafeRebuildable,
                    vec!["image".into(), "prune".into(), "-f".into()],
                    "docker image prune -f",
                    vec!["docker", "images"],
                    None,
                )
            } else if kind_lower.contains("container") {
                (
                    "docker.stopped_containers",
                    "Docker stopped containers",
                    RiskTier::CautionHistory,
                    vec!["container".into(), "prune".into(), "-f".into()],
                    "docker container prune -f",
                    vec!["docker", "containers"],
                    Some(false),
                )
            } else if kind_lower.contains("volume") {
                (
                    "docker.unused_volumes",
                    "Docker unused volumes (HIGH RISK — may contain DB data!)",
                    RiskTier::HighRiskExternal,
                    vec!["volume".into(), "prune".into(), "-f".into()],
                    "docker volume prune -f",
                    vec!["docker", "volumes", "high-risk"],
                    Some(false),
                )
            } else {
                continue;
            };

            let virtual_path = PathBuf::from(format!("docker://{rule_id}"));
            let mut cand = RuleCandidate::new(
                rule_id,
                name,
                Category::ModelsDocker,
                risk,
                &virtual_path,
                CleanStrategy::DelegateCli {
                    program: "docker".to_string(),
                    args,
                    preview_cmd: preview.to_string(),
                },
            )
            .with_display_path(format!("docker://{rule_id}"))
            .with_tags(tags)
            .with_virtual(true)
            .with_precomputed_size(size);

            if let Some(sel) = selected_default {
                cand = cand.with_selected_by_default(sel);
            }
            out.push(cand);
        }
    }

    if let Some(stdout) = buildx_stdout
        && let Some(summary) = parse_docker_buildx_du(&stdout)
        && summary.reclaimable_bytes > 0
        && !matches_default_docker_builder(default_build_cache, &summary)
    {
        let size = SizeBreakdown {
            physical_bytes: summary.reclaimable_bytes,
            logical_bytes: summary.total_bytes.max(summary.reclaimable_bytes),
            reclaimable_now_bytes: summary.reclaimable_bytes,
            shared_hardlink_bytes: 0,
            cow_estimated: false,
            file_count: summary.entry_count.max(1),
        };
        let virtual_path = PathBuf::from("docker://docker.buildx_cache");
        out.push(
            RuleCandidate::new(
                "docker.buildx_cache",
                "Docker Buildx container builder cache",
                Category::ModelsDocker,
                RiskTier::SafeRebuildable,
                &virtual_path,
                CleanStrategy::DelegateCli {
                    program: "docker".to_string(),
                    args: vec!["buildx".into(), "prune".into(), "-f".into()],
                    preview_cmd: "docker buildx prune -f".to_string(),
                },
            )
            .with_display_path("docker://docker.buildx_cache")
            .with_tags(["docker", "buildx", "build-cache"])
            .with_virtual(true)
            .with_precomputed_size(size),
        );
    }
}

/// 4.5 Read-only VM virtual disk compaction advisories (`CleanStrategy::AdvisoryOnly`).
/// NEVER deletes sparse VM disks (`Docker.raw`, OrbStack `data.img`, Colima, Windows VHDX).
fn detect_vm_disks_advisory(
    ctx: &DiscoveryContext<'_>,
    os: TargetOs,
    out: &mut Vec<RuleCandidate>,
) {
    match os {
        TargetOs::MacOs => {
            let Some(home) = ctx.paths.home_dir() else {
                return;
            };

            // macOS Docker Desktop: Docker.raw
            let docker_raw = home
                .join("Library")
                .join("Containers")
                .join("com.docker.docker")
                .join("Data")
                .join("vms")
                .join("0")
                .join("data")
                .join("Docker.raw");
            if let Some((size, mtime)) = measure_advisory_file(&docker_raw) {
                out.push(
                    RuleCandidate::new(
                        "docker.vm.docker_raw_macos",
                        "Docker Desktop sparse VM disk (Docker.raw — compaction advisory)",
                        Category::ModelsDocker,
                        RiskTier::HighRiskExternal,
                        docker_raw,
                        CleanStrategy::AdvisoryOnly {
                            guidance_key: "docker_raw_macos".to_string(),
                        },
                    )
                    .with_tags(["docker", "vm-disk", "advisory"])
                    .with_precomputed_size(size)
                    .with_precomputed_mtime_ms(mtime)
                    .with_selected_by_default(false),
                );
            }

            // macOS OrbStack: data.img
            let orbstack = home
                .join("Library")
                .join("Group Containers")
                .join("group.dev.orbstack")
                .join("data")
                .join("data.img");
            if let Some((size, mtime)) = measure_advisory_file(&orbstack) {
                out.push(
                    RuleCandidate::new(
                        "docker.vm.orbstack_macos",
                        "OrbStack VM disk (data.img — trim advisory)",
                        Category::ModelsDocker,
                        RiskTier::HighRiskExternal,
                        orbstack,
                        CleanStrategy::AdvisoryOnly {
                            guidance_key: "orbstack_macos".to_string(),
                        },
                    )
                    .with_tags(["docker", "orbstack", "vm-disk", "advisory"])
                    .with_precomputed_size(size)
                    .with_precomputed_mtime_ms(mtime)
                    .with_selected_by_default(false),
                );
            }

            // macOS Colima: ~/.colima/<profile>/
            let colima_root = home.join(".colima");
            if is_real_dir(&colima_root)
                && let Ok(entries) = fs::read_dir(&colima_root)
            {
                for entry in entries.flatten() {
                    let profile_dir = entry.path();
                    if !is_real_dir(&profile_dir) {
                        continue;
                    }
                    let profile_name = entry.file_name().to_string_lossy().into_owned();
                    if profile_name.starts_with('_') || profile_name.starts_with('.') {
                        continue;
                    }
                    let diffdisk = colima_root
                        .join("_lima")
                        .join(format!("colima-{profile_name}"))
                        .join("diffdisk");
                    let alt_diffdisk = colima_root.join("_lima").join("colima").join("diffdisk");

                    let (target_path, precomputed) =
                        if let Some(m) = measure_advisory_file(&diffdisk) {
                            (diffdisk, Some(m))
                        } else if profile_name == "default"
                            && let Some(m) = measure_advisory_file(&alt_diffdisk)
                        {
                            (alt_diffdisk, Some(m))
                        } else {
                            let advisory =
                                measure_advisory_dir(&profile_dir, ctx.mount_guard, ctx.cancel);
                            (profile_dir, Some(advisory))
                        };

                    let mut cand = RuleCandidate::new(
                        "docker.vm.colima_macos",
                        format!("Colima VM profile ({profile_name} — compaction advisory)"),
                        Category::ModelsDocker,
                        RiskTier::HighRiskExternal,
                        target_path,
                        CleanStrategy::AdvisoryOnly {
                            guidance_key: "colima_macos".to_string(),
                        },
                    )
                    .with_tags(["docker", "colima", "vm-disk", "advisory"])
                    .with_selected_by_default(false);

                    if let Some((size, mtime)) = precomputed {
                        cand = cand
                            .with_precomputed_size(size)
                            .with_precomputed_mtime_ms(mtime);
                    }
                    out.push(cand);
                }
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                for (rel, label) in [
                    (
                        "Docker/wsl/disk/docker_data.vhdx",
                        "Docker Desktop WSL2 disk (docker_data.vhdx — compaction advisory)",
                    ),
                    (
                        "Docker/wsl/data/ext4.vhdx",
                        "Docker Desktop WSL2 legacy disk (ext4.vhdx — compaction advisory)",
                    ),
                ] {
                    let vhdx = local.join(rel);
                    if let Some((size, mtime)) = measure_advisory_file(&vhdx) {
                        out.push(
                            RuleCandidate::new(
                                "docker.vm.wsl2_vhdx_windows",
                                label,
                                Category::ModelsDocker,
                                RiskTier::HighRiskExternal,
                                vhdx,
                                CleanStrategy::AdvisoryOnly {
                                    guidance_key: "wsl2_vhdx_windows".to_string(),
                                },
                            )
                            .with_tags(["docker", "wsl2", "vm-disk", "advisory"])
                            .with_precomputed_size(size)
                            .with_precomputed_mtime_ms(mtime)
                            .with_selected_by_default(false),
                        );
                    }
                }
            }
        }
        TargetOs::Linux => {
            // Linux Docker reclaims space directly on host FS via `docker ... prune`;
            // never inspect or touch `/var/lib/docker` directly.
        }
    }
}

/// Runs an external read-only inspection CLI with a strict wall-clock timeout.
fn run_cli_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut buf = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut buf);
                }
                return Some(buf);
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use cleaner_core::{AppConfig, MountGuard, ScanOptions, StaticPathProvider};
    use tempfile::TempDir;

    use super::*;

    struct MockRuntimeProbe {
        docker_df: Option<String>,
        docker_buildx: Option<String>,
        ollama_list: Option<String>,
    }

    impl RuntimeProbe for MockRuntimeProbe {
        fn docker_system_df(&self) -> Option<String> {
            self.docker_df.clone()
        }

        fn docker_buildx_du(&self) -> Option<String> {
            self.docker_buildx.clone()
        }

        fn ollama_list(&self) -> Option<String> {
            self.ollama_list.clone()
        }
    }

    fn test_ctx<'a>(
        paths: &'a StaticPathProvider,
        config: &'a AppConfig,
        options: &'a ScanOptions,
        mount_guard: &'a MountGuard,
        cancel: &'a Arc<AtomicBool>,
    ) -> DiscoveryContext<'a> {
        DiscoveryContext {
            paths,
            config,
            options,
            mount_guard,
            cancel,
        }
    }

    #[test]
    fn ollama_manifest_parser_deduplicates_shared_blobs_and_delegates_rm() {
        let tmp = TempDir::new().unwrap();
        let models_root = tmp.path().join("ollama-models");
        let manifests = models_root
            .join("manifests")
            .join("registry.ollama.ai")
            .join("library");
        let blobs = models_root.join("blobs");
        fs::create_dir_all(manifests.join("llama3")).unwrap();
        fs::create_dir_all(manifests.join("qwen2")).unwrap();
        fs::create_dir_all(&blobs).unwrap();

        // Shared base blob + two model-specific blobs
        fs::write(blobs.join("sha256-shared111"), vec![1u8; 8192]).unwrap();
        fs::write(blobs.join("sha256-llama222"), vec![2u8; 16384]).unwrap();
        fs::write(blobs.join("sha256-qwen333"), vec![3u8; 4096]).unwrap();

        fs::write(
            manifests.join("llama3").join("latest"),
            r#"{
                "schemaVersion": 2,
                "config": { "digest": "sha256:shared111", "size": 8192 },
                "layers": [
                    { "digest": "sha256:llama222", "size": 16384 }
                ]
            }"#,
        )
        .unwrap();
        fs::write(
            manifests.join("qwen2").join("7b"),
            r#"{
                "schemaVersion": 2,
                "config": { "digest": "sha256:shared111", "size": 8192 },
                "layers": [
                    { "digest": "sha256:qwen333", "size": 4096 }
                ]
            }"#,
        )
        .unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("OLLAMA_MODELS", models_root.to_string_lossy());
        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let detector =
            ModelsDockerDetector::with_probe(TargetOs::MacOs, Arc::new(NoopRuntimeProbe));
        let items = detector.detect(&ctx);

        let llama = items
            .iter()
            .find(|c| c.name.contains("llama3:latest"))
            .unwrap();
        assert_eq!(llama.risk_tier, RiskTier::HighRiskExternal);
        assert_eq!(
            llama.strategy,
            CleanStrategy::DelegateCli {
                program: "ollama".to_string(),
                args: vec!["rm".to_string(), "llama3:latest".to_string()],
                preview_cmd: "ollama rm llama3:latest".to_string(),
            }
        );
        let llama_size = llama.precomputed_size.unwrap();
        assert!(llama_size.reclaimable_now_bytes > 0);
        assert!(llama_size.shared_hardlink_bytes > 0);
        assert_eq!(
            llama_size.physical_bytes,
            llama_size.reclaimable_now_bytes + llama_size.shared_hardlink_bytes
        );

        let qwen = items.iter().find(|c| c.name.contains("qwen2:7b")).unwrap();
        assert_eq!(
            qwen.strategy,
            CleanStrategy::DelegateCli {
                program: "ollama".to_string(),
                args: vec!["rm".to_string(), "qwen2:7b".to_string()],
                preview_cmd: "ollama rm qwen2:7b".to_string(),
            }
        );
    }

    #[test]
    fn huggingface_detects_models_xet_incomplete_and_protects_tokens() {
        let tmp = TempDir::new().unwrap();
        let hf_home = tmp.path().join("hf-home");
        let model_dir = hf_home.join("hub").join("models--meta--llama");
        let ds_dir = hf_home.join("hub").join("datasets--org--corpus");
        let xet_dir = hf_home.join("xet");

        fs::create_dir_all(model_dir.join("blobs")).unwrap();
        fs::create_dir_all(model_dir.join("snapshots").join("rev1")).unwrap();
        fs::write(model_dir.join("blobs").join("weights"), b"w").unwrap();
        let incomplete = model_dir.join("blobs").join("chunk.incomplete");
        fs::write(&incomplete, b"part").unwrap();

        fs::create_dir_all(ds_dir.join("snapshots")).unwrap();
        fs::create_dir_all(&xet_dir).unwrap();

        // Auth credentials that MUST NEVER be emitted
        fs::write(hf_home.join("token"), b"hf_secret_token").unwrap();
        fs::write(hf_home.join("stored_tokens"), b"hf_secret_2").unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("HF_HOME", hf_home.to_string_lossy());
        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let detector =
            ModelsDockerDetector::with_probe(TargetOs::Linux, Arc::new(NoopRuntimeProbe));
        let items = detector.detect(&ctx);

        assert_eq!(
            items
                .iter()
                .find(|c| c.path == model_dir)
                .unwrap()
                .risk_tier,
            RiskTier::HighRiskExternal
        );
        assert_eq!(
            items.iter().find(|c| c.path == ds_dir).unwrap().risk_tier,
            RiskTier::HighRiskExternal
        );
        assert_eq!(
            items.iter().find(|c| c.path == xet_dir).unwrap().risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == incomplete)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );

        // Protect HF_HOME root, token, and stored_tokens!
        assert!(!items.iter().any(|c| c.path == hf_home));
        assert!(!items.iter().any(|c| c.path == hf_home.join("token")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == hf_home.join("stored_tokens"))
        );
    }

    #[test]
    fn docker_df_parser_and_vm_disk_advisory_only() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());

        // Fake macOS Docker.raw sparse file
        let docker_raw = provider
            .home
            .join("Library")
            .join("Containers")
            .join("com.docker.docker")
            .join("Data")
            .join("vms")
            .join("0")
            .join("data")
            .join("Docker.raw");
        fs::create_dir_all(docker_raw.parent().unwrap()).unwrap();
        fs::write(&docker_raw, vec![0u8; 8192]).unwrap();

        let mock_df = r#"
{"Active":"1","Reclaimable":"1.2GB (50%)","Size":"2.4GB","TotalCount":"3","Type":"Images"}
{"Active":"0","Reclaimable":"150MB (100%)","Size":"150MB","TotalCount":"2","Type":"Containers"}
{"Active":"1","Reclaimable":"500MB (80%)","Size":"625MB","TotalCount":"2","Type":"Local Volumes"}
{"Active":"0","Reclaimable":"4.8GB","Size":"4.8GB","TotalCount":"12","Type":"Build Cache"}
"#;
        let probe = Arc::new(MockRuntimeProbe {
            docker_df: Some(mock_df.to_string()),
            docker_buildx: None,
            ollama_list: None,
        });

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let detector = ModelsDockerDetector::with_probe(TargetOs::MacOs, probe);
        let items = detector.detect(&ctx);

        let build_cache = items
            .iter()
            .find(|c| c.rule_id == "docker.build_cache")
            .unwrap();
        assert_eq!(build_cache.risk_tier, RiskTier::SafeRebuildable);
        assert_eq!(
            build_cache.precomputed_size.unwrap().reclaimable_now_bytes,
            4_800_000_000
        );

        let volumes = items
            .iter()
            .find(|c| c.rule_id == "docker.unused_volumes")
            .unwrap();
        assert_eq!(volumes.risk_tier, RiskTier::HighRiskExternal);
        assert_eq!(volumes.selected_by_default, Some(false));

        let raw_item = items.iter().find(|c| c.path == docker_raw).unwrap();
        assert_eq!(
            raw_item.strategy,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "docker_raw_macos".to_string()
            }
        );
        assert_eq!(raw_item.selected_by_default, Some(false));
        assert_eq!(raw_item.precomputed_size.unwrap().reclaimable_now_bytes, 0);
        assert_eq!(raw_item.precomputed_size.unwrap().logical_bytes, 8192);
    }

    #[test]
    fn windows_vhdx_and_lmstudio_llamacpp_vllm_detected() {
        let tmp = TempDir::new().unwrap();
        let local_app = tmp.path().join("LocalAppData");
        let llama_cache = tmp.path().join("llama-cache");
        let vllm_cache = tmp.path().join("vllm-cache");

        let vhdx = local_app
            .join("Docker")
            .join("wsl")
            .join("disk")
            .join("docker_data.vhdx");
        fs::create_dir_all(vhdx.parent().unwrap()).unwrap();
        fs::write(&vhdx, vec![1u8; 4096]).unwrap();

        fs::create_dir_all(&llama_cache).unwrap();
        let gguf = llama_cache.join("qwen2.5-7b.gguf");
        fs::write(&gguf, b"gguf").unwrap();
        fs::create_dir_all(&vllm_cache).unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("LOCALAPPDATA", local_app.to_string_lossy())
            .with_env("LLAMA_CACHE", llama_cache.to_string_lossy())
            .with_env("VLLM_CACHE_ROOT", vllm_cache.to_string_lossy());

        let lms_model = provider
            .home
            .join(".lmstudio")
            .join("models")
            .join("mlx-community")
            .join("llama-3");
        fs::create_dir_all(&lms_model).unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let detector =
            ModelsDockerDetector::with_probe(TargetOs::Windows, Arc::new(NoopRuntimeProbe));
        let items = detector.detect(&ctx);

        let vhdx_item = items.iter().find(|c| c.path == vhdx).unwrap();
        assert_eq!(
            vhdx_item.strategy,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "wsl2_vhdx_windows".to_string()
            }
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == gguf && c.risk_tier == RiskTier::HighRiskExternal)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == vllm_cache && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == lms_model && c.risk_tier == RiskTier::HighRiskExternal)
        );
    }

    #[test]
    fn orbstack_colima_advisories_and_ollama_list_fallback_work() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());

        let orb = provider
            .home
            .join("Library")
            .join("Group Containers")
            .join("group.dev.orbstack")
            .join("data")
            .join("data.img");
        fs::create_dir_all(orb.parent().unwrap()).unwrap();
        fs::write(&orb, vec![0u8; 4096]).unwrap();

        let colima_profile = provider.home.join(".colima").join("default");
        let colima_disk = provider
            .home
            .join(".colima")
            .join("_lima")
            .join("colima")
            .join("diffdisk");
        fs::create_dir_all(&colima_profile).unwrap();
        fs::create_dir_all(colima_disk.parent().unwrap()).unwrap();
        fs::write(&colima_disk, vec![0u8; 8192]).unwrap();

        let probe = Arc::new(MockRuntimeProbe {
            docker_df: None,
            docker_buildx: None,
            ollama_list: Some(
                "NAME                ID              SIZE      MODIFIED\n\
                 deepseek-r1:8b      abcdef123456    4.9 GB    3 days ago\n"
                    .to_string(),
            ),
        });

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let detector = ModelsDockerDetector::with_probe(TargetOs::MacOs, probe);
        let items = detector.detect(&ctx);

        let orb_item = items.iter().find(|c| c.path == orb).unwrap();
        assert_eq!(
            orb_item.strategy,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "orbstack_macos".to_string()
            }
        );
        let colima_item = items.iter().find(|c| c.path == colima_disk).unwrap();
        assert_eq!(
            colima_item.strategy,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "colima_macos".to_string()
            }
        );
        let ds = items
            .iter()
            .find(|c| c.name.contains("deepseek-r1:8b"))
            .unwrap();
        assert_eq!(ds.precomputed_size.unwrap().physical_bytes, 4_900_000_000);
        assert_eq!(
            ds.strategy,
            CleanStrategy::DelegateCli {
                program: "ollama".to_string(),
                args: vec!["rm".to_string(), "deepseek-r1:8b".to_string()],
                preview_cmd: "ollama rm deepseek-r1:8b".to_string(),
            }
        );
    }

    #[test]
    fn parse_docker_buildx_du_and_deduplicates_default_vs_container_builder() {
        let sample = "\
ID                              RECLAIMABLE     SIZE            LAST ACCESSED
abc123def456*                   true            1.45GB          2 days ago
def789abc012                    true            250MB           5 hours ago
xyz999aaa111                    false           500MB           1 minute ago
Reclaimable:    1.70GB
Total:          2.20GB
";
        let summary = parse_docker_buildx_du(sample).unwrap();
        assert_eq!(summary.entry_count, 3);
        assert_eq!(summary.reclaimable_bytes, 1_700_000_000);
        assert_eq!(summary.total_bytes, 2_200_000_000);

        // Rows-only fallback (no summary footer)
        let rows_only = "\
ID          RECLAIMABLE   SIZE      LAST ACCESSED
aaa111      true          300 MB    1 day ago
bbb222      false         200 MB    1 min ago
";
        let parsed_rows = parse_docker_buildx_du(rows_only).unwrap();
        assert_eq!(parsed_rows.entry_count, 2);
        assert_eq!(parsed_rows.reclaimable_bytes, 300_000_000);
        assert_eq!(parsed_rows.total_bytes, 500_000_000);

        // Empty / daemon error output returns None
        assert!(parse_docker_buildx_du("ERROR: cannot connect to docker daemon").is_none());

        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());
        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        // Case 1: Buildx matches default Docker Builder cache -> MUST deduplicate!
        let matching_df = r#"{"Active":"0","Reclaimable":"1.7GB","Size":"2.2GB","TotalCount":"3","Type":"Build Cache"}"#;
        let matching_probe = Arc::new(MockRuntimeProbe {
            docker_df: Some(matching_df.to_string()),
            docker_buildx: Some(sample.to_string()),
            ollama_list: None,
        });
        let items_matched =
            ModelsDockerDetector::with_probe(TargetOs::Linux, matching_probe).detect(&ctx);
        assert!(
            items_matched
                .iter()
                .any(|c| c.rule_id == "docker.build_cache")
        );
        assert!(
            !items_matched
                .iter()
                .any(|c| c.rule_id == "docker.buildx_cache")
        );

        // Case 2: Non-default Buildx container builder (different size from `docker system df`) -> MUST emit!
        let zero_df = r#"{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Build Cache"}"#;
        let distinct_probe = Arc::new(MockRuntimeProbe {
            docker_df: Some(zero_df.to_string()),
            docker_buildx: Some(sample.to_string()),
            ollama_list: None,
        });
        let items_distinct =
            ModelsDockerDetector::with_probe(TargetOs::Linux, distinct_probe).detect(&ctx);
        let buildx = items_distinct
            .iter()
            .find(|c| c.rule_id == "docker.buildx_cache")
            .unwrap();
        assert_eq!(buildx.risk_tier, RiskTier::SafeRebuildable);
        assert_eq!(
            buildx.precomputed_size.unwrap().reclaimable_now_bytes,
            1_700_000_000
        );
        assert_eq!(
            buildx.strategy,
            CleanStrategy::DelegateCli {
                program: "docker".to_string(),
                args: vec!["buildx".into(), "prune".into(), "-f".into()],
                preview_cmd: "docker buildx prune -f".to_string(),
            }
        );

        // Case 3: Both non-zero default Build Cache AND distinct non-default Buildx container builder -> emit BOTH!
        let other_df = r#"{"Active":"0","Reclaimable":"4.8GB","Size":"4.8GB","TotalCount":"9","Type":"Build Cache"}"#;
        let both_probe = Arc::new(MockRuntimeProbe {
            docker_df: Some(other_df.to_string()),
            docker_buildx: Some(sample.to_string()),
            ollama_list: None,
        });
        let items_both = ModelsDockerDetector::with_probe(TargetOs::Linux, both_probe).detect(&ctx);
        assert!(items_both.iter().any(|c| c.rule_id == "docker.build_cache"));
        assert!(
            items_both
                .iter()
                .any(|c| c.rule_id == "docker.buildx_cache")
        );
    }

    #[test]
    fn pytorch_inductor_triton_whisper_and_clip_caches_detected() {
        let tmp = TempDir::new().unwrap();
        let torch_home = tmp.path().join("custom-torch");
        let triton_cache = tmp.path().join("custom-triton");
        fs::create_dir_all(&torch_home).unwrap();
        fs::create_dir_all(&triton_cache).unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("TORCH_HOME", torch_home.to_string_lossy())
            .with_env("TRITON_CACHE_DIR", triton_cache.to_string_lossy());

        let inductor_dir = provider.temp.join("torchinductor_alice");
        let whisper_dir = provider.home.join(".cache").join("whisper");
        let clip_dir = provider.home.join(".cache").join("clip");
        fs::create_dir_all(&inductor_dir).unwrap();
        fs::create_dir_all(&whisper_dir).unwrap();
        fs::create_dir_all(&clip_dir).unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ModelsDockerDetector::with_probe(TargetOs::Linux, Arc::new(NoopRuntimeProbe))
            .detect(&ctx);

        assert_eq!(
            items
                .iter()
                .find(|c| c.path == torch_home)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == inductor_dir)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == triton_cache)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        let whisper = items.iter().find(|c| c.path == whisper_dir).unwrap();
        assert_eq!(whisper.risk_tier, RiskTier::HighRiskExternal);
        assert_eq!(whisper.selected_by_default, Some(false));

        let clip = items.iter().find(|c| c.path == clip_dir).unwrap();
        assert_eq!(clip.risk_tier, RiskTier::HighRiskExternal);
        assert_eq!(clip.selected_by_default, Some(false));

        // Verify default ~/.cache/torch and ~/.triton/cache when env overrides are unset
        let default_provider = StaticPathProvider::from_root(tmp.path());
        let default_torch = default_provider.home.join(".cache").join("torch");
        let default_triton = default_provider.home.join(".triton").join("cache");
        fs::create_dir_all(&default_torch).unwrap();
        fs::create_dir_all(&default_triton).unwrap();
        let default_cfg = AppConfig::default_for_provider(&default_provider);
        let default_ctx = test_ctx(&default_provider, &default_cfg, &opts, &mg, &cancel);
        let default_items =
            ModelsDockerDetector::with_probe(TargetOs::MacOs, Arc::new(NoopRuntimeProbe))
                .detect(&default_ctx);
        assert!(default_items.iter().any(|c| c.path == default_torch));
        assert!(default_items.iter().any(|c| c.path == default_triton));
    }
}
