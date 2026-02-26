//! Utilities for calling `nix-prefetch` on packages.

use std::io::Write;
use std::process::Command;

use crate::metadata::PackageIdShortener;
use crate::resolve::{CrateDerivation, CratesIoSource, GitSource, RegistrySource, ResolvedSource};
use crate::GenerateConfig;
use anyhow::bail;
use anyhow::format_err;
use anyhow::Error;
use cargo_metadata::PackageId;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

/// Extracts `(name, version)` from a package ID string in either format:
/// - Old: `"name version (source)"` → split on spaces, take first two tokens
/// - New: `"source#name@version"` → split on `#`, then on `@`
///
/// Returns `None` for malformed IDs or new-format IDs without a name (e.g. `"source#version"`).
fn parse_package_id_components(repr: &str) -> Option<(String, String)> {
    if repr.contains(' ') {
        // Old format: "name version (source)" or "name version"
        let mut parts = repr.split_whitespace();
        let name = parts.next()?;
        let version = parts.next()?;
        Some((name.to_string(), version.to_string()))
    } else if let Some(fragment) = repr.split_once('#').map(|(_, f)| f) {
        // New format: "source#name@version"
        let (name, version) = fragment.split_once('@')?;
        Some((name.to_string(), version.to_string()))
    } else {
        None
    }
}

/// The source is important because we need to store only hashes for which we performed
/// a prefetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashSource {
    Prefetched,
    Existing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HashWithSource {
    sha256: String,
    source: HashSource,
}

/// A source with all the packages that depend on it and a potentially preexisting hash.
#[derive(Debug)]
struct SourcePrefetchBundle<'a> {
    source: &'a ResolvedSource,
    packages: &'a Vec<&'a CrateDerivation>,
    hash: Option<HashWithSource>,
}

/// Uses `nix-prefetch` to get the hashes of the sources for the given packages if they come from crates.io.
///
/// Uses and updates the existing hashes in the `config.crate_hash_json` file.
pub fn prefetch(
    config: &GenerateConfig,
    from_lock_file: &HashMap<PackageId, String>,
    crate_derivations: &[CrateDerivation],
    id_shortener: &PackageIdShortener,
) -> Result<BTreeMap<PackageId, String>, Error> {
    let hashes_string: String = if config.read_crate_hashes {
        std::fs::read_to_string(&config.crate_hashes_json).unwrap_or_else(|_| "{}".to_string())
    } else {
        "{}".to_string()
    };

    let old_prefetched_hashes: BTreeMap<PackageId, String> = serde_json::from_str(&hashes_string)?;

    // Build a fallback index keyed by (name, version) so we can match hashes
    // even when the package ID format differs (old vs new cargo format).
    // We keep the original PackageId so we can validate git revs.
    let hashes_by_name_version: HashMap<(String, String), (&PackageId, &String)> =
        old_prefetched_hashes
            .iter()
            .filter_map(|(id, hash)| {
                parse_package_id_components(&id.repr).map(|key| (key, (id, hash)))
            })
            .collect();

    // Only copy used hashes over to the new map.
    let mut hashes = BTreeMap::<PackageId, String>::new();

    // Multiple packages might be fetched from the same source.
    //
    // Usually, a source is only used by one package but e.g. the same git source can be used
    // by multiple packages.
    let packages_by_source: HashMap<ResolvedSource, Vec<&CrateDerivation>> = {
        let mut index = HashMap::new();
        for package in crate_derivations {
            index
                .entry(package.source.without_sha256())
                .or_insert_with(Vec::new)
                .push(package);
        }
        index
    };

    // Associate prefetchable sources with existing hashes.
    let prefetchable_sources: Vec<SourcePrefetchBundle> = packages_by_source
        .iter()
        .filter(|(source, _)| source.needs_prefetch())
        .map(|(source, packages)| {
            // All the packages have the same source.
            // So is there any package for which we already know the hash?
            let hash = packages
                .iter()
                .filter_map(|p| {
                    from_lock_file
                        .get(&p.package_id)
                        .map(|hash| HashWithSource {
                            sha256: hash.clone(),
                            source: HashSource::Existing,
                        })
                        .or_else(|| {
                            let lengthened = id_shortener.lengthen_ref(&p.package_id);
                            old_prefetched_hashes
                                .get(lengthened)
                                .filter(|_| {
                                    is_cache_valid_for_git_source(&p.source, &lengthened.repr)
                                })
                                .map(|hash| HashWithSource {
                                    sha256: hash.clone(),
                                    source: HashSource::Prefetched,
                                })
                        })
                        .or_else(|| {
                            // Fallback: match by (name, version) when the package ID
                            // format differs between the hashes file and cargo metadata.
                            hashes_by_name_version
                                .get(&(p.crate_name.clone(), p.version.to_string()))
                                .filter(|(cached_id, _)| {
                                    is_cache_valid_for_git_source(&p.source, &cached_id.repr)
                                })
                                .map(|(_, hash)| HashWithSource {
                                    sha256: (*hash).clone(),
                                    source: HashSource::Prefetched,
                                })
                        })
                        .or_else(|| {
                            // This happens e.g. if the sha256 comes from crate2nix.json.
                            packages
                                .iter()
                                .filter_map(|p| p.source.sha256())
                                .next()
                                .map(|hash| HashWithSource {
                                    sha256: hash.clone(),
                                    source: HashSource::Existing,
                                })
                        })
                })
                .next();

            SourcePrefetchBundle {
                source,
                packages,
                hash,
            }
        })
        .collect();

    let without_hash_num = prefetchable_sources
        .iter()
        .filter(|SourcePrefetchBundle { hash, .. }| hash.is_none())
        .count();

    let mut idx = 1;
    for SourcePrefetchBundle {
        source,
        packages,
        hash,
    } in prefetchable_sources
    {
        let (sha256, hash_source) = if let Some(HashWithSource { sha256, source }) = hash {
            (sha256.trim().to_string(), source)
        } else {
            eprintln!(
                "Prefetching {:>4}/{}: {}",
                idx,
                without_hash_num,
                source.to_string()
            );
            idx += 1;
            (source.prefetch()?, HashSource::Prefetched)
        };

        for package in packages {
            if hash_source == HashSource::Prefetched {
                let key = cache_key_with_git_rev(
                    id_shortener.lengthen_ref(&package.package_id),
                    &package.source,
                );
                hashes.insert(key, sha256.clone());
            }
        }
    }

    if hashes != old_prefetched_hashes {
        std::fs::write(
            &config.crate_hashes_json,
            serde_json::to_vec_pretty(&hashes)?,
        )
        .map_err(|e| {
            format_err!(
                "while writing hashes to {}: {}",
                config.crate_hashes_json.to_str().unwrap_or("<unknown>"),
                e
            )
        })?;
        eprintln!(
            "Wrote hashes to {}.",
            config.crate_hashes_json.to_string_lossy()
        );
    }

    Ok(hashes)
}

/// Prefetch the config.json file from all the derivation's private registries.
pub fn prefetch_registries(
    config: &GenerateConfig,
    crate_derivations: &[CrateDerivation],
) -> Result<BTreeMap<String, String>, Error> {
    let hashes_string: String = if config.read_crate_hashes {
        std::fs::read_to_string(&config.registry_hashes_json).unwrap_or_else(|_| "{}".to_string())
    } else {
        "{}".to_string()
    };

    let old_prefetched_hashes: BTreeMap<String, String> = serde_json::from_str(&hashes_string)?;

    let mut hashes = old_prefetched_hashes.clone();

    for package in crate_derivations {
        let registry =
            if let ResolvedSource::Registry(RegistrySource { ref registry, .. }) = package.source {
                registry
            } else {
                continue;
            };
        use std::collections::btree_map::Entry;
        if let Entry::Vacant(e) = hashes.entry(registry.to_string()) {
            eprintln!("Prefetching {} config", e.key());
            let out = get_command_output(
                "nix-prefetch-url",
                &[&format!(
                    "{}{}config.json",
                    e.key(),
                    if e.key().ends_with('/') { "" } else { "/" }
                )],
            )?;
            e.insert(out);
        }
    }

    if hashes != old_prefetched_hashes {
        std::fs::write(
            &config.registry_hashes_json,
            serde_json::to_vec_pretty(&hashes)?,
        )
        .map_err(|e| {
            format_err!(
                "while writing hashes to {}: {}",
                config.crate_hashes_json.to_str().unwrap_or("<unknown>"),
                e
            )
        })?;
        eprintln!(
            "Wrote hashes to {}.",
            config.registry_hashes_json.to_string_lossy()
        );
    }

    Ok(hashes)
}

fn get_command_output(cmd: &str, args: &[&str]) -> Result<String, Error> {
    let output = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format_err!("While spawning '{} {}': {}", cmd, args.join(" "), e))?;

    if !output.status.success() {
        std::io::stdout().write_all(&output.stdout)?;
        std::io::stderr().write_all(&output.stderr)?;
        bail!(
            "{}\n=> exited with: {}",
            cmd,
            output.status.code().unwrap_or(-1)
        );
    }

    String::from_utf8(output.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|_e| format_err!("output of '{} {}' is not UTF8!", cmd, args.join(" ")))
}

/// Check whether a cached hash is still valid for the given source.
///
/// For git sources, the cache key must contain the git rev to be
/// considered valid.  Branch-based PackageIds (e.g.
/// `git+https://…?branch=main#pkg@1.0.0`) do not include the commit
/// hash, so a stale entry from a previous commit would otherwise be
/// reused silently.
fn is_cache_valid_for_git_source(source: &ResolvedSource, cache_key_repr: &str) -> bool {
    match source {
        ResolvedSource::Git(git) => cache_key_repr.contains(&git.rev),
        _ => true,
    }
}

/// For git sources whose PackageId does not already contain the
/// resolved rev, embed it in the cache key so that future lookups
/// can distinguish between different commits.
fn cache_key_with_git_rev(package_id: &PackageId, source: &ResolvedSource) -> PackageId {
    if let ResolvedSource::Git(git) = source {
        if !package_id.repr.contains(&git.rev) {
            // Insert "&rev=<hash>" before the "#" fragment so that
            // parse_package_id_components still extracts (name, version)
            // correctly from the fragment.
            if let Some(hash_pos) = package_id.repr.find('#') {
                let (url_part, fragment) = package_id.repr.split_at(hash_pos);
                return PackageId {
                    repr: format!("{}&rev={}{}", url_part, git.rev, fragment),
                };
            }
        }
    }
    package_id.clone()
}

/// A crate source that potentially has a prefetchable hash.
pub trait PrefetchableSource: ToString {
    /// Returns whether we actually need a prefetch. `false` if
    /// e.g. we already have the hash.
    fn needs_prefetch(&self) -> bool;
    /// Prefetches the source and returns the hash.
    fn prefetch(&self) -> Result<String, Error>;
}

impl ResolvedSource {
    fn inner_prefetchable(&self) -> Option<&dyn PrefetchableSource> {
        match self {
            ResolvedSource::CratesIo(source) => Some(source),
            ResolvedSource::Registry(source) => Some(source),
            ResolvedSource::Git(source) => Some(source),
            _ => None,
        }
    }
}

impl PrefetchableSource for ResolvedSource {
    fn needs_prefetch(&self) -> bool {
        self.inner_prefetchable()
            .map(|s| s.needs_prefetch())
            .unwrap_or(false)
    }

    fn prefetch(&self) -> Result<String, Error> {
        self.inner_prefetchable()
            .map(|s| s.prefetch())
            .unwrap_or_else(|| Err(format_err!("source does not support prefetch: {:?}", self)))
    }
}

impl PrefetchableSource for CratesIoSource {
    fn needs_prefetch(&self) -> bool {
        self.sha256.is_none()
    }

    fn prefetch(&self) -> Result<String, Error> {
        let args = &[
            &self.url(),
            "--name",
            &format!("{}-{}", self.name, self.version),
        ];
        get_command_output("nix-prefetch-url", args)
    }
}

impl PrefetchableSource for RegistrySource {
    fn needs_prefetch(&self) -> bool {
        self.sha256.is_none()
    }

    fn prefetch(&self) -> Result<String, Error> {
        // This is done in two steps, currently only implemented in
        // the generated Nix.
        unimplemented!()
    }
}

impl PrefetchableSource for GitSource {
    fn needs_prefetch(&self) -> bool {
        self.sha256.is_none()
    }

    fn prefetch(&self) -> Result<String, Error> {
        /// A struct used to contain the output returned by `nix-prefetch-git`.
        ///
        /// Additional fields are available (e.g., `name`), but we only call `nix-prefetch-git` to obtain
        /// the nix sha256 for use in calls to `pkgs.fetchgit` in generated `Cargo.nix` files so there's no
        /// reason to declare the fields here until they are needed.
        #[derive(Deserialize)]
        struct NixPrefetchGitInfo {
            sha256: String,
        }

        let mut args = vec![
            "--url",
            self.url.as_str(),
            "--fetch-submodules",
            "--rev",
            &self.rev,
        ];

        // TODO: --branch-name isn't documented in nix-prefetch-git --help
        // TODO: Consider the case when ref *isn't* a branch. You have to pass
        // that to `--rev` instead. This seems like limitation of nix-prefetch-git.
        if let Some(r#ref) = self.r#ref.as_ref() {
            args.extend_from_slice(&["--branch-name", r#ref]);
        }

        let json = get_command_output("nix-prefetch-git", &args)?;
        let prefetch_info: NixPrefetchGitInfo = serde_json::from_str(&json)?;
        Ok(prefetch_info.sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_package_id_components;
    use super::prefetch;
    use crate::metadata::PackageIdShortener;
    use crate::resolve::{CrateDerivation, GitSource, ResolvedSource};
    use cargo_metadata::PackageId;
    use semver::Version;
    use std::collections::{BTreeMap, HashMap};
    use std::io::Write;

    #[test]
    fn old_format_crates_io() {
        let id = "serde 1.0.160 (registry+https://github.com/rust-lang/crates.io-index)";
        assert_eq!(
            parse_package_id_components(id),
            Some(("serde".to_string(), "1.0.160".to_string()))
        );
    }

    #[test]
    fn old_format_git() {
        let id = "pkg-config 0.3.33 (git+https://github.com/rust-lang/pkg-config-rs?branch=main#abcdef1)";
        assert_eq!(
            parse_package_id_components(id),
            Some(("pkg-config".to_string(), "0.3.33".to_string()))
        );
    }

    #[test]
    fn new_format_with_name() {
        let id = "git+https://github.com/example/repo#pkg-config@0.3.33";
        assert_eq!(
            parse_package_id_components(id),
            Some(("pkg-config".to_string(), "0.3.33".to_string()))
        );
    }

    #[test]
    fn new_format_registry() {
        let id = "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.160";
        assert_eq!(
            parse_package_id_components(id),
            Some(("serde".to_string(), "1.0.160".to_string()))
        );
    }

    #[test]
    fn new_format_without_name() {
        // "source#version" with no @ means no name — should return None
        let id = "git+https://github.com/example/repo#0.3.33";
        assert_eq!(parse_package_id_components(id), None);
    }

    #[test]
    fn old_format_short_no_source() {
        let id = "serde 1.0.160";
        assert_eq!(
            parse_package_id_components(id),
            Some(("serde".to_string(), "1.0.160".to_string()))
        );
    }

    #[test]
    fn single_token_returns_none() {
        let id = "serde";
        assert_eq!(parse_package_id_components(id), None);
    }

    #[test]
    fn new_format_version_with_build_metadata() {
        let id =
            "registry+https://github.com/rust-lang/crates.io-index#libsqlite3-sys@0.15.0+8.9.1";
        assert_eq!(
            parse_package_id_components(id),
            Some(("libsqlite3-sys".to_string(), "0.15.0+8.9.1".to_string()))
        );
    }

    /// Helper: create a minimal CrateDerivation with a git source.
    fn git_crate_derivation(
        package_id: PackageId,
        name: &str,
        version: &str,
        git_url: &str,
        rev: &str,
        git_ref: Option<&str>,
    ) -> CrateDerivation {
        CrateDerivation {
            package_id,
            crate_name: name.to_string(),
            edition: "2021".to_string(),
            authors: vec![],
            version: Version::parse(version).unwrap(),
            links: None,
            source: ResolvedSource::Git(GitSource {
                url: url::Url::parse(git_url).unwrap(),
                rev: rev.to_string(),
                r#ref: git_ref.map(|s| s.to_string()),
                sha256: None,
            }),
            lib_crate_types: vec![],
            dependencies: vec![],
            build_dependencies: vec![],
            dev_dependencies: vec![],
            features: BTreeMap::new(),
            resolved_default_features: vec![],
            build: None,
            lib: None,
            binaries: vec![],
            proc_macro: false,
            is_root_or_workspace_member: false,
        }
    }

    /// Helper: create a GenerateConfig with crate_hashes_json pointing at the given path.
    fn config_with_hashes(crate_hashes_json: std::path::PathBuf) -> crate::GenerateConfig {
        crate::GenerateConfig {
            cargo_toml: vec!["Cargo.toml".into()],
            crate_hashes_json,
            nixpkgs_path: "bogus".into(),
            other_metadata_options: vec![],
            output: "Cargo.nix".into(),
            use_cargo_lock_checksums: true,
            read_crate_hashes: true,
            registry_hashes_json: "registry-hashes.json".into(),
        }
    }

    /// When a branch-based git dependency moves to a new commit, the cache
    /// in `crate-hashes.json` should be invalidated — the old hash must NOT
    /// be reused. After invalidation, `prefetch()` will attempt to call
    /// `nix-prefetch-git`, which fails here because the repo doesn't exist.
    /// An error proves the stale cache was correctly skipped.
    #[test]
    fn test_stale_cache_hit_for_branch_dep() {
        let temp_dir = tempdir::TempDir::new("stale_cache_test").unwrap();
        let hashes_path = temp_dir.path().join("crate-hashes.json");

        // The PackageId for a branch-based git dep does NOT include the commit hash.
        let pkg_id_repr = "git+https://github.com/example/repo?branch=main#mypkg@1.0.0";
        let pkg_id = PackageId {
            repr: pkg_id_repr.to_string(),
        };

        // Seed the cache with a hash from the OLD commit.
        let mut old_hashes = BTreeMap::new();
        old_hashes.insert(pkg_id.clone(), "stale-hash-from-old-commit".to_string());
        let json = serde_json::to_vec_pretty(&old_hashes).unwrap();
        let mut f = std::fs::File::create(&hashes_path).unwrap();
        f.write_all(&json).unwrap();

        let config = config_with_hashes(hashes_path);
        let from_lock_file: HashMap<PackageId, String> = HashMap::new();
        let shortener = PackageIdShortener::identity();

        // The derivation points to a NEW commit, but the PackageId is the same
        // (branch-based IDs don't change when the branch advances).
        let derivation = git_crate_derivation(
            pkg_id.clone(),
            "mypkg",
            "1.0.0",
            "https://github.com/example/repo",
            "new-commit-abc123",
            Some("main"),
        );

        let result = prefetch(&config, &from_lock_file, &[derivation], &shortener);

        // The stale cache entry should be invalidated because the git rev
        // changed. Since nix-prefetch-git will fail on the non-existent repo,
        // prefetch() should return an error — proving the cache was skipped
        // and a re-prefetch was attempted.
        assert!(
            result.is_err(),
            "Expected prefetch to fail (stale cache should be invalidated, \
             triggering a re-prefetch of the non-existent repo), but got: {:?}",
            result
        );

        temp_dir.close().unwrap();
    }

    /// Same scenario via the (name, version) fallback path. When the
    /// PackageId format differs between `crate-hashes.json` (old-style) and
    /// cargo metadata (new-style), the primary lookup misses. The fallback
    /// must also check the git rev, not just (name, version). After the fix,
    /// the stale entry is skipped and `nix-prefetch-git` is invoked (and
    /// fails on the non-existent repo).
    #[test]
    fn test_stale_cache_hit_via_name_version_fallback() {
        let temp_dir = tempdir::TempDir::new("stale_cache_fallback_test").unwrap();
        let hashes_path = temp_dir.path().join("crate-hashes.json");

        // Old-style PackageId in the cache file (different format from what
        // cargo metadata now produces).
        let old_style_id = PackageId {
            repr: "mypkg 1.0.0 (git+https://github.com/example/repo?branch=main#old-commit-000)"
                .to_string(),
        };

        let mut old_hashes = BTreeMap::new();
        old_hashes.insert(old_style_id, "stale-fallback-hash".to_string());
        let json = serde_json::to_vec_pretty(&old_hashes).unwrap();
        let mut f = std::fs::File::create(&hashes_path).unwrap();
        f.write_all(&json).unwrap();

        // New-style PackageId from current cargo metadata.
        let new_style_id = PackageId {
            repr: "git+https://github.com/example/repo?branch=main#mypkg@1.0.0".to_string(),
        };

        let config = config_with_hashes(hashes_path);
        let from_lock_file: HashMap<PackageId, String> = HashMap::new();
        let shortener = PackageIdShortener::identity();

        let derivation = git_crate_derivation(
            new_style_id.clone(),
            "mypkg",
            "1.0.0",
            "https://github.com/example/repo",
            "new-commit-xyz789",
            Some("main"),
        );

        let result = prefetch(&config, &from_lock_file, &[derivation], &shortener);

        // The (name, version) fallback should also check that the git rev
        // matches. Since "new-commit-xyz789" differs from "old-commit-000",
        // the stale entry must be skipped, causing a re-prefetch attempt
        // that fails on the non-existent repo.
        assert!(
            result.is_err(),
            "Expected prefetch to fail (stale fallback cache should be invalidated, \
             triggering a re-prefetch of the non-existent repo), but got: {:?}",
            result
        );

        temp_dir.close().unwrap();
    }

    /// Same as `test_stale_cache_hit_for_branch_dep` but with the single-crate
    /// PackageId format (`git+URL#VERSION` instead of `git+URL#NAME@VERSION`).
    /// Cargo uses this format when the git repo contains a single crate.
    #[test]
    fn test_stale_cache_hit_for_branch_dep_single_crate() {
        let temp_dir = tempdir::TempDir::new("stale_cache_single_crate_test").unwrap();
        let hashes_path = temp_dir.path().join("crate-hashes.json");

        let pkg_id_repr = "git+https://github.com/example/repo?branch=main#1.0.0";
        let pkg_id = PackageId {
            repr: pkg_id_repr.to_string(),
        };

        let mut old_hashes = BTreeMap::new();
        old_hashes.insert(pkg_id.clone(), "stale-hash-from-old-commit".to_string());
        let json = serde_json::to_vec_pretty(&old_hashes).unwrap();
        let mut f = std::fs::File::create(&hashes_path).unwrap();
        f.write_all(&json).unwrap();

        let config = config_with_hashes(hashes_path);
        let from_lock_file: HashMap<PackageId, String> = HashMap::new();
        let shortener = PackageIdShortener::identity();

        let derivation = git_crate_derivation(
            pkg_id.clone(),
            "mypkg",
            "1.0.0",
            "https://github.com/example/repo",
            "new-commit-abc123",
            Some("main"),
        );

        let result = prefetch(&config, &from_lock_file, &[derivation], &shortener);

        assert!(
            result.is_err(),
            "Expected prefetch to fail (stale cache should be invalidated, \
             triggering a re-prefetch of the non-existent repo), but got: {:?}",
            result
        );

        temp_dir.close().unwrap();
    }

    /// Same as `test_stale_cache_hit_via_name_version_fallback` but the
    /// derivation uses the single-crate PackageId format (`git+URL#VERSION`).
    /// The fallback index won't contain this entry (parse_package_id_components
    /// returns None for the `#VERSION` format), so the primary lookup must
    /// handle invalidation on its own.
    #[test]
    fn test_stale_cache_hit_via_name_version_fallback_single_crate() {
        let temp_dir =
            tempdir::TempDir::new("stale_cache_fallback_single_crate_test").unwrap();
        let hashes_path = temp_dir.path().join("crate-hashes.json");

        // Old-style cache entry that parse_package_id_components can index.
        let old_style_id = PackageId {
            repr: "mypkg 1.0.0 (git+https://github.com/example/repo?branch=main#old-commit-000)"
                .to_string(),
        };

        let mut old_hashes = BTreeMap::new();
        old_hashes.insert(old_style_id, "stale-fallback-hash".to_string());
        let json = serde_json::to_vec_pretty(&old_hashes).unwrap();
        let mut f = std::fs::File::create(&hashes_path).unwrap();
        f.write_all(&json).unwrap();

        // Single-crate format: primary lookup misses (different key),
        // and parse_package_id_components returns None for #VERSION,
        // so the fallback by (name, version) is the only path that
        // could match — and it must still check the git rev.
        let new_style_id = PackageId {
            repr: "git+https://github.com/example/repo?branch=main#1.0.0".to_string(),
        };

        let config = config_with_hashes(hashes_path);
        let from_lock_file: HashMap<PackageId, String> = HashMap::new();
        let shortener = PackageIdShortener::identity();

        let derivation = git_crate_derivation(
            new_style_id.clone(),
            "mypkg",
            "1.0.0",
            "https://github.com/example/repo",
            "new-commit-xyz789",
            Some("main"),
        );

        let result = prefetch(&config, &from_lock_file, &[derivation], &shortener);

        assert!(
            result.is_err(),
            "Expected prefetch to fail (stale fallback cache should be invalidated, \
             triggering a re-prefetch of the non-existent repo), but got: {:?}",
            result
        );

        temp_dir.close().unwrap();
    }
}
