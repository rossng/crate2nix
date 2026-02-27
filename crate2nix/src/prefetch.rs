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

/// Constructs a cache key for a package that is suitable for `crate-hashes.json`.
///
/// For git sources, the key includes the git revision so that cache entries are
/// invalidated when the underlying commit changes (e.g., when a branch dependency
/// is updated to a new commit). For non-git sources, the key is the lengthened
/// `PackageId`.
pub(crate) fn cache_key_for_package(
    package: &CrateDerivation,
    id_shortener: &PackageIdShortener,
) -> PackageId {
    match &package.source {
        ResolvedSource::Git(GitSource { url, rev, .. }) => PackageId {
            repr: format!(
                "git+{}?rev={}#{}@{}",
                url, rev, package.crate_name, package.version
            ),
        },
        _ => id_shortener.lengthen_ref(&package.package_id).clone(),
    }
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
    let hashes_by_name_version: HashMap<(String, String), &String> = old_prefetched_hashes
        .iter()
        .filter_map(|(id, hash)| parse_package_id_components(&id.repr).map(|key| (key, hash)))
        .collect();

    // Only copy used hashes over to the new map.
    // file_hashes: keyed by rev-aware cache key, written to crate-hashes.json.
    let mut file_hashes = BTreeMap::<PackageId, String>::new();
    // return_hashes: keyed by lengthened PackageId, returned for use by lib.rs.
    let mut return_hashes = BTreeMap::<PackageId, String>::new();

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
                            // Look up by the rev-aware cache key (includes rev for
                            // git sources). This is the primary lookup path.
                            let key = cache_key_for_package(p, id_shortener);
                            old_prefetched_hashes
                                .get(&key)
                                .map(|hash| HashWithSource {
                                    sha256: hash.clone(),
                                    source: HashSource::Prefetched,
                                })
                        })
                        .or_else(|| {
                            // Fallback: try old-style PackageId lookup.
                            // For git sources, only accept the cached hash if the
                            // key contains the current git revision; otherwise the
                            // hash may be stale (e.g. a branch dependency that has
                            // advanced to a new commit).
                            let lengthened = id_shortener.lengthen_ref(&p.package_id);
                            if let ResolvedSource::Git(GitSource { rev, .. }) = &p.source {
                                if !lengthened.repr.contains(rev.as_str()) {
                                    return None;
                                }
                            }
                            old_prefetched_hashes
                                .get(lengthened)
                                .map(|hash| HashWithSource {
                                    sha256: hash.clone(),
                                    source: HashSource::Prefetched,
                                })
                        })
                        .or_else(|| {
                            // Fallback: match by (name, version) when the package ID
                            // format differs between the hashes file and cargo metadata.
                            // Skip for git sources to avoid matching stale hashes from
                            // a different revision.
                            if matches!(&p.source, ResolvedSource::Git(_)) {
                                return None;
                            }
                            hashes_by_name_version
                                .get(&(p.crate_name.clone(), p.version.to_string()))
                                .map(|hash| HashWithSource {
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
                file_hashes.insert(
                    cache_key_for_package(package, id_shortener),
                    sha256.clone(),
                );
                return_hashes.insert(
                    id_shortener.lengthen_ref(&package.package_id).clone(),
                    sha256.clone(),
                );
            }
        }
    }

    if file_hashes != old_prefetched_hashes {
        std::fs::write(
            &config.crate_hashes_json,
            serde_json::to_vec_pretty(&file_hashes)?,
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

    Ok(return_hashes)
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
    use super::cache_key_for_package;
    use super::parse_package_id_components;
    use crate::resolve::{CrateDerivation, CratesIoSource, GitSource, ResolvedSource};
    use cargo_metadata::PackageId;
    use semver::Version;
    use std::collections::BTreeMap;
    use url::Url;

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

    /// Helper to create a minimal CrateDerivation for testing.
    fn make_crate_derivation(
        name: &str,
        version: &str,
        package_id: &str,
        source: ResolvedSource,
    ) -> CrateDerivation {
        CrateDerivation {
            package_id: PackageId {
                repr: package_id.to_string(),
            },
            crate_name: name.to_string(),
            edition: "2021".to_string(),
            authors: vec![],
            version: Version::parse(version).unwrap(),
            links: None,
            source,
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

    #[test]
    fn cache_key_for_git_source_includes_rev() {
        let mut env = crate::test::MetadataEnv::default();
        let mut pkg = env.add_package_and_node("dummy");
        pkg.make_root();
        let indexed = env.indexed_metadata();

        let derivation = make_crate_derivation(
            "my-crate",
            "1.0.0",
            "git+https://github.com/example/repo#my-crate@1.0.0",
            ResolvedSource::Git(GitSource {
                url: Url::parse("https://github.com/example/repo").unwrap(),
                rev: "abc123def456".to_string(),
                r#ref: Some("main".to_string()),
                sha256: None,
            }),
        );

        let key = cache_key_for_package(&derivation, &indexed.id_shortener);
        assert_eq!(
            key.repr,
            "git+https://github.com/example/repo?rev=abc123def456#my-crate@1.0.0"
        );

        env.close();
    }

    #[test]
    fn cache_key_for_git_source_changes_with_rev() {
        let mut env = crate::test::MetadataEnv::default();
        let mut pkg = env.add_package_and_node("dummy");
        pkg.make_root();
        let indexed = env.indexed_metadata();

        let derivation_v1 = make_crate_derivation(
            "my-crate",
            "1.0.0",
            "git+https://github.com/example/repo#my-crate@1.0.0",
            ResolvedSource::Git(GitSource {
                url: Url::parse("https://github.com/example/repo").unwrap(),
                rev: "aaaa".to_string(),
                r#ref: Some("main".to_string()),
                sha256: None,
            }),
        );

        let derivation_v2 = make_crate_derivation(
            "my-crate",
            "1.0.0",
            "git+https://github.com/example/repo#my-crate@1.0.0",
            ResolvedSource::Git(GitSource {
                url: Url::parse("https://github.com/example/repo").unwrap(),
                rev: "bbbb".to_string(),
                r#ref: Some("main".to_string()),
                sha256: None,
            }),
        );

        let key_v1 = cache_key_for_package(&derivation_v1, &indexed.id_shortener);
        let key_v2 = cache_key_for_package(&derivation_v2, &indexed.id_shortener);

        // Same PackageId but different revs must produce different cache keys.
        assert_ne!(key_v1, key_v2);
        assert!(key_v1.repr.contains("aaaa"));
        assert!(key_v2.repr.contains("bbbb"));

        env.close();
    }

    #[test]
    fn cache_key_for_crates_io_source_uses_package_id() {
        let mut env = crate::test::MetadataEnv::default();
        let mut pkg = env.add_package_and_node("dummy");
        pkg.make_root();
        let indexed = env.indexed_metadata();

        let package_id =
            "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.160";
        let derivation = make_crate_derivation(
            "serde",
            "1.0.160",
            package_id,
            ResolvedSource::CratesIo(CratesIoSource {
                name: "serde".to_string(),
                version: Version::parse("1.0.160").unwrap(),
                sha256: None,
            }),
        );

        let key = cache_key_for_package(&derivation, &indexed.id_shortener);

        // For non-git sources, the key should be the lengthened PackageId
        // (or the PackageId itself if no shortening was applied).
        assert_eq!(key.repr, package_id);

        env.close();
    }
}
