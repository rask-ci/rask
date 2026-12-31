//! Pluggable storage boundary (`StorageProvider`) and default local btrfs implementation
//! (`LocalBtrfs`).
//!
//! Five cohesive operations isolate disk lifecycle from hypervisor/GitHub orchestration so
//! `rask-host` stays unit-testable against local/mock storage and future backends (APFS, EBS,
//! Ceph) implement this trait in one module.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::args::StartFrom;
use crate::image_name::ImageName;
use crate::images::{self, DeletedImage, ImagesError, Inventory, SaveOwnerGuard};
use crate::os::GuestOs;
use crate::run::{self, RunError};
use crate::setup::{self, SetupError};

/// Source metadata recorded when preparing a run's Disk 1 (`state.<ext>`), so post-build S3 sync
/// knows the exact local `FICLONE` parent for fast `FIEMAP` extent diffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDisk {
    pub parent_disk: PathBuf,
    pub parent_state: Option<PathBuf>,
    pub parent_chunks: Option<PathBuf>,
}

/// Options controlling how [`StorageProvider::save_run_disk`] publishes a new immutable version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SaveOptions<'a> {
    /// When `Some(k)`, prune older synced versions beyond the newest `k` while holding `.lock`.
    pub keep_versions: Option<u32>,
    /// When `Some(version_id)`, write `N.state.json` (`synced: false`) under `.lock` **before**
    /// publishing `N.<ext>`, closing the crash/concurrency window for S3-backed hosts.
    pub unsynced_version_id: Option<&'a str>,
    /// When `Some(guard)`, enforce per-image `(repo, branch)` ownership under `.lock` before
    /// publishing `N.<ext>`.
    pub owner_guard: Option<SaveOwnerGuard<'a>>,
}

/// Result of publishing a finished Disk 1 as a new immutable local image version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedVersion {
    pub version: u64,
}

/// Errors returned by [`StorageProvider`] implementations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error(transparent)]
    Images(#[from] ImagesError),
    #[error(transparent)]
    Setup(#[from] SetupError),
    #[error(transparent)]
    Run(#[from] RunError),
    #[error("ERROR: {os} image '{name}' was not found in {}. To fix: run a prime workflow or `rask-host images pull {os}/{name}`.", folder.display())]
    ImageMissing { os: GuestOs, name: String, folder: PathBuf },
    #[error("ERROR: cannot {action} {}: {error}. To fix: check path permissions and disk health.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
}

/// Clean 5-operation storage provider boundary for `rask-host`:
/// 1. Existence checks (`has_base` / `has_image`)
/// 2. Run disk preparation (`prepare_run_disk`)
/// 3. Immutable image save (`save_run_disk`)
/// 4. Run disk discard & startup sweep (`discard_run_disk` / `sweep_stray`)
/// 5. Inventory & deletion (`list_inventory` / `delete_image`)
pub trait StorageProvider {
    fn has_base(&self, os: GuestOs) -> Result<bool, StorageError>;
    fn has_image(&self, os: GuestOs, name: &ImageName) -> Result<bool, StorageError>;
    fn prepare_run_disk(&self, os: GuestOs, source: &StartFrom, dest: &Path) -> Result<PreparedDisk, StorageError>;
    fn save_run_disk(&self, os: GuestOs, name: &ImageName, disk: &Path, options: SaveOptions<'_>) -> Result<SavedVersion, StorageError>;
    fn discard_run_disk(&self, disk: &Path) -> Result<(), StorageError>;
    fn sweep_stray(&self, skip_run_ids: &HashSet<String>);
    fn list_inventory(&self, filter_os: Option<GuestOs>) -> Result<Inventory, StorageError>;
    fn delete_image(&self, os: GuestOs, name: &ImageName, version: Option<u64>) -> Result<DeletedImage, StorageError>;
}

/// Zero-config default storage provider backed by local physical NVMe btrfs (`FICLONE` reflinks).
#[derive(Debug, Clone)]
pub struct LocalBtrfs {
    data_dir: PathBuf,
}

impl LocalBtrfs {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }
}

impl StorageProvider for LocalBtrfs {
    fn has_base(&self, os: GuestOs) -> Result<bool, StorageError> {
        match setup::find_base(&self.data_dir, os) {
            Ok(_) => Ok(true),
            Err(SetupError::CurrentMissing { .. }) => Ok(false),
            Err(error) => Err(StorageError::Setup(error)),
        }
    }

    fn has_image(&self, os: GuestOs, name: &ImageName) -> Result<bool, StorageError> {
        Ok(images::latest(&self.data_dir, os, name)?.is_some())
    }

    fn prepare_run_disk(&self, os: GuestOs, source: &StartFrom, dest: &Path) -> Result<PreparedDisk, StorageError> {
        match source {
            StartFrom::Base => {
                let base = setup::find_base(&self.data_dir, os)?;
                run::clone_file(&base.disk, dest)?;
                let base_dir = self.data_dir.join("bases").join(os.as_str());
                let base_state = images::base_state_path(&base_dir, &base.name);
                let base_chunks = images::base_chunks_path(&base_dir, &base.name);
                Ok(PreparedDisk {
                    parent_disk: base.disk,
                    parent_state: base_state.is_file().then_some(base_state),
                    parent_chunks: base_chunks.is_file().then_some(base_chunks),
                })
            }
            StartFrom::Image(name) => {
                let Some(opened) = images::open_latest(&self.data_dir, os, name)? else {
                    return Err(StorageError::ImageMissing {
                        os,
                        name: name.as_str().to_owned(),
                        folder: images::image_folder(&self.data_dir, os, name),
                    });
                };
                let number = opened.number;
                let parent_disk = opened.disk.clone();
                run::clone_from_file(&opened.file, &opened.disk, dest)?;
                drop(opened);
                images::touch_last_used(&self.data_dir, os, name, number, images::unix_now_secs());
                let folder = images::image_folder(&self.data_dir, os, name);
                let state = images::state_path(&folder, number);
                let chunks = images::chunks_path(&folder, number);
                Ok(PreparedDisk {
                    parent_disk,
                    parent_state: state.is_file().then_some(state),
                    parent_chunks: chunks.is_file().then_some(chunks),
                })
            }
        }
    }

    fn save_run_disk(&self, os: GuestOs, name: &ImageName, disk: &Path, options: SaveOptions<'_>) -> Result<SavedVersion, StorageError> {
        let version = images::save_with_options(
            &self.data_dir,
            os,
            name,
            disk,
            options.keep_versions,
            options.unsynced_version_id,
            options.owner_guard,
        )?;
        Ok(SavedVersion { version })
    }

    fn discard_run_disk(&self, disk: &Path) -> Result<(), StorageError> {
        match fs::remove_file(disk) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io {
                action: "remove run disk",
                path: disk.to_owned(),
                error,
            }),
        }
    }

    fn sweep_stray(&self, skip_run_ids: &HashSet<String>) {
        run::sweep_leftovers_excluding(&self.data_dir, skip_run_ids);
    }

    fn list_inventory(&self, filter_os: Option<GuestOs>) -> Result<Inventory, StorageError> {
        Ok(images::list_inventory(&self.data_dir, filter_os)?)
    }

    fn delete_image(&self, os: GuestOs, name: &ImageName, version: Option<u64>) -> Result<DeletedImage, StorageError> {
        Ok(images::delete(&self.data_dir, os, name, version)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images::SpaceSummary;

    fn temp_storage_dir(test: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("storage-{test}"))
    }

    // `LocalBtrfs` implements `StorageProvider` for base/image existence, save, inventory, delete,
    // discard, and stray sweep without requiring root or external services.
    #[test]
    fn local_btrfs_storage_provider_lifecycle() -> Result<(), String> {
        let data = temp_storage_dir("lifecycle")?;
        let provider = LocalBtrfs::new(data.to_path_buf());
        let img = ImageName::new("game-client").map_err(|e| e.to_string())?;

        assert!(!provider.has_base(GuestOs::Linux).map_err(|e| e.to_string())?);
        assert!(!provider.has_image(GuestOs::Linux, &img).map_err(|e| e.to_string())?);

        // Add a base and verify `has_base`.
        let base_dir = data.join("bases/linux");
        fs::create_dir_all(&base_dir).map_err(|e| e.to_string())?;
        fs::write(base_dir.join("current"), "ubuntu-24.04-20261204\n").map_err(|e| e.to_string())?;
        fs::write(base_dir.join("ubuntu-24.04-20261204.ext4"), "base").map_err(|e| e.to_string())?;
        assert!(provider.has_base(GuestOs::Linux).map_err(|e| e.to_string())?);

        // Save two versions with keep=1 -> only v2 remains.
        for i in 1..=2_u64 {
            let src = data.join(format!("run-{i}.ext4"));
            fs::write(&src, format!("v{i}")).map_err(|e| e.to_string())?;
            let saved = provider
                .save_run_disk(
                    GuestOs::Linux,
                    &img,
                    &src,
                    SaveOptions {
                        keep_versions: Some(1),
                        unsynced_version_id: None,
                        owner_guard: None,
                    },
                )
                .map_err(|e| e.to_string())?;
            assert_eq!(saved.version, i);
            assert!(images::image_folder(&data, GuestOs::Linux, &img).join(format!("{i}.ext4")).exists());
        }
        assert!(provider.has_image(GuestOs::Linux, &img).map_err(|e| e.to_string())?);

        let inv = provider.list_inventory(Some(GuestOs::Linux)).map_err(|e| e.to_string())?;
        assert_eq!(inv.bases.len(), 1);
        assert_eq!(inv.images.len(), 1);
        let first = inv.images.first().ok_or("missing image entry")?;
        assert_eq!(first.versions, vec![2]);

        // Discard missing file is idempotent; discard existing file removes it.
        let stray = data.join("stray.ext4");
        fs::write(&stray, "tmp").map_err(|e| e.to_string())?;
        provider.discard_run_disk(&stray).map_err(|e| e.to_string())?;
        assert!(!stray.exists());
        provider.discard_run_disk(&stray).map_err(|e| e.to_string())?;

        // Stray sweep removes leftover run disks without failing.
        let run_dir = data.join("runs/01930000-0000-7000-8000-000000000001");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        fs::write(run_dir.join("state.ext4"), "leftover").map_err(|e| e.to_string())?;
        provider.sweep_stray(&HashSet::new());
        assert!(!run_dir.join("state.ext4").exists());

        // Delete image removes v2.
        let del = provider.delete_image(GuestOs::Linux, &img, None).map_err(|e| e.to_string())?;
        assert_eq!(del.deleted_versions, vec![2]);
        assert!(!provider.has_image(GuestOs::Linux, &img).map_err(|e| e.to_string())?);
        Ok(())
    }

    // A minimal mock `StorageProvider` compiles cleanly against the trait boundary.
    #[test]
    fn storage_provider_trait_supports_mock_backend() -> Result<(), String> {
        struct MockStorage;
        impl StorageProvider for MockStorage {
            fn has_base(&self, _os: GuestOs) -> Result<bool, StorageError> {
                Ok(true)
            }
            fn has_image(&self, _os: GuestOs, _name: &ImageName) -> Result<bool, StorageError> {
                Ok(false)
            }
            fn prepare_run_disk(&self, _os: GuestOs, _source: &StartFrom, _dest: &Path) -> Result<PreparedDisk, StorageError> {
                Ok(PreparedDisk {
                    parent_disk: PathBuf::from("/mock/base"),
                    parent_state: None,
                    parent_chunks: None,
                })
            }
            fn save_run_disk(&self, _os: GuestOs, _name: &ImageName, _disk: &Path, _options: SaveOptions<'_>) -> Result<SavedVersion, StorageError> {
                Ok(SavedVersion { version: 1 })
            }
            fn discard_run_disk(&self, _disk: &Path) -> Result<(), StorageError> {
                Ok(())
            }
            fn sweep_stray(&self, _skip_run_ids: &HashSet<String>) {}
            fn list_inventory(&self, _filter_os: Option<GuestOs>) -> Result<Inventory, StorageError> {
                Ok(Inventory {
                    bases: Vec::new(),
                    images: Vec::new(),
                    space: SpaceSummary { free_bytes: 0, total_bytes: 0 },
                })
            }
            fn delete_image(&self, os: GuestOs, name: &ImageName, _version: Option<u64>) -> Result<DeletedImage, StorageError> {
                Ok(DeletedImage {
                    os,
                    name: name.as_str().to_owned(),
                    deleted_versions: vec![1],
                })
            }
        }

        let provider: &dyn StorageProvider = &MockStorage;
        let img = ImageName::new("mock-img").map_err(|e| e.to_string())?;
        assert!(provider.has_base(GuestOs::Linux).map_err(|e| e.to_string())?);
        assert!(!provider.has_image(GuestOs::Linux, &img).map_err(|e| e.to_string())?);
        let prepared = provider
            .prepare_run_disk(GuestOs::Linux, &StartFrom::Base, Path::new("/tmp/state.ext4"))
            .map_err(|e| e.to_string())?;
        assert_eq!(prepared.parent_disk, Path::new("/mock/base"));
        assert_eq!(prepared.parent_state, None);
        assert_eq!(prepared.parent_chunks, None);
        let saved = provider
            .save_run_disk(GuestOs::Linux, &img, Path::new("/tmp/state.ext4"), SaveOptions::default())
            .map_err(|e| e.to_string())?;
        assert_eq!(saved.version, 1);
        provider.discard_run_disk(Path::new("/tmp/state.ext4")).map_err(|e| e.to_string())?;
        provider.sweep_stray(&HashSet::new());
        assert!(provider.list_inventory(None).map_err(|e| e.to_string())?.images.is_empty());
        assert_eq!(provider.delete_image(GuestOs::Linux, &img, None).map_err(|e| e.to_string())?.deleted_versions, vec![1]);
        Ok(())
    }
}
