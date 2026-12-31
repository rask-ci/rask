# Common Scenarios & Workflows

Once your host is running ([docs/setup.md](setup.md)), pick the workflow pattern that matches your repository structure.

All copy-pasteable workflow files live in [examples/](../examples/).

---

## 1. Hello World Smoke Test

**Example:** [examples/hello-world.yml](../examples/hello-world.yml)

Before installing Unity or large SDKs, verify your end-to-end GitHub App connection, VM boot, copy-on-write image save, and cache reuse in under a minute:

1. Copy `examples/hello-world.yml` into `.github/workflows/rask-hello.yml` on your default branch (`main`).
2. Run it manually from the **Actions** tab (**Run workflow**).
3. Job `prime` boots from `rask-from=base`, writes a marker file inside the VM workspace, and saves `rask-save=hello-cache`.
4. Job `verify-cache` (`needs: prime`) immediately boots a brand-new VM from `rask-from=hello-cache` and confirms the marker persisted across VMs.
5. Inspect the saved image on your host with `sudo rask-host images list` (and clean it up afterwards with `sudo rask-host images delete linux/hello-cache`).

---

## 2. Toolchain → Game `needs:` Chain & PR vs. `main`

**Examples:**
- [examples/unity-linux-webgl.yml](../examples/unity-linux-webgl.yml) — Linux `needs:` chain (`base` → `unity-6000.3.14f1` → `game-webgl`)
- [examples/unity-linux-il2cpp.yml](../examples/unity-linux-il2cpp.yml) — Day-to-day Linux IL2CPP with read-only PR builds and cache-saving `main` builds
- [examples/unity-windows-il2cpp.yml](../examples/unity-windows-il2cpp.yml) — Windows Server 2025 `needs:` chain (`base` → VS 2022 C++ Build Tools + Unity 6 → `game-win64`)

### How image chaining works

```text
base (bare Ubuntu 24.04 or Windows Server 2025)
  └─▶ unity-6000.3.14f1              (installed once via YAML)
        ├─▶ game-a-player            (warm Library/, IL2CPP C++ objects)
        ├─▶ game-a-addressables      (warm Addressables asset bundles)
        └─▶ game-b-webgl             (warm Emscripten / WebGL cache)
```

Because Disk 1 is cloned via `btrfs` `FICLONE`, downstream project images share all unchanged OS and engine blocks on disk with zero duplication. When a workflow chains `prepare-toolchain` → `build-game` via `needs:`, `rask-host` automatically holds the queued child job while the parent VM finishes shutting down and saving.

### Mandatory workflow rules for cached builds

1. **Always set `clean: false` on `actions/checkout`.** By default `actions/checkout` runs `git clean -ffdx`, which deletes Unity's `Library/` and defeats image caching.
2. **Omit `rask-save=` on pull requests; use a separate name on feature/upgrade branches.** `rask-host` enforces per-image `(repo, branch)` ownership host-side: `rask-save=` is allowed only on non-fork `push`, `schedule`, and `workflow_dispatch` runs on a real branch (never `pull_request` or tags). Once `main` creates `game-linux-il2cpp`, only `main` can overwrite it — PRs boot from `rask-from=game-linux-il2cpp` and discard their VM disk on exit. For long-lived feature branches (for example `feature/upgrade-unity-7`), point `rask-save=` at a new name (such as `rask-save=unity-7-cache`) so that branch owns and updates its own snapshot while PRs targeting it boot from `rask-from=unity-7-cache` without touching `main`'s snapshot.
3. **Never bake licences or secrets into saved images.** The Unity examples use Unity Build Server, the subscription [Unity's terms](https://unity.com/legal/editor-terms-of-service/software) offer for automated builds (section 2.5; not usable with Unity Personal), and connect to your own Unity Licensing Server. Remove any temporary licence file in an `if: always()` step before the job exits, and pass `persist-credentials: false` to `actions/checkout` whenever supplying a PAT or GitHub App token.
4. **Match `timeout-minutes` and `rask-timeout`.** Set both GitHub's job `timeout-minutes:` and Rask's `rask-timeout=<min>` label (default 360 min, max 1440 min).

---

## 3. Multi-Repo Builds (Sibling Symlinks & Git Submodules)

**Example:** [examples/multi-repo.yml](../examples/multi-repo.yml)

Studios frequently split game code and shared assets/packages across multiple repositories. Because Rask preserves the entire VM disk (`/home/runner/work` on Linux, `C:\work` on Windows), both standard multi-repo layouts preserve warm `Library/` caches cleanly as long as checkout paths stay identical across runs:

- **Sibling checkout + symlink** (e.g. `Assets/SharedAssets -> ../../shared-assets`): check out both repositories into fixed relative `path:` folders with `clean: false` (passing a fine-grained PAT or GitHub App token if the sibling repo is private).
- **Git submodules:** check out with `submodules: recursive` and `clean: false`.

Both layouts have been verified end-to-end with Unity 6 IL2CPP (cutting rebuilds from ~5 minutes cold to ~15 seconds cached).

---

## 4. Central CI / Actions Repository (`workflow_dispatch` + `source_sha`)

**Example:** [examples/central-ci.yml](../examples/central-ci.yml)

If your studio keeps all GitHub Actions workflows in one central CI repository (`your-org/game-ci`) that checks out and builds commits from one or more separate game repositories (`your-org/game-client`):

- Put only `"repos": ["game-ci"]` in `/etc/rask/host.json` (so `rask-host` polls one repo).
- Trigger builds via `workflow_dispatch` passing `source_ref` (e.g. `refs/heads/main` or a feature branch) and optional `source_sha`.
- **Save safety rule:** Because `rask-host` checks the branch of the *workflow repository* (`game-ci`), a `workflow_dispatch` on `game-ci`'s `main` branch would be allowed to save even if `inputs.source_ref` or `inputs.source_sha` points to an untrusted feature commit. Always gate `rask-save=` in your central workflow expression on an allowlisted `source_repo`, `inputs.source_ref == 'refs/heads/main'`, **and** `inputs.source_sha == ''` (so ad-hoc `source_sha` builds always run read-only), and pass `persist-credentials: false` on `actions/checkout` (demonstrated in [examples/central-ci.yml](../examples/central-ci.yml)).

---

## 5. Optional S3 Sync & Scheduled Garbage Collection

**Example:** [examples/s3-gc.yml](../examples/s3-gc.yml)

When `"storage": { "type": "s3", ... }` is configured in `/etc/rask/host.json`:

- **Multi-host base bootstrap & non-overlapping repos:** Build a bare OS base once on Host A, push it with `sudo rask-host base push linux/<name> --config /etc/rask/host.json`, and pull it onto Host B with `sudo rask-host base pull linux/<name> --config /etc/rask/host.json`. Keep `"repos"` non-overlapping across simultaneously running `rask-host` daemons (each host can share the same S3 bucket for bases, backup/DR, or host migration). Do not simultaneously create the exact same brand-new snapshot name for the first time from two different hosts sharing a bucket (once created, ownership is enforced per `(repo, branch)`).
- **Automatic image sync:** `rask-host github` automatically delta-pushes saved versions and delta-pulls missing/newer images before starting jobs. Individual pushes must finish within 20 hours (4 hours inside the 24-hour GC grace window) or manifest publication is aborted fail-closed so GC can never remove in-flight chunks.
- **Inspect or delete remote images from anywhere** (no local `btrfs`, KVM, or root required):
  ```bash
  rask-host images list --remote --config ./s3-only.json
  rask-host images delete linux/old-branch-image --remote --config ./s3-only.json
  ```
- **Scheduled S3 garbage collection:** Old image versions and unreferenced 4 MiB chunks are pruned by `rask-host images gc --config ... --keep-versions 3`. Because `images gc` needs zero local disk, KVM, or root — and coordinates safely with live host pushes via S3 `locks/` plus a 24-hour grace window on newly uploaded chunks — you can run it weekly directly on a free GitHub-hosted `ubuntu-latest` runner (see [examples/s3-gc.yml](../examples/s3-gc.yml)).
