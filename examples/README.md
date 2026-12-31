# Rask Example Workflows

Rask runs every GitHub Actions job inside a fresh, hardware-isolated VM cloned via instant copy-on-write (`btrfs` reflink) from either a **bare OS base** (`rask-from=base`) or a **saved full-VM image** (`rask-from=<name>`).

Rask does not pre-install Unity or any build toolchain in its base images. Instead, you install whatever Unity version, modules, SDKs, and tools your studio needs using plain GitHub Actions YAML and save the resulting VM state with `rask-save=<name>`.

## How image chaining works

```text
base (bare Ubuntu 24.04 or Windows Server 2025)
  └─▶ unity-6000.3.14f1          (installed once via workflow_dispatch or needs:)
        ├─▶ game-webgl           (preserves Library/, WebGL cache, Bee cache)
        └─▶ game-linux-il2cpp    (preserves Library/, IL2CPP C++ object cache)
```

Because each saved image is a full copy-on-write VM disk, multiple downstream jobs can branch from the same toolchain image in parallel while sharing identical disk blocks on the host.

## Included examples

- [hello-world.yml](hello-world.yml) — 1-minute smoke test verifying host polling, VM boot, `rask-save=`, and cross-VM cache reuse with zero engine installs.
- [unity-linux-webgl.yml](unity-linux-webgl.yml) — Single-workflow `needs:` chain on Linux: installs Unity 6 + WebGL support onto `base`, saves `unity-6000.3.14f1`, then immediately builds a WebGL client and saves `game-webgl`.
- [unity-linux-il2cpp.yml](unity-linux-il2cpp.yml) — Day-to-day Linux IL2CPP build workflow showing the standard **read-only PR vs. saving `main`** pattern (PRs start from the warm image without `rask-save=`; pushes to `main` save updated `Library/` caches).
- [unity-windows-il2cpp.yml](unity-windows-il2cpp.yml) — Single-workflow `needs:` chain on Windows Server 2025: installs Visual Studio 2022 C++ Build Tools + Unity 6 + Windows IL2CPP support onto `base`, saves `unity-win-6000.3.14f1`, then builds a Windows x64 IL2CPP player and saves `game-win64`.
- [multi-repo.yml](multi-repo.yml) — Multi-repo builds using sibling checkouts with symlinks (`path: client` + `path: shared-assets`) and recursive Git submodules.
- [central-ci.yml](central-ci.yml) — Central CI/Actions repo triggering builds of another game repo via `workflow_dispatch` + `source_sha`, gating `rask-save=` strictly on `refs/heads/main`.
- [s3-gc.yml](s3-gc.yml) — Weekly S3 chunk garbage collection (`rask-host images gc`) running on free GitHub-hosted `ubuntu-24.04` with zero KVM or root.

See [docs/scenarios.md](../docs/scenarios.md) for detailed explanations of each pattern.

## Four rules to keep in mind

1. **Always set `clean: false` on `actions/checkout`.** By default `actions/checkout` runs `git clean -ffdx`, which wipes Unity's `Library/` directory and defeats image caching.
2. **Never leave licences or secrets on disk when saving an image.** The Unity examples use Unity Build Server, the subscription [Unity's terms](https://unity.com/legal/editor-terms-of-service/software) offer for automated builds (section 2.5; not usable with Unity Personal), and connect to your own Unity Licensing Server. Unity takes a licence when the build starts and returns it when it ends; if a job is killed, the server frees the licence after 15 minutes by default. They delete the licence files in an `if: always()` step so nothing is baked into saved images.
3. **Per-image branch ownership protects `rask-save=`.** `rask-host` refuses `rask-save=` on `pull_request` events, forks, and tags. Any non-fork branch may create a brand-new image name (for example `rask-save=unity-7-cache` on an upgrade branch); once created, only that owning `(repo, branch)` may overwrite it. Pull requests always clone snapshots read-only; other non-fork branches can clone them via `rask-from=` or save to a new name. Omit `rask-save=` on PR jobs (see [unity-linux-il2cpp.yml](unity-linux-il2cpp.yml)).
4. **Everything on the OS disk persists; `/mnt/job` (Linux) and `E:\` (Windows) do not.** On Linux, `/opt`, `/usr`, `/home/runner`, and `/home/runner/work` all persist across saved images (while `/tmp`, `/var/tmp`, and runner `_diag` logs are scrubbed before save). On Windows, `C:\` (including `C:\work` and `C:\Unity`) persists while `%TEMP%`, `C:\Windows\Temp`, and `_diag` logs are scrubbed.
