<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rask-icon-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rask-icon-light.svg" />
    <img src="docs/assets/rask-icon-dark.svg" alt="Rask" width="84" height="84" />
  </picture>
</p>

<h1 align="center">Rask</h1>

<p align="center">Self-hosted GitHub Actions runners with isolated Linux and Windows VMs and saved snapshots.</p>

<p align="center">
  <a href="docs/setup.md">Host Setup</a> ·
  <a href="docs/scenarios.md">Scenarios</a> ·
  <a href="examples/">Examples</a> ·
  <a href="llms.txt">llms.txt</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="LICENSE">Elastic License 2.0</a>
</p>

Rask runs Linux and Windows GitHub Actions jobs in per-job virtual machines on your own hardware, built for private repositories. Base images contain no engines or SDKs; workflows install toolchains such as Unity or Unreal in GitHub Actions YAML and save snapshots for later jobs to clone.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rask-lifecycle-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rask-lifecycle-light.svg" />
    <img src="docs/assets/rask-lifecycle-dark.svg" alt="Rask VM snapshot lifecycle" width="100%" />
  </picture>
</p>

```yaml
jobs:
  prepare-engine:
    runs-on: [self-hosted, rask, rask-os=linux, rask-from=base, rask-save=unity-6]
    steps: ...
  build-game:
    needs: prepare-engine
    runs-on: [self-hosted, rask, rask-os=linux, rask-from=unity-6, rask-save=game-main]
    steps: ...
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rask-comparison-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rask-comparison-light.svg" />
    <img src="docs/assets/rask-comparison-dark.svg" alt="Same Build: Plain GitHub Actions vs Rask" width="100%" />
  </picture>
</p>

Each job boots from a clone of a saved VM snapshot instead of starting from an empty workspace or sharing state on a persistent runner.

## Behavior

- **Linux and Windows on one host:** Runs both operating systems concurrently on one machine.
- **Saved VM snapshots:** Jobs start from a base OS image or a saved snapshot and can store the resulting VM disk on success.
- **Isolated per-job VMs:** Every job executes in its own virtual machine and is wiped after exit.
- **Per-snapshot branch ownership:** Any non-fork branch can create a new snapshot name (for example on an engine upgrade branch); once created, only that owning branch can overwrite it. Pull requests clone snapshots read-only; other branches can clone them or save to a new name.
- **Outbound-only HTTPS:** Polls GitHub through a GitHub App over outbound HTTPS; no inbound ports or webhooks are required.
- **Optional S3 sync:** Synchronizes snapshots across machines using an S3-compatible bucket.
- **Automatic cleanup and timeouts:** Enforces per-job timeouts, prunes older snapshot versions, and removes aged run logs.

## Quickstart

1. Prepare host storage and prerequisites ([docs/setup.md](docs/setup.md)), then install Rask:

   ```bash
   curl -fsSL https://github.com/rask-ci/rask/releases/latest/download/install.sh | sudo bash
   ```

2. Build a Linux or Windows OS base and connect a GitHub App: [docs/setup.md](docs/setup.md).
3. Add Rask `runs-on` labels to a workflow: [examples/](examples/).

## `runs-on` Labels

| Label | Required | Values | Behavior |
|---|---|---|---|
| `rask` | Yes | `rask` | Routes the job to Rask |
| `rask-os=<os>` | Yes | `linux`, `windows` | Selects the guest OS (no default) |
| `rask-from=<src>` | Yes | `base`, `<image-name>` | Selects the OS base or snapshot to clone |
| `rask-save=<name>` | No | `<image-name>` | Saves a VM snapshot on `push`, `schedule`, or `workflow_dispatch` (non-fork branches only; once created, only its owning branch may overwrite it) |
| `rask-timeout=<min>` | No | `1`–`1440` (default `360`) | Stops the VM after the specified number of minutes |

## Reference

- **Docs:** [docs/setup.md](docs/setup.md), [docs/scenarios.md](docs/scenarios.md), [examples/](examples/)
- **AI agents:** [llms.txt](llms.txt)
- **Contributing:** Issues are welcome ([CONTRIBUTING.md](CONTRIBUTING.md)); external code pull requests are not accepted.
- **Security:** Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- **License:** Source-available under the [Elastic License 2.0](LICENSE). Internal self-hosting, execution, and modification (including for commercial use) are permitted at no charge; providing Rask to third parties as a hosted or managed service is not permitted.
