<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rask-icon-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rask-icon-light.svg" />
    <img src="docs/assets/rask-icon-dark.svg" alt="Rask CI" width="84" height="84" />
  </picture>
</p>

<h1 align="center">Rask CI</h1>

<p align="center"><strong>Fast, clean Unity and Unreal builds on GitHub Actions, on your own hardware.</strong></p>

<p align="center">
  <a href="https://raskci.com">Website</a> ·
  <a href="https://www.youtube.com/watch?v=NUVjgnhnWlw">Watch the video</a> ·
  <a href="docs/setup.md">Setup guide</a> ·
  <a href="examples/">Examples</a>
</p>

Rask CI is a self-hosted GitHub Actions runner. Every build starts from a saved copy of your last good one, inside its own virtual machine that is deleted afterwards. One Linux server runs both Linux and Windows builds.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rask-lifecycle-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rask-lifecycle-light.svg" />
    <img src="docs/assets/rask-lifecycle-dark.svg" alt="Rask keeps saved Linux and Windows images with Unity and warm caches; every build runs in a new VM that is deleted afterwards" width="100%" />
  </picture>
</p>

## How it works

**1. Prepare once.** A normal workflow installs Unity, builds your game and saves the whole machine as `game-main`.

```yaml
prepare-game:
  runs-on: [self-hosted, rask, rask-os=linux,
            rask-from=base, rask-save=game-main]
```

**2. Build from it every time.** Each job gets a fresh copy, with Unity installed and the caches already warm.

```yaml
build-game:
  runs-on: [self-hosted, rask, rask-os=linux,
            rask-from=game-main]
```

The [full Unity example](examples/unity-linux-il2cpp.yml) also updates its saved copy after every push to `main`.

## How fast

On Unity's Open Project 1, importing the project and building the player from scratch took **8 min 43 s**. After a one-line code change, the next build took **48 s**.

<sub>Linux IL2CPP build in a virtual machine with 4 CPU cores and 8 GB of memory.</sub>

## Why Rask CI

- **No re-importing.** Unity's `Library/` folder and IL2CPP cache are already in the saved copy. There is no cache to upload or download between builds.
- **Always clean.** Every job gets a new virtual machine, so a broken build can't affect the next one.
- **Pull requests can't touch your saved build.** They work on a copy and can't save over the original.
- **Linux and Windows on one server.** No separate Windows machine to look after.
- **Plain GitHub Actions.** You install tools in your workflow file, with no Docker images to maintain.

**Not a fit** for public repositories, or for small projects that already build in a couple of minutes. macOS builds are coming soon.

## Get started

You need an x86_64 machine with Ubuntu 24.04 or 26.04, KVM and a btrfs disk.

```bash
curl -fsSL https://github.com/rask-ci/rask/releases/latest/download/install.sh | sudo bash
```

Then follow the [setup guide](docs/setup.md) to connect GitHub, and copy a workflow from the [examples](examples/).

The Unity examples use Unity Build Server, the subscription [Unity's terms](https://unity.com/legal/editor-terms-of-service/software) offer for automated builds. It can't be used with Unity Personal.

<details>
<summary><strong>All <code>runs-on</code> labels</strong></summary>

| Label | What it does |
|---|---|
| `rask` | Sends the job to Rask |
| `rask-os=linux` or `windows` | Picks the operating system |
| `rask-from=<name>` | Starts from a saved copy, or from `base` for a clean system |
| `rask-save=<name>` | Optional. Saves the machine if the job succeeds |
| `rask-timeout=<minutes>` | Optional. Stops the job after this long (default 360) |

</details>

## More

[Common scenarios](docs/scenarios.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [For AI agents](llms.txt)

Free to self-host, including for commercial studios, under the [Elastic License 2.0](LICENSE). You can't resell it as a hosted service.
