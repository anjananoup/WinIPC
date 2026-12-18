# Verifying WinIPC packages

This page explains how to check that a WinIPC package was built from this repository by its own workflow, how to read the exact source it was built from, and how to rebuild it yourself and get the same bytes. It ends with what maintainers do to keep that chain intact.

| What you can check | How | What it proves |
|---|---|---|
| **Build provenance** | `gh attestation verify` on the `.nupkg` (§1) | GitHub built this file from a named commit with `release.yml` in this repository. The record is signed and logged in a public transparency log |
| **Source Link and embedded symbols** | `dotnet-validate`, or step into the code in a debugger (§2) | Every DLL points at the exact commit on GitHub, and its debug symbols are inside it |
| **Reproducible build** | Rebuild the same commit and compare the DLLs (§3) | The DLLs come from that source and nothing else. CI does this on every change, rebuilding in a second folder |
| **NuGet signature** | `dotnet nuget verify` (§4) | The package came through nuget.org unchanged |

## 1. Build provenance

The **Release packages** workflow (`.github/workflows/release.yml`) builds, tests and packs on a GitHub runner. It then uses `actions/attest-build-provenance` to record a signed provenance statement for every `.nupkg`. The statement names:

- the repository,
- the commit,
- the workflow file,
- the run that produced the package.

The workflow runs for `v*` tags and on demand. It never publishes anything.

Check a package from the workflow's `release-packages` artifact with the GitHub CLI:

```sh
gh attestation verify WinIPC.Core.1.0.0.nupkg --repo anjananoup/WinIPC \
  --signer-workflow anjananoup/WinIPC/.github/workflows/release.yml
```

The command succeeds only if the file's SHA-256 matches an attestation made by that workflow in this repository. The output shows the commit (`sourceRepositoryDigest`) and the run.

**Packages downloaded from nuget.org** don't match the attestation byte for byte. When nuget.org accepts a package, it adds its repository signature (a `.signature.p7s` file) to the archive, which changes the file's hash. The DLLs inside stay the same. To check a nuget.org package:

1. Verify the attested package from the release run.
2. Compare the DLLs inside the two packages:

```powershell
pwsh build/Compare-Packages.ps1 from-nuget from-release
```

## 2. Source Link and embedded symbols

Every DLL has two things built in:

- **Its debug symbols (PDB)**, embedded in the DLL itself.
- **A Source Link map** from `/_/` to `https://raw.githubusercontent.com/anjananoup/WinIPC/<commit>/`.

So a debugger can step into WinIPC and download the exact files the DLL was compiled from, with nothing else to install. Visual Studio needs "Enable Source Link support" turned on; it is on by default.

Builds on CI set `ContinuousIntegrationBuild`, which replaces local paths with `/_/`. The compiler is deterministic, so the same source always gives the same DLL. To check a package:

```sh
dotnet tool install --global dotnet-validate --version 0.0.1-preview.304
dotnet validate package local WinIPC.Core.1.0.0.nupkg
```

It reports Source Link, deterministic build and compiler flags. CI runs this on every package and fails if any check fails.

## 3. Rebuilding a package yourself

Rebuild the commit named in the attestation, on Windows, and compare the DLLs:

```powershell
git clone https://github.com/anjananoup/WinIPC.git
cd WinIPC
git checkout <commit>
dotnet pack WinIPC.sln -c Release -o mine -p:ContinuousIntegrationBuild=true
pwsh build/Compare-Packages.ps1 path\to\downloaded-packages mine
```

Four things have to match:

- **The .NET SDK version.** The compiler version is recorded in the symbols. The release run writes the version it used to `SDK-VERSION.txt` in the artifact. Install that SDK, or pin it with a `global.json`.
- **The repository URL.** Source Link embeds the `origin` remote, so clone from `https://github.com/anjananoup/WinIPC.git` (or `git remote set-url origin` to it).
- **A clean build.** Start from a fresh clone, or run `git clean -fdx` first, so no file from an earlier build is reused.
- **Windows.** Packages are built on Windows. A Linux build with the same SDK compiles the same code, but its DLLs aren't byte-identical: the embedded symbols record details that differ by OS (for example the line endings of the files MSBuild generates), so CI only compares Windows builds.

The checkout folder, your user name and your git settings don't matter. `.gitattributes` checks every source file out with LF line endings whatever `core.autocrlf` says, and `ContinuousIntegrationBuild` replaces local paths with `/_/`. The **Rebuild in another folder gives the same DLLs** job in CI proves this on every change. It checks the same commit out into a second folder on a fresh Windows runner, packs it, and compares the result with the main Windows job's packages.

## 4. NuGet signatures

nuget.org repository-signs every package it accepts. Check it with:

```sh
dotnet nuget verify --all WinIPC.Core.1.0.0.nupkg
```

The packages aren't author-signed yet. Author signing needs a code-signing certificate from a public CA. The provenance attestation in §1 covers the same question (who built this, from what) without one.

## 5. For maintainers

**Reserve the package ID prefix.** After the first upload to nuget.org, ask for the `WinIPC.` prefix (nuget.org → *Manage packages* → ID prefix reservation, or by email to account@nuget.org). With it:

- only your account can push packages whose IDs start with `WinIPC.`;
- nuget.org shows a verified check mark next to them.

This stops anyone from publishing a look-alike package under the same prefix.

**Sign your commits.** Signed commits show *Verified* on GitHub, so a reader knows a commit came from you and not someone who only knows your name and email. With an SSH key:

```sh
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
git config --global tag.gpgsign true
```

Then add the same public key on GitHub under *Settings → SSH and GPG keys → New SSH key*, with the key type **Signing Key**. Turn on *Vigilant mode* on that page, so commits that claim to be yours but aren't signed by your key are marked *Unverified*.

Merge commits made by GitHub (the merge button, or the API) are signed by GitHub. Commits pushed by tools that hold no key, such as automated sessions, show as unverified. Turn on the branch rule **Require signed commits** for `main` only once every commit that lands there is signed. With that rule on, merging pull requests through GitHub keeps working.

**Release tags.** A signed tag (`git tag -s v1.0.0`) pushed to GitHub starts the Release packages workflow. Download its `release-packages` artifact, check it as in §1, and push those exact files to NuGet.
