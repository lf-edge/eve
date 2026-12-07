# SBoM and Sources

EVE-OS comes with a [software bill of materials (SBoM)](https://en.wikipedia.org/wiki/Software_supply_chain)
and sources for all of its dependencies.

## Finding SBoM and Sources

### SBoM

The SBoM provides by EVE-OS is in the [SPDX](https://spdx.github.io/spdx-spec/v2.3/) format, delivered as a json file.

The SPDX json file is available from two locations:

* EVE-OS container
* github release page

For each build of EVE-OS, it can be retrieved by running the EVE-OS container and passing it the command `sbom`.

For example,

```bash
$ docker run --rm lfedge/eve:9.9.0-kvm sbom
```

For each _release_ of EVE-OS, one SPDX json file per image variant is attached to the release page on github. This normally is at the path `https://github.com/lf-edge/eve/releases/tag/<release>`, for example `https://github.com/lf-edge/eve/releases/tag/17.6.0`. Each asset is named `<arch>.<hv>.<platform>.rootfs.spdx.json`, for example `amd64.kvm.generic.rootfs.spdx.json`. Older releases carry no SPDX asset; their SBoM is available through the container's `sbom` command.

There is one SBoM per image variant rather than one per release because the package set differs between variants: the `k` hypervisor flavor adds the kube service, the NVIDIA platforms add their own drivers, and the kernel version is selected per architecture and platform in `kernel-version.mk`.

#### Identifying a variant by digest

VEX statements and scanners identify a variant by its image digest, which the SBoM cannot carry: the SBoM is inside the image, so recording the digest would change it. Each release names the digest in its `<arch>.<hv>.<platform>.images.txt` asset, on the `docker.io/lfedge/eve@sha256:<digest>` line, signed through that variant's `sha256sums` (see [SIGNING.md](SIGNING.md)). It is the digest of the per-architecture tag, such as `17.13.0-kvm-amd64` or `17.13.0-nvidia-jp6-kvm-arm64`, not of the multi-architecture index such as `17.13.0-kvm`.

As a VEX product ID, use the `pkg:oci` purl Trivy derives from that digest, `pkg:oci/eve@sha256:<digest>?repository_url=index.docker.io/lfedge/eve`, one per variant. Trivy does not match a tag in a product ID.

### Sources

The sources for EVE-OS are collected in a gzipped tar file

The format of the tar file is one directory per source type, with the name of the directory being the source type.
Inside each directory is either a directory or file with the sources for that type.

As of this writing, the types are: golang, alpine, kernel. The sources file also contains a manifest of all packages in
the sources file.

#### golang

Golang sources are collected in the `golang/` directory of the tar.gz file.

Each golang dependency, including its version number, is in one zip file per dependency. Because golang
packages normally are URLs, e.g. `golang.org/x/sync`, which includes slashes in the name, the zip file
changes all `/` characters to `_`. The version is included after the `@` character, following standard golang convention.

Thus, the path to `golang.org/x/sync` version `v0.1.0` is at the path `golang/golang_org_x_sync@v0.1.0.zip`.

#### alpine

Alpine sources are collected in the `alpine/` directory of the tar.gz file.

Each alpine package installed anywhere on the system, including in containers, is in one directory per package-version
combination. The directory name also contains the specific commit in github.alpinelinux.org for that version.

For example, package `alpine-baselayout` version `3.2.0-r16` is in the directory
`alpine-baselayout.3.2.0-r16.8a8c96a0ea2fcd824c361aa4438763fa33ee8ca0`, while version `3.2.0-r23` is in the directory
`alpine-baselayout.3.2.0-r23.348653a9ba0701e8e968b3344e72313a9ef334e4`.
The package name is until the first `.`, the commit is after the last `.`.

Inside the directory is all of the sources as declared by the package's `APKBUILD` file.

#### kernel

Kernel sources are located in the `kernel/` directory of the tar.gz file.

All kernel sources are pulled directly from the Internet, via a URL to a Web site or git repository. In the case
of a file, the original file format is preserved. For example, the sources to kernel version `5.10.121` are in a
`.tar.xz` file.

In the case of a git repository, the source at the specific commit used is retrieved as a tar file. For example,
the source to the kernel module `github.com/brektrou/rtl8821CU` commit `8c2226a7` is retrieved from
`https://github.com/brektrou/rtl8821CU/tarball/8c2226a7` and saved as a single tar file.

File names in `kernel/` all are the URL to the source, excluding the initial protocol, and with all `/` characters
replaced with `_`. For example, the kernel source at `https://www.kernel.org/pub/linux/kernel/v5.x/linux-5.10.121.tar.xz`
is in the sources tar.gz file at `kernel/www.kernel.org_pub_linux_kernel_v5.x_linux-5.10.121.tar.xz`.

#### manifest

The manifest file `collected_sources_manifest.csv` contains a list of all packages in the sources tar.gz
file. It is a comma-separated value file, with the following columns:

* package type: `kernel`,`golang`,`alpine`
* package name and version:
  * for alpine, `<name>.<version>.<commit>`, e.g. `vim.8.2.5000-r0.2dc89b8883d747b3d31941c199431489654b9f29`
  * for golang, `<name>@<version>`, e.g. `golang.org/x/crypto-v0.1.0`
  * for kernel, the URL to the source, e.g. `https://www.kernel.org/pub/linux/kernel/v5.x/linux-5.10.121.tar.xz`
* package commit, if any, else version
* path to package in the source tar.gz file, e.g. `kernel/www.kernel.org_pub_linux_kernel_v5.x_linux-5.10.121.tar.xz`

## Generating SBoM and Sources

To generate the SBoM, run `make sbom`. This does the following:

1. Build each package with its SPDX attestation, which buildkit's syft scanner generates
1. Build the rootfs tar; linuxkit merges the package attestations into `/sbom.spdx.json` at the root of the image
1. Rewrite that document in place in the tar with [tools/sbom-stamp](../tools/sbom-stamp/)
1. Extract it to `dist/<arch>/<release>/installer/rootfs-<platform>.spdx.json`

linuxkit writes a random `documentNamespace`, a fixed 2017 `created` time and one
root per image, named after the image's repository and versioned with its tag, with
every SPDX ID scoped to the image. `sbom-stamp` replaces the document fields so that the document identifies
the EVE-OS build and two builds of the same commit produce the same bytes:

* `name` is `eve-<version>`
* `created` is `SOURCE_DATE_EPOCH`, defaulting to the commit's committer date
* `documentNamespace` is `https://github.com/lf-edge/eve/spdx/eve-<version>-<hash>`, where the hash covers the document's content
* the document `DESCRIBES` a root package `SPDXRef-Package-EVE-OS` carrying the version, the source commit and a `pkg:docker/lfedge/eve` purl; each image's root is `CONTAINED` in it. Like the image roots, it declares the license `NOASSERTION`, since it aggregates packages under many licenses that each declare their own

It also fills in what the scanner leaves out, using the rest of the rootfs tar:

* each image's root gets the image's `pkg:docker` purl, and `Organization: LF Edge` or `Organization: LinuxKit` as supplier for `lfedge/` and `linuxkit/` images
* every file gets the SHA1 checksum SPDX 2.3 requires, computed from the tar
* a package that the scanner left without a purl gets the purl its other copies carry (same scanner-assigned SPDX ID, name and version), when every copy that has a purl carries the same one; if the package's image lists an `alpine-release` package, copies whose `distro` qualifier names another Alpine release are ignored
* packages the scanner left with a `NOASSERTION` supplier get `Organization: LF Edge` if EVE builds them (packages recorded by `pkg/alpine/register-sbom-pkg.sh`, and `github.com/lf-edge` Go modules) and `Organization: Alpine Linux` if they are Alpine `-r<N>` apk packages
* packages recorded by `register-sbom-pkg.sh` get a `pkg:generic/<name>@<version>` purl in place of the `pkg:apk` one the scanner gives them, since EVE builds them from source
* a file a later image overwrote is dropped when another file entry describes what the tar ships at that path, because linuxkit appends each image to the tar and only the last copy of a path ships. A package other than an image root is dropped with it when none of its files ships, or when one was replaced by a package of the same name, which is then the version installed, unless it ships a file no remaining package lists, such as a CA certificate the newer `ca-certificates` no longer installs. A package that lost only files a differently named package replaced stays, since it still ships the rest. A dropped package's files that a remaining package lists with the same content are dropped too
* a file whose checksum matches nothing in the tar is matched by path: dropped with its relationships if the tar does not contain it, as for the `etc/hostname` linuxkit leaves out, or given the checksums of what linuxkit wrote there, as for `etc/hosts`
* Rust crates the scanner read from a `cargo-sbom` document in the rootfs get back what the scanner drops: a crate built from a git repository gets that repository and commit as its `downloadLocation` and a `pkg:cargo` purl with a `vcs_url` qualifier, and a crate from the workspace `cargo-sbom` ran in is looked up in the supplier map by its name
* the kernel from the `lfedge/eve-kernel` image gets `Organization: LF Edge`, the license `GPL-2.0-only WITH Linux-syscall-note` its `COPYING` declares, and the eve-kernel commit its version ends in as its `downloadLocation`
* Go modules, Rust crates and other packages get the supplier that [tools/sbom-stamp/suppliers.txt](../tools/sbom-stamp/suppliers.txt) maps their purl to
* packages other than image roots that the scanner left with a `NOASSERTION` declared license, mostly Go modules, whose build info records none, get the license that [tools/sbom-stamp/licenses.txt](../tools/sbom-stamp/licenses.txt) maps their purl to, where an entry for a specific version takes precedence

To generate the sources, run `make collected_sources`. This does the following:

1. Build the eve image components in `dist/<arch>/<release>`, if not yet built
1. Run [tools/collect-sources.sh](../tools/collect-sources.sh), which:
   1. Runs individual commands to collect each of the source types
   1. Saves output information to the manifest
   1. Creates the `collected_sources.tar.gz` file in `dist/<arch>/<release>`

### Updating the license and supplier maps

A change that adds a Go module or Rust crate to EVE, through a `go.mod`, a `Cargo.lock` or an image bump, needs entries for it in both maps. The PR build checks this: its `SBoM license and supplier maps` job runs `update-licenses.py --check` and `update-suppliers.py --check` on the SBoM of every variant it builds, and fails listing the purls the maps miss. To fix it, run the update scripts on that run's SBoMs, which it uploads as `sbom-<hv>-<arch>-<platform>` artifacts:

```sh
gh run download <run-id> -R lf-edge/eve -p 'sbom-*' -D /tmp/sboms
tools/sbom-stamp/update-licenses.py /tmp/sboms/*/*.spdx.json
tools/sbom-stamp/update-suppliers.py /tmp/sboms/*/*.spdx.json
```

`update-licenses.py` takes the licenses deps.dev found in each version's source, and `update-suppliers.py` the owner of each source repository from ecosyste.ms. Both keep existing entries, print what they could not resolve, and `update-licenses.py` also prints where deps.dev disagrees with the map. Add the unresolved ones by hand: a line is a purl prefix, a tab, and an SPDX license expression or an `Organization:` or `Person:` supplier; a license key with `@<version>` holds for that version only. Then commit both maps in the same PR, and confirm with `--check` on the same SBoMs.

For a local build, use the SBoM `make ZARCH=<arch> HV=<hv> PLATFORM=<platform> pkgs sbom` writes to `dist/<arch>/<version>/installer/rootfs-<platform>.spdx.json`, for each variant the change touches. Each variant ships modules the others do not (EVE-k, ai-generic and the arm64 NVIDIA platforms). To refresh the maps against what master publishes, `tools/sbom-stamp/fetch-sboms.py /tmp/sboms 0.0.0-master-<commit>` gets the SBoM of every published variant of a master commit.

## Reconciling SBoM and Sources

The command [tools/compare-sbom-sources](../tools/compare-sbom-sources/) takes as input the SBoM and manifest from the
sources file and reconciles them. It reports total number of packages in each, total overlap, total in one and not the
other, and the specific packages not in both.

To run it, compile the file via `go build` and run it with the SBoM and manifest as arguments. In addition to basic
functionality, it can:

* read directly from the `collected_sources.tar.gz`
* limit comparisons to specific file types
* other capabilities

Run it with `--help` to see options.
