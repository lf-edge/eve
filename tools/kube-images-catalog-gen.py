#!/usr/bin/env python3
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""kube-images-catalog-gen.py.

Auto-derives pkg/kube-images/upstream-images.list from the source
YAMLs and Go constants that already carry the pinned image versions
the running cluster consumes. The output is a comment header naming
this script and the files it read, then a sorted list of
fully-qualified image references with the digest each tag resolved to,
one per line:

    docker.io/longhornio/longhorn-manager:<tag>@sha256:<digest>
    ghcr.io/k8snetworkplumbingwg/multus-cni:<tag>@sha256:<digest>
    ...

The tag is what a human reads and what kubelet's pod specs reference;
the digest is what the build pulls, so this tracked file fully
determines the payload and the package never needs a forced rebuild.

Deriving stays offline: digests already recorded for an unchanged
repo:tag are carried forward from the current list, so `make
kube-images-catalog-check` needs no network. A tag with no digest to
carry is an error naming `make kube-images-catalog-pin`, which resolves
the missing ones with skopeo and rewrites the file. It fails rather
than emitting an unpinned line because an unpinned ref is the defect
being removed.

pkg/kube-images/Dockerfile loops over this file, `skopeo copy`-ing
each ref into one OCI image layout, whose layers oci-rewrite-layers.py
then converts to EROFS: that layout is the payload.

The file is committed for reviewability, and builds read it as
committed: nothing regenerates it on the way. After a version bump,
`make kube-images-catalog-pin` rewrites it; `make
kube-images-catalog-check`, which `make test` runs, re-derives and
diffs it, so CI catches a bump committed without its list.

Sources of truth per family:

  * KubeVirt operator + virt-* pods (5) — one tag drives all
      pkg/kube/kubevirt-operator.yaml — reads virt-operator's tag,
      expands to virt-{operator,api,controller,handler,launcher} at
      the same tag (KubeVirt convention).

  * Multus CNI (1)
      pkg/kube/multus-daemonset.yaml

  * Longhorn + CSI sidecars (13)
      the lh-cfg-vX.Y.Z.yaml pointed at by the `longhornCfg` const
      in pkg/kube/kube-init/components/components.go. Every
      longhornio/ image ref inside is captured — image: lines,
      env-var value: strings, --engine-image / --instance-manager-
      image args.

  * kube-vip + kube-vip-cloud-provider (2)
      pkg/kube/kubevip-ds.yaml, pkg/kube/kubevip-sa.yaml.

  * CDI operator + subordinates (7) — one const drives all
      the `CDI` const in pkg/kube/kube-init/versions/versions.go, expanded to
      cdi-{operator,apiserver,controller,importer,cloner,
      uploadproxy,uploadserver} at that tag (CDI convention).

  * descheduler (1)
      the `deschedulerImage` const in pkg/pillar/kubeapi/descheduler.go,
      the image pillar's descheduler Job runs.

  * k3s's own pods (5)
      pkg/kube-images/k3s-images-<versions.K3s>.txt, the image list k3s's
      release publishes, less the images of the components
      pkg/kube/config.yaml disables (K3S_DISABLED_IMAGES), and with the
      sandbox image pkg/kube/config-k3s.toml gives the user containerd in
      place of k3s's own pause.

Deliberately NOT in the list:

  * external-boot-image (EVE-authored) — not pulled at all. kube-init
    assembles it on the device from the running rootfs's kernel and
    runx-initrd, so it needs no entry in this catalog.

  * system-upgrade-controller, alpine — nothing deploys them.
"""
# pylint: disable=invalid-name  # a CLI script name, not an import target

import argparse
import hashlib
import pathlib
import re
import subprocess
import sys

try:
    import yaml
except ImportError:
    sys.exit(
        "ERROR: PyYAML not installed. `pip install pyyaml` (or install the "
        "system 'python3-yaml' package)."
    )

REPO = pathlib.Path(__file__).resolve().parent.parent
CATALOG = REPO / "pkg/kube-images/upstream-images.list"
COMPONENTS_GO = REPO / "pkg/kube/kube-init/components/components.go"
VERSIONS_GO = REPO / "pkg/kube/kube-init/versions/versions.go"
DESCHEDULER_GO = REPO / "pkg/pillar/kubeapi/descheduler.go"
K3S_CONFIG = REPO / "pkg/kube/config.yaml"
CONTAINERD_CONFIG = REPO / "pkg/kube/config-k3s.toml"

# The repositories of the images a k3s component brings, by the name
# pkg/kube/config.yaml's `disable:` uses for it. k3s's image list does not
# say which component runs which image. traefik is k3s's only Helm chart,
# so klipper-helm, which installs charts, goes with it.
K3S_DISABLED_IMAGES = {
    "traefik": ("docker.io/rancher/mirrored-library-traefik",
                "docker.io/rancher/klipper-helm"),
    "servicelb": ("docker.io/rancher/klipper-lb",),
}
K3S_PAUSE_REPO = "docker.io/rancher/mirrored-pause"

# Well-formed image ref: <host-or-repo>/<name>[:tag].
IMAGE_REF_RE = re.compile(
    r"[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9._-]+)+:[a-zA-Z0-9._+-]+"
)


# One term of a Go const expression: a string literal or a versions.X
# reference. The pinned versions live in their own package, so a const
# here is typically a concatenation of the two ("/etc/lh-cfg-" +
# versions.Longhorn + ".yaml").
GO_TERM_RE = re.compile(r'"([^"]*)"|versions\.([A-Za-z0-9_]+)')


def read_go_const(name: str, source: pathlib.Path = COMPONENTS_GO) -> str:
    """Return the value of a single-line Go const, resolving versions.X."""
    text = source.read_text()
    match = re.search(rf"^\s*{name}\s*=\s*(.+)$", text, re.M)
    if not match:
        sys.exit(f"ERROR: const {name!r} not found in {source}")
    return eval_go_expr(match.group(1).split("//")[0].strip(), name, source)


def eval_go_expr(expr: str, name: str, source: pathlib.Path) -> str:
    """Concatenate a `"lit" + versions.X + "lit"` expression.

    Deliberately strict: anything else (a function call, a const from a
    third package, a multi-line expression) exits rather than silently
    yielding a truncated version, which would produce a catalog missing
    the tag entirely.
    """
    parts, pos = [], 0
    for m in GO_TERM_RE.finditer(expr):
        if expr[pos:m.start()].strip() not in ("", "+"):
            sys.exit(f"ERROR: cannot evaluate const {name!r} in {source}: {expr!r}")
        lit, ver = m.group(1), m.group(2)
        parts.append(lit if lit is not None else read_version(ver))
        pos = m.end()
    if not parts or expr[pos:].strip() != "":
        sys.exit(f"ERROR: cannot evaluate const {name!r} in {source}: {expr!r}")
    return "".join(parts)


def read_version(name: str) -> str:
    """Return the value of a const in the versions package."""
    match = re.search(rf'^\s*{name}\s*=\s*"([^"]+)"',
                      VERSIONS_GO.read_text(), re.M)
    if not match:
        sys.exit(f"ERROR: const {name!r} not found in {VERSIONS_GO}")
    return match.group(1)


def _walk_yaml_for_refs(node, out: set):
    """Recursively collect every image-ref-shaped string under `node`.

    Catches both `image: registry/name:tag` (dict entries) and
    Longhorn's `value: "longhornio/foo:v"` env-var strings and
    `--engine-image "longhornio/foo:v"` argument list entries.
    """
    if isinstance(node, dict):
        for v in node.values():
            _walk_yaml_for_refs(v, out)
    elif isinstance(node, list):
        for v in node:
            _walk_yaml_for_refs(v, out)
    elif isinstance(node, str):
        for m in IMAGE_REF_RE.finditer(node):
            out.add(m.group(0))


def image_refs_matching(path: pathlib.Path, pattern: re.Pattern) -> set:
    """Every image ref in `path` whose full form matches `pattern`."""
    found: set = set()
    with path.open() as fp:
        for doc in yaml.safe_load_all(fp):
            if doc is not None:
                _walk_yaml_for_refs(doc, found)
    return {r for r in found if pattern.search(r)}


def one_ref(path: pathlib.Path, pattern: re.Pattern) -> str:
    """Fail if `pattern` doesn't match exactly one ref in `path`."""
    matches = image_refs_matching(path, pattern)
    if len(matches) != 1:
        sys.exit(
            f"ERROR: expected exactly one image matching {pattern.pattern} "
            f"in {path}, got {sorted(matches)}"
        )
    return matches.pop()


def with_registry(ref: str) -> str:
    """Spell out docker.io for a ref without a registry, as CRI resolves it,
    so the build pulls from the URL skopeo would."""
    first = ref.split("/", 1)[0]
    if "/" in ref and ("." in first or ":" in first or first == "localhost"):
        return ref
    return f"docker.io/{ref}"


def k3s_refs() -> tuple:
    """The images of k3s's own pods EVE runs, and the files they were read
    from."""
    images = REPO / "pkg/kube-images" / f"k3s-images-{read_version('K3s')}.txt"
    if not images.is_file():
        sys.exit(f"ERROR: {images} not found; add the k3s-images.txt of that "
                 "k3s release")
    disabled = yaml.safe_load(K3S_CONFIG.read_text()).get("disable", [])
    unused = {repo for name in disabled for repo in K3S_DISABLED_IMAGES.get(name, ())}
    unused.add(K3S_PAUSE_REPO)
    refs = set()
    for line in images.read_text().splitlines():
        ref = line.strip()
        if ref and not ref.startswith("#") and ref.rsplit(":", 1)[0] not in unused:
            refs.add(ref)
    sandbox = re.search(r'^\s*sandbox_image\s*=\s*"([^"]+)"',
                        CONTAINERD_CONFIG.read_text(), re.M)
    if not sandbox:
        sys.exit(f"ERROR: no sandbox_image in {CONTAINERD_CONFIG}")
    refs.add(with_registry(sandbox.group(1)))
    return refs, (images, K3S_CONFIG, CONTAINERD_CONFIG)


def catalog_refs() -> tuple:
    """Every upstream image ref the components deploy, and the files they
    were read from."""
    lh_cfg = REPO / "pkg/kube" / pathlib.Path(read_go_const("longhornCfg")).name
    if not lh_cfg.is_file():
        sys.exit(f"ERROR: longhorn config {lh_cfg} not found on disk")
    kubevirt_yaml = REPO / "pkg/kube/kubevirt-operator.yaml"
    multus_yaml = REPO / "pkg/kube/multus-daemonset.yaml"
    kubevip_ds = REPO / "pkg/kube/kubevip-ds.yaml"
    kubevip_sa = REPO / "pkg/kube/kubevip-sa.yaml"

    cdi_version = read_version("CDI")

    kubevirt_version = one_ref(
        kubevirt_yaml,
        re.compile(r"^quay\.io/kubevirt/virt-operator:"),
    ).split(":", 1)[1]

    multus_ref = one_ref(
        multus_yaml,
        re.compile(r"^ghcr\.io/k8snetworkplumbingwg/multus-cni:"),
    )
    kubevip_ref = one_ref(
        kubevip_ds,
        re.compile(r"^ghcr\.io/kube-vip/kube-vip:"),
    )
    kubevip_cloud_ref = one_ref(
        kubevip_sa,
        re.compile(r"^ghcr\.io/kube-vip/kube-vip-cloud-provider:"),
    )
    # Longhorn's manifest writes longhornio/ bare or as docker.io/longhornio/
    # depending on its version; CRI resolves both to the same name.
    longhorn_refs = image_refs_matching(
        lh_cfg, re.compile(r"^(docker\.io/)?longhornio/"))
    if not longhorn_refs:
        sys.exit(f"ERROR: no longhornio/ image refs in {lh_cfg}; the config "
                 "shape changed and the catalog would ship without Longhorn")

    refs: set = set()

    # KubeVirt (5, same tag by convention).
    for name in ("virt-operator", "virt-api", "virt-controller",
                 "virt-handler", "virt-launcher"):
        refs.add(f"quay.io/kubevirt/{name}:{kubevirt_version}")

    # CDI (7, same tag by convention).
    for name in ("cdi-operator", "cdi-apiserver", "cdi-controller",
                 "cdi-importer", "cdi-cloner", "cdi-uploadproxy",
                 "cdi-uploadserver"):
        refs.add(f"quay.io/kubevirt/{name}:{cdi_version}")

    # Single-ref families.
    refs.update((multus_ref, kubevip_ref, kubevip_cloud_ref,
                 read_go_const("deschedulerImage", DESCHEDULER_GO)))

    # Longhorn (13). longhornio/ resolves under docker.io by default.
    refs.update(with_registry(ref) for ref in longhorn_refs)

    k3s, k3s_sources = k3s_refs()
    refs.update(k3s)

    return refs, (COMPONENTS_GO, VERSIONS_GO, kubevirt_yaml, multus_yaml,
                  kubevip_ds, kubevip_sa, lh_cfg, DESCHEDULER_GO) + k3s_sources


def main(pin_missing: bool) -> None:
    """Derive the catalog and print it, one pinned ref per line."""
    refs, sources = catalog_refs()
    pinned = pin(sorted(refs), resolve_missing=pin_missing)
    print("# Generated by tools/kube-images-catalog-gen.py; do not edit. After a")
    print("# version bump in one of these files, run `make kube-images-catalog-pin`:")
    for path in sources:
        print(f"#   {path.relative_to(REPO)}")
    for line in pinned:
        print(line)


def read_pins() -> dict:
    """repo:tag -> digest, from the catalog as it stands on disk."""
    pins = {}
    if not CATALOG.is_file():
        return pins
    for line in CATALOG.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "@" not in line:
            continue
        ref, digest = line.rsplit("@", 1)
        pins[ref] = digest
    return pins


def resolve(ref: str) -> str:
    """The digest ref currently resolves to, via skopeo.

    The manifest's own digest is the sha256 of its raw bytes, which is
    what a registry means by a digest reference -- so hash what skopeo
    hands back rather than trusting a formatted field.
    """
    try:
        raw = subprocess.run(["skopeo", "inspect", "--raw", f"docker://{ref}"],
                             check=True, capture_output=True).stdout
    except FileNotFoundError:
        sys.exit("ERROR: skopeo not installed, needed to resolve digests")
    except subprocess.CalledProcessError as e:
        sys.exit(f"ERROR: cannot resolve {ref}: {e.stderr.decode().strip()}")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def pin(refs: list, resolve_missing: bool) -> list:
    """Attach a digest to every ref, carrying known ones forward."""
    known = read_pins()
    out, missing = [], []
    for ref in refs:
        digest = known.get(ref)
        if digest is None:
            if not resolve_missing:
                missing.append(ref)
                continue
            digest = resolve(ref)
            print(f"[pin] {ref} -> {digest}", file=sys.stderr)
        out.append(f"{ref}@{digest}")
    if missing:
        sys.exit("ERROR: no recorded digest for:\n  "
                 + "\n  ".join(missing)
                 + "\nRun `make kube-images-catalog-pin` to resolve them "
                   "(needs network).")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pin", action="store_true",
                    help="resolve digests for refs that have none (needs "
                         "network and skopeo); without it, a ref with no "
                         "recorded digest is an error")
    main(ap.parse_args().pin)
