# Verified boot (UEFI Secure Boot)

> **Draft, prototype.** amd64 only. Needs a kernel with the Secure Boot
> options of [lf-edge/eve-kernel#299](https://github.com/lf-edge/eve-kernel/pull/299),
> which is not merged: the default amd64 kernel has no `DM_VERITY`.

## The problem

EVE protects its boot with measured boot. The TPM records every stage, the
vault key is sealed to those measurements, and the controller releases
configuration and the backup vault key only after it accepts the device's
attestation (see [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md)). A changed
boot chain is detected at the next boot, but it does run for that boot, and a
device without a TPM detects nothing.

Verified boot checks before use. Under UEFI Secure Boot every stage verifies the
next one against keys the signer controls, and the root filesystem is read
through dm-verity with a signed root hash. Verification is also the only boot
protection a device without a TPM can have.

There is no plan for LF Edge to sign EVE for verified boot. Signing requires a
secret key, and a downstream, such as a vendor that builds a product on EVE or
an operator that runs its own fleet, most likely wants to control that key
itself. Its devices then boot only images it signed, decided by its own key in
the firmware db. Each downstream signs the same unmodified upstream release with
its own keys.

## Constraints

- LF Edge builds and publishes EVE without secret keys. The published images
  boot as today, with measured boot and attestation unchanged.
- A downstream signs a published release; it does not rebuild it. The signed
  image boots on firmware whose db holds the downstream's certificate, with no
  shim and no Microsoft-signed boot loader. db still needs the CAs that signed
  the hardware's option ROMs.
- The PCRs are those of today's EVE, and none is added. Signing changes some PCR
  values once; the controller accepts them as for any base image update.
- The root filesystem is checked as it is read (dm-verity) and measured as
  before (PCR 13).
- Base image updates and fallback between the A and B partitions keep working
  between images signed with the same keys.
- Per-device boot options in `/config/grub.cfg` keep working without a
  signature, within the allow-list of [GRUB-OVERRIDES.md](GRUB-OVERRIDES.md).
- One signed image serves devices with or without a TPM, and with firmware
  Secure Boot on or off. A fielded device moves to it through ordinary updates
  before Secure Boot is turned on.

## Boot chain

```text
firmware --db--> stage-1 GRUB (ESP)
                  gptprio picks IMGA or IMGB
                  --GPG + db--> stage-2 GRUB (EFI/BOOT/BOOTX64.EFI in the rootfs)
                                 rootfs.cfg from its memdisk, /config/grub.cfg overrides
                                 --GPG + db--> kernel (lockdown, signed modules and kexec)
                                 --GPG-------> ucode.img + verity initrd (failure -> reboot)
initrd: dm-verity on IMGx, root hash signature checked against db
        --> root=/dev/mapper/eve-root
```

- **db key** (X.509, in the firmware's db): signs stage-1, stage-2 and the
  kernel (Authenticode), and the dm-verity root hash (PKCS#7). Linux loads db
  certificates into its platform keyring, which dm-verity checks the root hash
  signature against.
- **GPG key** (RSA, embedded in both GRUB stages): signs every file GRUB opens,
  which firmware cannot check. A signer needs it for every release, in addition
  to the db private key; see [The GPG key](#the-gpg-key).
- Both GRUB stages set `check_signatures=enforce`. Under firmware Secure Boot
  stage-2 also locks the menu editor and command line; the boot entry is
  unrestricted. Without firmware Secure Boot the menu is open, as in the
  unsigned image.

## The GPG key

A signer manages two private keys, the db key and a GPG key, and signs every
release with both. The GPG key is needed whether or not a device uses
`/config/grub.cfg` overrides: it signs the boot files GRUB reads. Signing
`/config/grub.cfg` is its least common use.

**Why it is needed.** Firmware checks a db signature only on an EFI binary it
loads. GRUB reads the other boot files itself, and this GRUB has no db check for
them: its only file verifier is the `pgp` module (there is no shim, so no
shim-lock verifier). With `check_signatures=enforce`, GRUB opens a file only if
the `<file>.sig` beside it verifies against the GPG public key embedded in the
GRUB image. Signing with the db key alone leaves the files below unchecked.

| File | Opened by | Why it needs a GPG signature |
|---|---|---|
| `EFI/BOOT/BOOTX64.EFI` (stage-2) | stage-1 `chainloader` | Without the `.sig` the chainload fails and stage-1 reboots. Firmware also checks its db signature. |
| `boot/kernel` | stage-2 `linux` | GRUB checks the `.sig` as it reads the file, then passes the same buffer to firmware, which checks the db signature under Secure Boot. A kernel image with a PE image version below 1 is booted by GRUB's own loader, and then the GPG signature is the only check. |
| `boot/initrd.img` | stage-2 `initrd` | Nothing else checks the initrd before it runs, and it enforces the signed dm-verity root hash. A bad or missing `.sig` rejects it and reboots. |
| `boot/ucode.img`, `boot/cmdline`, `etc/eve-release`, `etc/eve-hv-type` | stage-2 | Read by GRUB; refused without a `.sig`. |
| `grub.cfg` in stage-2's memdisk | stage-2 | Same. It is signed when the signer builds stage-2. |

The dm-verity root hash is signed with the db key only. It is checked by the
kernel, not by GRUB.

**What follows for the signer.**

- The public key is embedded in stage-1 and stage-2. Stage-1 stays on the ESP
  across updates and checks stage-2 against its embedded key, so later releases
  must be signed with the same GPG key. A different key means replacing stage-1
  on every device.
- A device's `/config/grub.cfg` needs a GPG signature only under firmware Secure
  Boot, and then only for lines outside the allow-list of
  [GRUB-OVERRIDES.md](GRUB-OVERRIDES.md) or on a device without a TPM.
- A network-boot bundle's per-deployment `config.img` is GPG-signed with the
  deployment's key ([Network boot](#network-boot)).

**With firmware Secure Boot off.** Stage-1 sets `check_signatures=enforce`
whatever the firmware setting, so a device with stage-1 installed boots only a
rootfs whose files carry the GPG signatures, and an unsigned rootfs reboots.
This adds no protection beyond measured boot and attestation: whoever can write
the ESP can replace stage-1, which nothing verifies in that state. Stage-2 turns
enforcement off in that state and leaves the menu editor and command line
open.

## Two images from one build

The upstream EVE image is built without secret keys. A signer derives the
signed image from it with `tools/secureboot/sign.sh`.

| | Upstream image | Signed image |
|---|---|---|
| GRUB | unsigned | stage-1 on the ESP, stage-2 in the rootfs, both db-signed with the GPG key embedded |
| Kernel | as built | plus db signature and GPG `.sig` |
| initrd, `ucode.img` | as built | plus GPG `.sig` |
| dm-verity root hash | unsigned | signed by the db key; the kernel gets `dm_verity.require_signatures=1` |
| `/config/grub.cfg` | sourced | see [GRUB-OVERRIDES.md](GRUB-OVERRIDES.md) |

Both images boot through the verity initrd (`root=/dev/mapper/eve-root
eve_root=PARTUUID=...`). Jetson images leave the initrd out. The rootfs content
is otherwise the same, including the version string.

On a device with firmware Secure Boot off, the signed image boots as the upstream
one does: stage-2 turns off signature enforcement, sources `/config/grub.cfg`,
and does not require a root hash signature.

## Signing a release

1. Prepare a keys directory:

   | Path | Content |
   |---|---|
   | `db.key`, `db.crt` | db signing key and certificate, PEM |
   | `gnupg/` | a GnuPG home holding the GPG signing key |
   | `GPG_KEY` | optional, the key id to sign with |

   Signatures are SHA-512. Use an RSA GPG key; GRUB does not accept others.

2. Verify the release as in [SIGNING.md](SIGNING.md#verifying-a-release), by
   digest, and use that digest from here on:

   ```shell
   DIGEST=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' lfedge/eve:$TAG-kvm-amd64)
   cosign verify "${POLICY[@]}" lfedge/eve@$DIGEST
   ```

   The cosign signature covers the published image only. Once signed, the db
   key, not cosign, vouches for the result.

3. Write the artifacts to sign from the verified image, those you ship:

   ```shell
   for a in rootfs live installer_raw installer_net; do
       docker run --rm -v <in dir>:/out lfedge/eve@$DIGEST $a
   done
   ```

   This gives `rootfs.img`, `live.raw`, `installer.raw` and `installer.net`.
   The image's usage text (`docker run --rm lfedge/eve@$DIGEST`) shows how to
   put a deployment's controller address and certificates in the CONFIG
   partition.

4. Sign, from a checkout of the release's tag:

   ```shell
   tools/secureboot/sign.sh <keys dir> <out dir> <in dir>/rootfs.img \
       [<in dir>/live.raw] [<in dir>/installer.raw] [<in dir>/installer.net]
   ```

   `sign.sh` builds GRUB from `pkg/grub` of the tree it runs in, so the tree
   must be the release's. It db-signs the kernel, GPG-signs the files GRUB
   opens, builds stage-2 with the rootfs `grub.cfg` in its memdisk, repacks the
   squashfs, appends the dm-verity tree and signs its root hash, then builds
   stage-1. `<out dir>` receives:

   | Output | Use |
   |---|---|
   | `rootfs.img` | base image updates through the controller ([BASEIMAGE-UPDATE.md](BASEIMAGE-UPDATE.md)) |
   | `stage1.efi` | `EFI/BOOT/BOOTX64.EFI` on the ESP of a device moving to the signed image |
   | `live.raw` | stage-1 alone on the ESP and the signed rootfs on IMGA |
   | `installer.raw` | stage-1 alone on the ESP, and an installer root signed like the rootfs that installs the signed rootfs and puts stage-1 on the target's ESP |
   | `net<N>/` | a signed PXE bundle for each `installer.net`; see [Network boot](#network-boot) |

   The installer must carry the given `rootfs.img`. Its INSTALLER partition
   moves to free space when the signed root no longer fits in it, keeping its
   GUID and attributes. `-` in place of `rootfs.img` takes it from the first
   bundle.

5. Enroll the db certificate in the devices' firmware and turn Secure Boot on.
   A db holding only Microsoft certificates boots neither image (no shim).

6. Give the controller the signed image's PCR values (see
   [PCRs and the vault](#pcrs-and-the-vault)).

Until a release carries the verity initrd and the kernel options, build the
image to sign from source with the Secure Boot kernel, and write the artifacts
from the resulting `lfedge/eve` image as in step 3:

```shell
make KERNEL_TAG=docker.io/lfedge/eve-kernel:<tag> HV=kvm eve
```

The rootfs then carries `/boot/initrd.img` from `pkg/verity-initrd`, and
`rootfs.img` ends with the dm-verity tree and descriptor
(`pkg/mkrootfs-squash/verity-append`).

## Moving a fielded device

1. Update the device through the controller to the signed `rootfs.img`. Its
   unsigned stage-1 chainloads the signed stage-2, which boots as an upstream
   image does while firmware Secure Boot is off.
2. Replace `EFI/BOOT/BOOTX64.EFI` on the ESP with `stage1.efi`. Stage-1
   enforces GPG signatures with or without firmware Secure Boot, so this has to
   follow step 1: on an unsigned rootfs it finds no `.sig` and reboots. EVE does
   not do this step yet; `TestSecureBootStage1Swap` does it over SSH.
3. Enroll the db certificate and turn Secure Boot on.

Each step changes PCRs the vault key is sealed to (see
[PCRs and the vault](#pcrs-and-the-vault)).

## Trying it in QEMU

Ubuntu's `ovmf` package ships Secure Boot firmware whose db holds a test key,
`OVMF_CODE_4M.snakeoil.fd` and `OVMF_VARS_4M.snakeoil.fd`. Signing with that key
(`/usr/share/ovmf/PkKek-1-snakeoil.key` and `.pem` as `db.key` and `db.crt`)
gives an image those firmware files boot with Secure Boot enforcing. Attach a
TPM (swtpm): EVE assumes one, and without it `/config/grub.cfg` is ignored under
Secure Boot.

The evetest `TestSecureBootOnboarded` (`evetest/tests/security`) runs a signed
image on an onboarded device and checks that Secure Boot and lockdown are on,
that the root is on dm-verity with signatures required, and that an unsigned
`/config/grub.cfg` is applied only as far as the allow-list permits. It takes the
image as a local live build, in a directory laid out as `make live` writes it:

```text
<dist>/amd64/<version>/live.qcow2              qemu-img convert -O qcow2 live.raw
<dist>/amd64/<version>/installer/rootfs.img    the signed rootfs.img
<dist>/amd64/<version>/installer/eve_version
<dist>/amd64/<version>/installer/config.img
<dist>/amd64/<version>/installer/firmware/OVMF_CODE.fd, OVMF_VARS.fd, OVMF.fd   snakeoil firmware
```

```shell
EVETEST_EVE_LIVE_IMAGE=true EVETEST_EVE_DIST_DIR=<dist> EVETEST_EVE_VERSION=<version> \
    make evetest NAME=TestSecureBootOnboarded
```

`TestSecureBootSignedUpgrade` and `TestSecureBootSignedFallback` take two such
builds signed with the same keys: `EVETEST_EVE_VERSION` names the initial one and
`EVETEST_SIGNED_UPGRADE_VERSION` the one the controller upgrades it to. The first
checks that the installed stage-1 boots the new image from IMGB with verified
boot on and is left unchanged. The second cuts power while the new image is on
trial and checks that stage-1 falls back to the signed image on IMGA, which
reports the new one as failed.

## Network boot

The unsigned net installer loads `installer.iso` over HTTP and mounts it, which
GRUB refuses under enforcement: it wants a GPG signature for every file it
opens, and `test -f` is always false on network paths. The signed bundle has no
ISO. Firmware PXE loads a db-signed `ipxe.efi`, which runs the unsigned
`ipxe.efi.cfg` and chains a db-signed GRUB `EFI/BOOT/BOOTX64.EFI` (the net
stage). The net stage carries in its memdisk a db-signed kernel, the installer's
initrd, microcode, `cmdline` and a `grub.cfg`, each with a GPG signature. That
`grub.cfg` enforces signatures, then loads the installer root,
`rootfs_installer.img` (re-squashed with the signed `rootfs.img` and stage-1),
and `config.img` from the server GRUB booted from (`cmddevice`). Neither is
dm-verity protected; GRUB checks the GPG signature over the whole file.

```shell
tools/secureboot/sign.sh <keys dir> <out dir> - <dir>/installer.net
```

Serve `<out dir>/net1/` as the original bundle is, TFTP for `ipxe.efi`,
`ipxe.efi.cfg` and `EFI/BOOT/BOOTX64.EFI`, and HTTP for the rest, including the
`.sig` beside `rootfs_installer.img` and `config.img`.

`config.img` carries the deployment's controller configuration, so whoever
produces the bundle for a deployment signs it with the deployment's GPG key. The
evetest harness generates `config.img` on every run and signs it then, which is
why `EVETEST_NETBOOT_SIGNING_KEYS` must hold a lab key.

The evetest `TestSecureBootNetbootInstall` (`evetest/tests/security`) PXE boots
this bundle on a blank disk under the lab firmware, checks the installer kernel
reports Secure Boot enabled, and then checks the installed device as
`TestSecureBootSignedInstall` does. `TestSecureBootUntrustedNetboot` serves the
bundle unsigned and expects firmware to refuse the PXE boot program.

```shell
EVETEST_EVE_VERSION=<version> EVETEST_NETBOOT_SIGNER=eve-secureboot-signer:<tag> \
    EVETEST_NETBOOT_SIGNING_KEYS=<keys dir> EVETEST_EVE_FIRMWARE_DIR=<firmware dir> \
    make evetest NAME=TestSecureBootNetbootInstall
```

## Upgrades and fallback

Stage-1 picks IMGA or IMGB with `gptprio` and boots either one signed with the
same keys, so a signed image upgrades to the next as an upstream one does. A new
image that does not come up during its trial falls back to the previous signed
image; once it commits, the other partition is `unused` and no fallback remains.
Stage-1 enforces signatures with or without firmware Secure Boot, so it does not
boot an unsigned image from either partition.

## PCRs and the vault

Moving a device from the upstream image to the signed one changes PCR 4, 7, 8,
9 and 13 once. PCR 13 (`measurefs` over the rootfs) differs per signer, because
the signed objects sit inside the squashfs. The operator accepts the new values,
and the controller then releases the backup vault key, as for any base image
update. A controller that checks PCRs against reference values needs them from
the signer, for each signed release.

## Not covered yet

- The installer ISO and arm64.
- A signer needs a GPG key besides the db key. Alternatives that need only the
  db key, such as a db-signed unified kernel image that still allows the
  allow-listed `/config/grub.cfg` overrides, are being explored.
- The installer's GRUB menu (`grub_include.cfg`) is skipped under Secure Boot.
- Signed images without a TPM keep no `/config/grub.cfg` overrides.
- Replacing stage-1 on a fielded device, and reporting its version to the
  controller.
- Bounded retries before falling back to the other partition, and reporting the
  reason a verification failed to the controller.
- Revocation of a signed release (seal policy, `dbx`).
- Hardware beyond a few x86 boards: option ROMs and firmware key enrollment
  vary by vendor.
