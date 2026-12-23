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
- The root filesystem is checked as it is read (dm-verity), and GRUB measures
  the verity descriptor, which holds the root hash the initrd enforces, into
  PCR 13 (`measurefs`, below).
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
                  --db--> stage-2 GRUB (EFI/BOOT/BOOTX64.EFI in the rootfs)
                           memdisk: grub.cfg, kernel (db-signed), ucode.img,
                                    verity initrd, cmdline, release files
                           /config/grub.cfg overrides
                           --memdisk--> kernel (lockdown, signed modules)
                           --memdisk--> ucode.img + verity initrd
initrd: dm-verity on IMGx, root hash signature checked against db
        --> root=/dev/mapper/eve-root
```

- **db key** (X.509, in the firmware's db): signs stage-1, stage-2 and the
  kernel (Authenticode), and the dm-verity root hash (PKCS#7). Linux loads db
  certificates into its platform keyring, which dm-verity checks the root hash
  signature against. It is the only key a signer manages.
- GRUB has no signature module. Both stages set `check_signatures=enforce`,
  which only tells `rootfs.cfg` that it runs as a Secure Boot stage. Under
  firmware Secure Boot stage-2 also locks the menu editor and command line; the
  boot entry is unrestricted. Without firmware Secure Boot the menu is open, as
  in the unsigned image.

## What the db signature covers

Firmware checks a db signature only on an EFI binary it loads. GRUB reads the
other boot files itself and, with no shim, cannot check them. The signer
therefore puts every file stage-2 boots from in stage-2's memdisk. Firmware's
db check on stage-2 covers the whole image, memdisk included, and GRUB skips
its verifiers for memdisk files.

| File in stage-2's memdisk | Read by |
|---|---|
| `grub.cfg` (the rootfs's `rootfs.cfg`, with `boot_dev` set to the memdisk) | stage-2 |
| `boot/kernel`, db-signed | `linux`; firmware checks the db signature when it loads the kernel |
| `boot/initrd.img` (the verity initrd), `boot/ucode.img` | `initrd` |
| `boot/cmdline`, `etc/eve-release`, `etc/eve-hv-type` | `rootfs.cfg` |

Stage-1 chainloads stage-2 from the rootfs. GRUB's lockdown refuses a file
unless a verifier accepts it, and a device without a TPM has none, so
`pkg/grub/patches-2.12/0017-efi-accept-a-chainloaded-image-without-shim_lock.patch`
adds one. It accepts only a chainloaded EFI image, and only under firmware
Secure Boot, because the chainloader hands the image to firmware, which checks
it against db. Every other file type GRUB opens under lockdown stays refused.

The dm-verity root hash is signed with the db key and checked by the kernel, not
by GRUB.

**What follows for the signer.**

- A signer needs only the db key. Stage-1 embeds no key, so later releases can
  be signed with another key the firmware's db holds.
- The memdisk files sit in the stage-2 image, which grows from about 1 MB to
  about 34 MB. The signed rootfs squashfs omits the initrd and `ucode.img`, and
  keeps `/boot/kernel`, which pillar passes to QEMU as the guest kernel of
  container apps.
- A device's `/config/grub.cfg` is read as data under firmware Secure Boot, and
  only on a device with a TPM; see [GRUB-OVERRIDES.md](GRUB-OVERRIDES.md).
- A network-boot bundle's per-deployment `config.img` is bound to the signed
  boot loader by its hash ([Network boot](#network-boot)).

**With firmware Secure Boot off.** Nothing checks a db signature, and stage-1
chainloads whichever stage-2 the rootfs holds, so a device with stage-1
installed boots an unsigned rootfs too. This adds no protection beyond measured
boot and attestation: whoever can write the ESP can replace stage-1, which
nothing verifies in that state. Stage-2 leaves the menu editor and command line
open.

## Two images from one build

The upstream EVE image is built without secret keys. A signer derives the
signed image from it with `tools/secureboot/sign.sh`.

| | Upstream image | Signed image |
|---|---|---|
| GRUB | unsigned | stage-1 on the ESP, stage-2 in the rootfs, both db-signed |
| Kernel | as built | db-signed copy in stage-2's memdisk, which boots; the as-built file stays in the squashfs |
| initrd, `ucode.img` | as built | in stage-2's memdisk, left out of the squashfs |
| dm-verity root hash | unsigned | signed by the db key; the kernel gets `dm_verity.require_signatures=1` |
| `/config/grub.cfg` | sourced | see [GRUB-OVERRIDES.md](GRUB-OVERRIDES.md) |

Both images boot through the verity initrd (`root=/dev/mapper/eve-root
eve_root=PARTUUID=...`). Jetson images leave the initrd out. The rootfs content
is otherwise the same, including the version string.

On a device with firmware Secure Boot off, the signed image boots as the upstream
one does: stage-2 sources `/config/grub.cfg` and does not require a root hash
signature.

## Signing a release

1. Prepare a keys directory:

   | Path | Content |
   |---|---|
   | `db.key`, `db.crt` | db signing key and certificate, PEM |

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
   must be the release's. It db-signs the kernel, builds stage-2 with the boot
   files and the rootfs `grub.cfg` in its memdisk, repacks the squashfs without
   the initrd and microcode, appends the dm-verity tree and signs its root hash, then builds
   stage-1. It refuses a rootfs whose `grub.cfg` does not read its boot files
   from `boot_dev`, which a release built without this tree's `rootfs.cfg` does
   not. `<out dir>` receives:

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
2. Replace `EFI/BOOT/BOOTX64.EFI` on the ESP with `stage1.efi`. This has to
   follow step 1: stage-1 chainloads the stage-2 of the rootfs it finds, and
   firmware Secure Boot, once on, refuses one without a db signature. EVE does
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

`TestSecureBootRootfsMeasured` takes the same image and checks that PCR 13 equals
the digest of the rootfs's 4 KiB verity descriptor, that the event log holds one
`verity <root_hash> sig_len=<n>` event and no whole-image `squash4` event, and
that both survive a reboot.

`TestSecureBootSignedUpgrade` and `TestSecureBootSignedFallback` take two such
builds signed with the same keys: `EVETEST_EVE_VERSION` names the initial one and
`EVETEST_SIGNED_UPGRADE_VERSION` the one the controller upgrades it to. The first
checks that the installed stage-1 boots the new image from IMGB with verified
boot on and is left unchanged. The second cuts power while the new image is on
trial and checks that stage-1 falls back to the signed image on IMGA, which
reports the new one as failed.

The refused-upgrade tests (`TestSecureBootUnsignedStage2Refused`,
`TestSecureBootVerityBadSignature`, `TestSecureBootVerityUnsigned`,
`TestSecureBootInitrdRejected` and `TestSecureBootKernelWithoutInitrd`) upgrade
to a target that a Secure Boot device must refuse, and check that it falls back
to the initial image. They take the same two signed builds.
`tools/secureboot/mk-refused-targets.sh` lays out one dist root per target from
build B, and `run-refused-tests.sh` runs the five tests against them.

The rootfs corruption tests take the single signed build.
`TestSecureBootRootfsRootHashCorrupted`, `TestSecureBootRootfsDataCorrupted` and
`TestSecureBootRootfsDescriptorBlanked` change the root hash, a data block and
the descriptor magic, and check the console message of the failed boot, with
Secure Boot on or off. `TestSecureBootRootfsMeasuredNoTPM` boots a device
without a TPM through dm-verity, and `TestSecureBootRootfsBigDigest` checks
that a squashfs larger than 2 GiB is measured as one whole-image digest.
`TestSecureBootDirectKernelBoot` and `TestSecureBootOffDirectKernelBoot` write a
bare kernel and a `Boot####` entry to the ESP. Firmware refuses it under Secure
Boot; with Secure Boot off it runs without dm-verity and the local TPM seal no
longer opens the vault.

## Network boot

The unsigned net installer loads `installer.iso` over HTTP and mounts it, but
`test -f` is always false on network paths, and nothing authenticates a file
fetched over HTTP. The signed bundle has no ISO. Firmware PXE loads a db-signed
`ipxe.efi`, which runs the unsigned `ipxe.efi.cfg` and chains a db-signed GRUB
`EFI/BOOT/BOOTX64.EFI` (the net stage). The net stage carries in its memdisk a
db-signed kernel, the installer's initrd, microcode, `cmdline` and a
`grub.cfg`. That `grub.cfg` loads the installer root, `rootfs_installer.img`
(re-squashed with the signed `rootfs.img` and stage-1), and `config.img` from
the server GRUB booted from (`cmddevice`). GRUB cannot check either, so the
kernel command line in the signed `grub.cfg` carries their sha256 as
`verifysha256=<file>:<sha256>`, and the initrd compares them before it mounts
anything and crashes the boot on a mismatch. Neither file is dm-verity
protected; the hash covers the whole file. `sign.sh` refuses a bundle whose
initrd does not check hashes, so the bundle must be built with this tree.

```shell
tools/secureboot/sign.sh <keys dir> <out dir> - <dir>/installer.net
```

Serve `<out dir>/net1/` as the original bundle is, TFTP for `ipxe.efi`,
`ipxe.efi.cfg` and `EFI/BOOT/BOOTX64.EFI`, and HTTP for the rest.

`config.img` carries the deployment's controller configuration, and the net
stage holds its hash, so a signer produces the bundle for each deployment from
that deployment's `config.img`. The evetest harness generates `config.img` on
every run and signs the bundle then, which is why `EVETEST_NETBOOT_SIGNING_KEYS`
must hold a lab key.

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
With firmware Secure Boot on, firmware refuses an unsigned image's stage-2, so
stage-1 boots only signed images from either partition.

## PCRs and the vault

Moving a device from the upstream image to the signed one changes PCR 4, 7, 8,
9 and 13 once. PCR 4 covers stage-2's image, and with it the kernel,
microcode and initrd in its memdisk. PCR 9 holds the hash of that image, which
stage-1 reads before it chainloads it, and the kernel's own events for its
command line and initrd; GRUB does not measure the memdisk files separately.
PCR 13 (the verity descriptor of the rootfs) differs per signer, because the
signed objects sit inside the squashfs. The operator accepts the new values,
and the controller then releases the backup vault key, as for any base image
update. A controller that checks PCRs against reference values needs them from
the signer, for each signed release.

## Measuring the rootfs into PCR 13

`measurefs $root --pcr 13` in `rootfs.cfg` extends PCR 13 with the 4 KiB verity
descriptor block that follows the squashfs, not with a hash of the squashfs.
The block is the text `verity-append` writes (`EVE-VERITY-1`, `root_hash`,
`salt`, `hash_offset`, `data_blocks`, `sig_len`, `end`) followed by zeros, so
its bytes are a function of the squashfs and of `sig_len`. The initrd opens
`/dev/mapper/eve-root` with that root hash and panics on a block that fails
verification, so a different rootfs gives a different root hash, and with it a
different PCR 13.

- The TPM event log carries one event for it, described as
  `verity <root_hash> sig_len=<n>`, so a verifier reads the root hash from the
  log.
- A modified data block does not move PCR 13: the boot panics on the first read
  of that block and the data is never used. A consistently rewritten squashfs,
  tree and descriptor does move PCR 13.
- The signature in the second block is not measured. It is checked by the
  kernel when GRUB sets `dm_verity.require_signatures=1`.
- A root without a descriptor, or with `measurefs --whole`, is measured as a
  SHA-256 of the whole squashfs.
- No TPM: nothing is measured.

## Not covered yet

- The installer ISO and arm64.
- The installer's GRUB menu (`grub_include.cfg`) is skipped under Secure Boot.
- Signed images without a TPM keep no `/config/grub.cfg` overrides.
- Replacing stage-1 on a fielded device, and reporting its version to the
  controller.
- Bounded retries before falling back to the other partition, and reporting the
  reason a verification failed to the controller.
- Revocation of a signed release (seal policy, `dbx`).
- Hardware beyond a few x86 boards: option ROMs and firmware key enrollment
  vary by vendor.
