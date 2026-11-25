# Baseimage update

The API and EVE code supports updating the base image (the EVE rootfs including the kernel and the EVE agents/microservices) using dual partitions and priority boot support in grub. This is robust against getting a power failure during the write to the flash, and hung boot, as well as bugs in the EVE code or the kernel resulting in crashing or hung agents or e.g., a busted kernel Ethernet device driver which can no longer communicate.

The EVE code current makes sure the device remains functional (can connect to the controller and no agent crashes or hangs) for 10 minutes running the new version, and then the system commits to that new version. Plan is to add a handshake with the controller so that the user can run their own application tests before committing to the new version.

The timer behavior can be controlled by some variables specified in [configuration properties](CONFIG-PROPERTIES.md)

## Image formats

The controller points EVE at the image to install through a datastore. A container registry datastore delivers the image as an OCI image. Any other datastore, such as HTTPS or S3, delivers one file, and that file can be either of:

* The root filesystem image itself (`rootfs.img`).
* An [OCI image-layout](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-layout.md) directory packed into one tar archive. EVE loads the image the archive holds, as if it had been pulled from a registry. This is the way to deliver an image that carries more than one artifact from a datastore that can only serve single files.

EVE tells the two apart by the content of the file once it is downloaded and its sha256 verified. The file name and the API do not matter.

Rules for the archive:

* It must be an uncompressed tar. The OCI specification names tar as a possible transport for an image layout but defines neither an archive format nor a compressed form of it, and EVE reads the plain tar only. The layers inside the archive may be compressed.
* It must hold exactly one image for the architecture of the device. Images for other architectures are ignored.
* Such an archive can be produced with `docker buildx build --output type=oci,dest=image.tar`.

EVE does not check the format of the file before it writes the root filesystem to the unused partition, so a wrong file shows up as a failed update. The device stays on the version it is running. The error is reported in swErr:

| File | Error |
| ---- | ----- |
| Compressed archive (for example `.tar.gz`), or any other file that is neither a root filesystem nor an OCI archive | `checkInstalledVersion: image name not match. config <version>, image ver`, with nothing after `image ver`: the file was written to the partition and no version could be read back from it |
| Root filesystem larger than the partition | `rootfs does not fit: rootfs <n> bytes exceeds partition <label> size <n> bytes` |
| OCI archive that is damaged, or that holds no image or more than one for the device | an error that contains `reading OCI archive` |

A version of EVE that predates the support for OCI archives handles an archive like any other unknown file.

## API

The API for the baseimage update consists of specifying the image(s) to download and one to run using [BaseOSConfig](https://github.com/lf-edge/eve-api/tree/main/proto/config/baseosconfig.proto). If activate is set to false the image is downloaded and verified, and if/when activate it set to true the image is also applied by writing to the unused partition, rebooting, and testing the new image for 10 minutes.

The status of the current image (its version) and any in-transit download and update is reported to the controller using [ZInfoDevSW](https://github.com/lf-edge/eve-api/tree/main/proto/info/info.proto). Some of the information in ZInfoDevSW is for debugging purposes such as the name of the partition label. The normal user-visible information showing the progression of the download and update is captured in these fields:

* userStatus, which is an enum with high-level values such as "Updating"
* subStatus, which is an enum with more details, such as "update-testing"
* subStatusProgress, which is an integer containing time left (in the testing subStatus) or percentage done (in the downloading subStatus)
* subStatusStr, which is a string in English formatted using subStatus plus subStatusProgress. For other locales the controller/UI would construct the output using subStatus plus subStatusProgress.
* swErr is set when userStatus is "Failed" and is of type ErrorInfo with any error which occurred during the update.

If testing of the new version fails, EVE will automatically fall back to the old version and report the failure. In addition, if the controller continues to tell the device to run the failed version, the device will refuse to try it since it remembers that it tried and failed. That is reported as a "Failed" userStatus for the new/failed version.

## Implementation

The baseimage update lifecycle is driven by [baseosmgr](../pkg/pillar/cmd/baseosmgr), with [zedagent](../pkg/pillar/cmd/zedagent) driving the 10 minute timer for testing.
