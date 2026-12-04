# How to use EVE-OS on a NVIDIA Jetson platform

NVIDIA Jetpack is the NVIDIA's software stack for Jetson modules and
developer kits. EVE supports two versions of the Jetpack: 6.2.2 and 7.1. These
versions cover different devices from different Jetson platforms, as shown by
the Tables __1__ and __2__.

> __Deprecated:__ Jetpack 5.1.3 (`PLATFORM=nvidia-jp5`) is deprecated. The
> Jetson Xavier platform, the main target of this Jetpack version, is EOL (End
> of Life), and all Jetson Orin devices are covered by Jetpack 6.2.2
> (`PLATFORM=nvidia-jp6`). The 17.10 build is the last one that ships
> `nvidia-jp5` images; later builds, including the ones from stable branches,
> don't build, test or publish them anymore. The `nvidia-jp5` code (kernel,
> packages and build support) is still present in the source tree, so local
> builds remain possible, but they are not tested and receive no support.

|            | Jetson AGX Orin | Jetson AGX Orin Industrial | Jetson Orin NX / Orin Nano | Jetson AGX Xavier | Jetson AGX Xavier Industrial | Jetson Xavier NX |
|------------|-----------------|----------------------------|----------------------------|-------------------|------------------------------|------------------|
| Jetpack 6.2.2 |:heavy_check_mark:|:heavy_check_mark:|:heavy_check_mark:| | | |
| Jetpack 5.1.3 (deprecated) |:heavy_check_mark:|:heavy_check_mark:|:heavy_check_mark:|:heavy_check_mark:|:heavy_check_mark:|:heavy_check_mark:|

Table __1__: Jetpack support. _Source: [Jetson Linux Archive](https://developer.nvidia.com/embedded/jetson-linux-archive)._

|            | Jetson T5000 | Jetson T4000 | Jetson AGX Orin | Jetson Orin NX | Jetson Orin Nano |
|------------|--------------|--------------|-----------------|----------------|------------------|
| Jetpack 7.1 |:heavy_check_mark:|:heavy_check_mark:| | | |

Table __2__: Jetpack 7.1 support. _Source: [Jetson Linux Archive](https://developer.nvidia.com/embedded/jetson-linux-archive)._

For each Jetpack version supported, EVE provides all default libraries and
related files present in a regular installation of Jetpack under
_/opt/vendor/nvidia_ in the host system. These libraries are available for
Edge Apps through a CDI (Container Device Interface) mechanism. For more
information on how to setup containers to make use of it see [Hardware
Model](./HARDWARE-MODEL.md) documentation.

It's important to point out that EVE uses its own kernel derived from the
original kernel of the Jetpack Linux distro. All kernel versions used by
EVE are available at the
[eve-kernel](https://github.com/lf-edge/eve-kernel) project.

Even though a device is based on any of the supported Jetson platforms, it
doesn't mean it will work with EVE out of the box. Usually, edge devices
based on these platforms are equipped with additional hardware that might
require kernel support. If you are looking for support for a device not listed
in this page, please, raise an issue on EVE's Git Hub project.

## How to use on a Jetson Orin platform

Currently EVE supports the following devices based on the NVIDIA's Jetson Orin platform:

1. Aetina AIE-PX22 (Jetson Orin AGX)
1. Aetina AIE-KN32 (Jetson Orin NX)
1. Jetson Orin Nano developer kit

See [NVIDIA-ORIN.md](./NVIDIA-ORIN.md) for instructions on how to build and deploy EVE on these devices.

## How to use on a Jetson Xavier NX platform (deprecated)

The Jetson Xavier NX platform is EOL and its support (`PLATFORM=nvidia-jp5`)
is deprecated, see the notice at the top of this document. The following
devices based on the NVIDIA's Jetson Xavier NX platform were supported up to
the EVE 17.10 build:

1. Lenovo ThinkEdge SE70
1. Siemens SIMATIC IPC520A
1. Jetson Xavier NX developer kit

See [NVIDIA-NX.md](./NVIDIA-NX.md) for instructions on how to build and deploy EVE on these devices.

## How to use on a Jetson Thor device

EVE supports Nvidia Jetpack 7.1 on the [Jetson Thor device](https://www.nvidia.com/en-us/autonomous-machines/embedded-systems/jetson-thor/). The installation process is pretty standard:

1. Build an installation raw image `make ZARCH=arm64 HV=<kvm or k> PLATFORM=nvidia-jp7 installer-raw`
1. Flash the `dist/arm64/current/installer.raw` install EVE image onto an USB Stick [following these instructions](../README.md#3-flash-the-image-to-the-device)
1. Insert the USB Stick and power on the device

The installation process will start and it will install EVE on the NVMe.

If the installation succeed, the device will be powered off. Remove the USB Stick and power on the device again.

## Unsupported devices

### Jetson Nano

The Jetson Nano is EOL (End of Life) and it's no longer supported by EVE.
NVIDIA's kernel for the Jetson Nano is based on an old Linux kernel version 4.x,
which was never ported to EVE, so the support was always limited. The board
assets that used to be provided under the `boards/` directory were removed.

## References

1. [Jetson Software](https://developer.nvidia.com/embedded/develop/software)
1. [Jetson Linux Archive](https://developer.nvidia.com/embedded/jetson-linux-archive)
