# Building secp256k1 for `embit`

`embit` PyPI artifacts do not include prebuilt `libsecp256k1` binaries. On
CPython, `libsecp256k1` is required at runtime; build and install it locally
for your target platform. There is no pure-Python fallback.

If `libsecp256k1` is missing, importing `embit.util.secp256k1` (or any module
that depends on it, such as `embit.ec`) fails fast with
`embit.util.secp256k1.Libsecp256k1NotAvailable` (a subclass of `ImportError`)
whose message describes how to build or install the library (pointing to
`docker/README.md` and `secp256k1/secp256k1-zkp/.libs/`). This is a
build/setup error -- a deployment without `libsecp256k1` is broken and
should never reach an end user.

## Pick your build path

| Platform                              | Recommended path                                                       |
| ------------------------------------- | ---------------------------------------------------------------------- |
| macOS (Intel or Apple Silicon)        | **Native build** -- see below. Fast, no extra dependencies beyond Xcode CLT. |
| Linux x86_64 (development)            | Native build, or the Docker container in [`../docker/`](../docker/) for a self-contained build environment. |
| Linux ARM (Raspberry Pi, embedded)    | **Docker container** -- handles cross-compilation for `armv7l`, `aarch64`. See [`../docker/README.md`](../docker/README.md). |
| Raspberry Pi Zero / Pi 1 (ARMv6)      | **Native build on the device** -- see below. The Docker container's toolchain cannot target ARMv6. |
| Windows (.dll)                        | **Docker container** -- mingw cross-compile, see [`../docker/README.md`](../docker/README.md). |
| Microcontroller (STM32, ESP32, etc.)  | **Built separately in the firmware project's own build environment.** See "Microcontroller targets" below. |

## Clone `embit` recursively

We use the **libsecp256k1** fork --
[**secp256k1-zkp**](https://github.com/ElementsProject/secp256k1-zkp) -- because
Liquid support needs its extra crypto modules (generator, pedersen,
rangeproof, surjectionproof).

Start by cloning `embit` with `--recursive`:

```sh
git clone --recursive https://github.com/diybitcoinhardware/embit.git
```

If you already cloned without `--recursive`, run:

```sh
git submodule update --init --recursive
```

If you see `make: *** No rule to make target 'build/secp256k1.o'`, the
submodule isn't initialized -- run the line above first.

## Native build (Linux, macOS)

This directory (`secp256k1/` in the `embit` root) ships a fully-configured
Makefile that handles `PLATFORM` and `ARCH` detection from `uname` for you.
Every command in this document runs from the `embit` root:

```sh
make -C secp256k1
```

Output lands at `secp256k1/build/libsecp256k1_<platform>_<arch>.{so,dylib}`.

A library built from an older submodule commit is refused at import time, so
rebuild after every submodule bump.

### Build configuration

The Makefile enables only the modules `embit` binds (ECDH, recovery,
extrakeys, schnorrsig, generator, rangeproof, surjectionproof) and uses the
smallest precomputed tables libsecp256k1 offers, so that flash-limited devices
can share the configuration. To change it, run `make -C secp256k1 clean`,
then pass variables to `make -C secp256k1`:

| Variable                    | Default  | Effect                                                                  |
| --------------------------- | -------- | ----------------------------------------------------------------------- |
| `ECMULT_WINDOW_SIZE`        | `4`      | Verification table. Larger is faster and bigger: `15` adds about 1 MB.  |
| `COMB_BLOCKS`, `COMB_TEETH` | `2`, `5` | Signing table of 2 KiB. `11`, `6` gives 22 KiB and `43`, `6` gives 86 KiB. |
| `OPT`                       | `-O2`    | `-Os` gives about half the code size, at some cost in speed.            |
| `EXTRA_CFLAGS`              | empty    | Extra target flags, such as `-march=...`.                               |

### Clean

```sh
make -C secp256k1 clean
```

## Make `embit` find your built library (all platforms)

**This step applies to every build path -- native or Docker, Linux, macOS, or
Windows.** The Makefile writes its output to `secp256k1/build/`, but
`embit`'s ctypes loader searches a different set of paths in this order:

1. `secp256k1/secp256k1-zkp/.libs/libsecp256k1.{so,dylib,dll}` (autotools convention)
2. System loader (`ctypes.util.find_library("libsecp256k1")` then `"secp256k1"`)
3. `src/embit/util/prebuilt/` (compatibility-only path; no binaries shipped)

After building, copy or symlink the artifact into the `.libs/` path so the
loader finds your zkp build first. (The Docker container's `build.sh`
wrapper does this for `amd64` and `windows` builds. For ARM builds and native
`make` you'll need to run the `cp` yourself, on the device the library is
for.) Examples (substitute the actual filename for your platform):

```sh
mkdir -p secp256k1/secp256k1-zkp/.libs

# macOS Apple Silicon
cp secp256k1/build/libsecp256k1_darwin_arm64.dylib \
   secp256k1/secp256k1-zkp/.libs/libsecp256k1.dylib

# Linux x86_64
cp secp256k1/build/libsecp256k1_linux_x86_64.so \
   secp256k1/secp256k1-zkp/.libs/libsecp256k1.so

# Raspberry Pi Zero (built on the device)
cp secp256k1/build/libsecp256k1_linux_armv6l.so \
   secp256k1/secp256k1-zkp/.libs/libsecp256k1.so
```

Alternatively, install the artifact to a standard system library location
(e.g. `/usr/local/lib` on Unix-like systems with `ldconfig`) so the system
loader resolves it. Either approach works.

### ⚠️ macOS / Homebrew compatibility

If you have Homebrew's `libsecp256k1` installed (`brew install secp256k1`),
do the `.libs/` copy step above. Homebrew ships upstream
`bitcoin-core/secp256k1`, which `embit` can load, but which has none of the
ZKP/Liquid modules (generator, pedersen, rangeproof, surjectionproof). If the
loader finds only Homebrew's version, everything Liquid is missing and the
Liquid tests are skipped.

Staging your build at `secp256k1/secp256k1-zkp/.libs/libsecp256k1.dylib`
puts it ahead of the system loader and avoids that.

## Cross-compilation

For ARM (Raspberry Pi, embedded) and Windows targets, use the Docker
container at [`../docker/README.md`](../docker/README.md). It bundles all
required cross-toolchains and exposes a single-command wrapper
(`build.sh armv7l`, `build.sh windows`, etc.). See its
"Reproducibility properties" section for what's pinned.

## Microcontroller targets

Microcontroller targets (STM32, ESP32-S3, ESP32-P4, and similar embedded
MicroPython platforms) are out of scope for both the native `make` flow here
and the Docker container in [`../docker/`](../docker/). They don't fit
either flow because:

- **They use project-specific build systems.** Each firmware project pins
  its own toolchain and build infrastructure (e.g. ARM GCC + per-board
  linker scripts for STM32, ESP-IDF + CMake for ESP32). Neither the
  `secp256k1/Makefile` nor the cross-compile Docker image knows how to
  drive those.
- **They consume `libsecp256k1` differently.** Embedded MicroPython doesn't
  load `libsecp256k1` via `ctypes`; the `secp256k1` native module is
  statically linked into the firmware image, so there is no standalone
  `.so` for `embit` to discover at runtime.

For those targets, `libsecp256k1` is compiled as part of the firmware
project's own build, using whatever toolchain and configuration that project
pins. The resulting binding ships inside the firmware -- not through any
path documented here.

The defines in the Makefile are meant to be shared with those builds. With
them and `-Os`, the library takes about 68 KB of flash on a K210, tables
included; libsecp256k1's default tables alone would take over 1 MB.
