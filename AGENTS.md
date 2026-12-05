# ChameleonUltra (Phreakbyte fork)

Phreakbyte is a UF2-bootloader fork of RfidResearchGroup/ChameleonUltra: nRF52840 firmware plus a Python CLI. GPLv3.

## Layout

- `firmware/` — nRF52840 firmware (C, Nordic SDK, GCC ARM). See `firmware/AGENTS.md`.
- `software/` — Python CLI (`script/`), native C helpers (`src/`), web console (`Web/`). See `software/AGENTS.md`.
- `hardware/` — schematics/PCBs. `docs/` — fork docs. `resource/` — DFU keys, drivers, tools.

## Build & release

- Every push to `main` (touching `firmware/**`) triggers `.github/workflows/build-dfu.yaml`: builds 5 firmware variants (ultra/lite × recovery/standalone, plus a new ultra FIDO2-only variant) and publishes a `nightly` GitHub release. Tag pushes `v*` publish versioned releases.
- Device version comes from `git describe` against `v*.*` tags (`firmware/Makefile.defs`); `hw version` reports tag + commits + short hash. Do not rewrite history / expect version bumps without tags.
- **Full native arm64 release build works on this host** (no Docker/qemu): `build.sh` produces signed DFU zips + UF2 locally. Device types `ultra|lite` (`build.sh:16-21`). See "Native arm64 release build" below.
- `firmware/tools/dfu_pkg_check.py` verifies DFU packages (init hash byte order, ECDSA signature, signing key vs the bootloader key); `--legacy` writes a pre-SDK-15 variant.
- `firmware/build.sh` runs that verifier on every package it builds; a failing check aborts the build, so no bad package can reach a release.

### Native arm64 release build (this host)

Working release command (do not publish; version/tag is separate):

```
cd /home/user/chameleonultra/ChameleonUltra/firmware
PATH=/tmp/opencode/bin:$PATH MAKEFLAGS=-j5 CURRENT_DEVICE_TYPE=ultra ./build.sh
```

- Pipeline: bootloader → application → softdevice copy + app-range guard → three signed DFU zips → `tools/dfu_pkg_check.py --check` → settings → mergehex → UF2 → binaries zip. `build.sh:31` deletes `objects/`; it calls bare `make -j`, so `MAKEFLAGS=-j5` keeps load sane.
- SDK is vendored at `firmware/nrf52_sdk` (nRF5 17.1.0); `Makefile.defs:17` hardcodes `SDK_ROOT := ../nrf52_sdk`, so `NRF52_SDK_ROOT` is irrelevant. Softdevice s140 7.2.0, sd id `0x0100`. Version from `git describe` (`Makefile.defs:34-46`); currently `v2.15.9-dirty` (unrelated `software/Web` edits).
- All three DFU zips passed `--check` (KEY/HASH MATCH, ECDSA, SIZES; `manifest.json` + signed `.dat`). UF2: `ultra-application.uf2` (1901 blocks), `ultra-fullimage.uf2` (2693 blocks). Signing key `resource/dfu_key/chameleon.pem`.
- Only blocker: CI's `nrfutil install nrf5sdk-tools` plugin has no aarch64 index (404, x86_64 only). Workaround `/tmp/opencode/bin/nrfutil` (patched pc-nrfutil 6.1.7 at `/tmp/opencode/nrfutil-src`) accepts the `nrf5sdk-tools` prefix + `--bootloader`, `--bootloader-version`, `--softdevice`, `--sd-id`, passes bl_version/sd_id/bootloader/softdevice into `Package`, and sets `app_boot_validation_type='VALIDATE_GENERATED_CRC'` for prefixed settings v2. Bare `pkg generate` / `settings generate` still work. Backup `/tmp/opencode/bin/nrfutil.bak`.
- `mergehex` is x86-only upstream; `/tmp/opencode/bin/mergehex` (intelhex) works natively and matches CI. `uf2conv.py` is pure Python. Compile + UF2 also work standalone with native GCC 13.2.1 (`make -j5`); no GCC 15 needed.
- Caveats: native GCC 13 leaves 476 B bootloader headroom (44,004/44,480 B); artifacts are not byte-identical to CI's GCC 15.2.Rel1 x86 build. `lite`, standalone, FIDO2 CI variants NOT tested. Empty `firmware/deps/{lwip,tinyusb}` only matter for `STANDALONE_USB_NET=1`. If GCC 13 trips `-Werror`/size, use native aarch64 `arm-gnu-toolchain-15.2.rel1-aarch64-arm-none-eabi.tar.xz` via `GNU_INSTALL_ROOT`. No micro-ecc fix (links cc310 + oberon); no `PASS_LINKER_INPUT_VIA_FILE=0` needed here.

## Quick commands

```
# firmware (full release build works natively here; PATH/MAKEFLAGS per "Native arm64 release build")
cd firmware && PATH=/tmp/opencode/bin:$PATH MAKEFLAGS=-j5 CURRENT_DEVICE_TYPE=ultra ./build.sh
cd firmware/application && make -j
cd firmware/bootloader && make -j

# software
cd software && uv sync                        # dev deps for lint/tests
cd software && uv tool install --editable .   # installs the `chameleonultra` CLI

# tests
cd software/script && uv run --project .. python -m unittest discover -s tests
make -C firmware/application/src/tests test
make -C firmware/application/src/standalone_modes/tests test
make -C firmware/application/src/rfid/nfctag/lf/tests test
```

## Build & commit (user notes)

- Use `make -j5` for local testing (not -j or other counts).
- Every push to `main` (touching `firmware/**`) triggers the nightly DFU build CI.
  Do not push until work is fully done and verified locally.
- DFU/UF2 artifacts build natively on this host (see "Native arm64 release build"); CI still publishes nightly/versioned releases. Do not publish locally.

## Conventions

- Indent: 4 spaces for C/Python (root `.editorconfig`: `*.{c,h,py}`).
- Standalone modes are off by default; opt in via env vars or `firmware/standalone_modes.mk` (gitignored).
- `software/script/bin/` holds built native helpers; regenerate with CMake (see `software/AGENTS.md`).
- Command reference is generated: `cd software/script && python3 gen_command_md.py > ../../docs/command.md`.

## Don't

- Don't assume the stock `nrfutil nrf5sdk-tools` plugin works on arm64; use the patched `/tmp/opencode/bin/nrfutil`.
- Don't commit `standalone_modes.mk` or build artifacts under `firmware/objects/`, `software/src/out/`.