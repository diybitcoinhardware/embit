# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add PSBT version 2 (BIP 370) support to `PSBT` and `PSBTView`: parsing,
  validation and serialization of the v2 global, input and output fields,
  unsigned transaction reconstruction, and `PSBT_GLOBAL_TX_MODIFIABLE`
  updates on signing.
- Add a pinned Docker build environment under `docker/` that builds
  `libsecp256k1` for Linux (x86_64, armv7l, aarch64) and Windows.

### Changed

- `PSBTView.locktime` now has the same meaning as `PSBT.locktime` (the raw
  fallback field for PSBTv2); the derived transaction locktime is
  `PSBTView.determine_locktime()`.
- `PSBTView.view()` walks every input and output map once and rejects a PSBT
  with trailing data or fewer maps than the global counts declare.
- `compact.read_from` rejects non-canonical and truncated compact-size
  encodings, as Bitcoin Core does.
- `PSBTView` hashes prevouts, sequences and outputs in a single pass and
  caches the per-input utxo data used by taproot sighashes.
- `PSBTView.sign_input()` and `sign_with()` write only the signatures they
  make to the signature stream. Signatures the input already has are kept by
  `write_to()` as before, but are no longer repeated in the stream.
- Validate the BIP32 seed length in `HDKey.from_seed()`, accepting 16 to 64 bytes
  and raising `HDError` for other lengths.
- Update the `secp256k1-zkp` submodule from a July 2021 commit to `a2c9ab39`
  (2026-11-20) and adapt the ctypes bindings to its API. A library built from
  the previous pin is refused at import time and must be rebuilt. A current
  system `libsecp256k1` now works for everything but Liquid.
- `secp256k1/Makefile` builds only the modules `embit` binds, with the
  smallest precomputed tables. `ECMULT_WINDOW_SIZE`, `COMB_BLOCKS`,
  `COMB_TEETH`, `OPT` and `EXTRA_CFLAGS` can be set on the `make` command line.
- `PrivateKey.schnorr_sign()` signs with an all-zero BIP-340 auxiliary value
  on every backend. Taproot signatures differ from the ones earlier versions
  made for the same key and message; they remain valid and deterministic.

### Removed

- Remove the pure-Python secp256k1 fallback (`embit.util.py_secp256k1` and
  `embit.util.key`). On CPython `libsecp256k1` is required: importing
  `embit.util.secp256k1` (or any module that depends on it) raises
  `embit.util.secp256k1.Libsecp256k1NotAvailable` when it cannot be loaded.
  Modules that do not use it, such as `embit.bip39` and `embit.bech32`, import
  without the library.
- `embit.misc` no longer provides `secp256k1` on CPython; use
  `from embit.util import secp256k1`.
- Remove `musig_pubkey_combine` from the ctypes bindings; current
  `secp256k1-zkp` no longer has that API.

### Fixed

- `InputScope.update()` clears the verified state when it merges prevout or
  UTXO data, keeps a compressed UTXO together with its transaction hash and
  output index, and discards stale caches when the prevout or full previous
  transaction changes, so `verify()` cannot pass on a merged foreign output.
- Update PSBTv2 transaction modification flags when signing directly with a
  Taproot key, for both key and script paths in `PSBT` and `PSBTView`.
- Preserve the signed transaction locktime when adding PSBTv2 inputs, including
  when existing inputs contain Taproot signatures or final scripts.
- Reject conflicting witness and non-witness UTXOs during verification, in
  both full and compressed parsing, so verified fee calculations cannot use
  an unauthenticated amount or script.
- Check that an input's `redeem_script` and `witness_script` are the scripts
  its scriptPubKey commits to, in `InputScope.verify()` and before `PSBT` and
  `PSBTView` compute a signature hash, and raise `PSBTError` otherwise. A
  signature could be made over a script unrelated to the output the input
  declares. The check is also available on its own as
  `InputScope.verify_scripts()`.
- Validate PSBTv2 count fields canonically and raise `PSBTError` instead of
  `RuntimeError`/`ValueError` on malformed values in both parse paths.
- `PSBTView` matched PSBTv2 prevout and output fields by key prefix, so a
  keyed or duplicated field could feed a wrong value into the sighash.
- Every malformed PSBT now raises `PSBTError` from both `PSBT` and
  `PSBTView`, including truncated input, corrupted nested transactions,
  keys and scripts, and out-of-range values on serialization.
- `PSBT_IN_NON_WITNESS_UTXO` is held to its declared length.
- `PSET` signed PSETv2 with the fallback locktime instead of the BIP-370
  derived one, and rewrote a zero input sequence to `0xffffffff`.
- `PSBT` and `PSBTView` now write the PSBTv2 global map in the same order and
  both store `PSBT_IN_TAP_KEY_SIG` for taproot key-path signatures.
- `InputScope`/`OutputScope` accept PSBTv2 fields through the `unknown`
  constructor argument with `version=2`.
- `PSBT`, `InputScope` and `OutputScope` copy the dict passed as `unknown`.
  They used to take the known keys out of it, so a second object made from the
  same dict lost those fields.
- Signing an input without a utxo raises `PSBTError` instead of
  `AttributeError`.
- Taproot sighashes with `ANYONECANPAY` hashed the whole serialized input
  instead of the outpoint, and `SIGHASH_SINGLE` hashed the output instead of
  its SHA256, in both `Transaction` and `PSBTView` (#65).
- `PSBT.parse` rejected a PSBTv0 whose unsigned transaction has no inputs,
  taking the zero input count for a segwit marker (#117).
- `PSET` v2 outputs without an asset or asset commitment are rejected at parse
  time instead of failing with `TypeError` when hashed.
- `PSBT_IN_TAP_BIP32_DERIVATION` and `PSBT_OUT_TAP_BIP32_DERIVATION` check
  the declared leaf hash count against the value length before building the
  list, so a crafted count cannot exhaust memory.
- Legacy `SIGHASH_SINGLE` sighashes blanked the preceding outputs with a
  `0xffffffff` value instead of Bitcoin Core's `-1`, in `Transaction`, `PSBT`
  and `PSBTView`, so such signatures on any input past the first were invalid.
- Compressed PSBTv2 parsing raises `PSBTError` when `PSBT_IN_OUTPUT_INDEX`
  cannot be found before `PSBT_IN_NON_WITNESS_UTXO`, instead of silently
  buffering the whole previous transaction.
- `PSBT_IN_OUTPUT_INDEX` past the end of `PSBT_IN_NON_WITNESS_UTXO` raises
  `PSBTError` at parse time without compression too, instead of `IndexError`
  when signing.
- Duplicate keys in input and output maps are rejected in every compression
  mode, including PSET rangeproof keys.
- PSBTv2 input and output maps are validated as soon as each is parsed, so a
  huge declared count fails on the first invalid map.
- `PSBTView` validates `PSBT_GLOBAL_XPUB` like `PSBT`, and BIP32 derivation
  values must hold a full 4-byte fingerprint.
- `PSETView` matched rangeproof and surjection proof keys by prefix, so a
  longer unknown key was hashed as a proof under `SIGHASH_RANGEPROOF`.
- `PSBTView.sign_with()` with a descriptor holding several private keys
  repeated an input's existing signatures in the signature stream, so
  `write_to()` failed with a duplicated key.
- `tr()` accepted tapscript leaves that are not valid miniscript, such as
  `and_v(pk(A),1)`. A leaf is now type-checked and must be of type `B`, as a
  `wsh()` script is.
- Reject incorrect or malformed descriptor checksum suffixes in
  `Descriptor.from_string()` while continuing to accept descriptors without a checksum.
- Require both dissatisfiable and unit properties for the left child of
  miniscript `andor` and `and_n` fragments.
- The ctypes bindings declare the arguments of `libsecp256k1` functions as
  the library does. On 32-bit ARM the Liquid range proof functions aborted
  the interpreter, `ecdsa_recoverable_signature_serialize_compact` wrote the
  recovery id past a one-byte buffer, and `ecdh` and
  `ecdsa_signature_normalize` passed the context as a C `int`.
- The ctypes `rangeproof_rewind` returned the same buffer for the value
  blinding factor on every call, so each call overwrote the result of the
  previous one.
- `tr()` accepted leaves that Bitcoin Core rejects as not sane: a leaf that a
  witness without a signature satisfies, such as `older(10)`, and a leaf that
  repeats a key. These, and leaves that are not valid miniscript, used to load
  and now raise `DescriptorError`. `TapLeaf` also refuses a miniscript parsed
  without `taproot=True`.
- `Descriptor` refuses a miniscript parsed with `taproot=True`, and a tree
  that mixes tapscript and P2WSH nodes is rejected. Built in code, these gave
  `wsh()` and `sh()` addresses that can't be spent.
- `wsh()`, `sh(wsh())` and `tr()` accepted miniscript that Bitcoin Core
  rejects as not sane or not satisfiable (BIP 379, #144). These used to load
  and now raise `DescriptorError`:
  - malleable scripts, such as `and_b(pk(A),s:or_d(ndv:older(1),1))`
  - scripts a witness without a signature satisfies, such as `u:1`,
    `older(10)` or `ripemd160(H)`
  - scripts that mix height and time locks of the same kind under an "and",
    such as `and_v(v:after(1),and_v(v:after(500000000),pk(A)))`
  - scripts nothing satisfies, such as `jjdv:0`, `u:0` or `and_v(v:0,...)`
  - in `wsh()`, scripts over 3600 bytes, or with a satisfaction over 201 ops
    or 100 witness items
  - in `tr()`, leaves over 329482 bytes, or with a satisfaction that goes
    over 1000 stack items
  - in `wsh()`, scripts that repeat a key, such as `and_v(v:pk(A),pk(A))`.
    As in Core, a whole-script `multi(1,A,A)` is still accepted.
  The checks are `Miniscript.verify_sane()` and, only when parsing,
  `Miniscript.verify_distinct_keys()`. Bitcoin Core refuses miniscript in
  bare `sh()`; embit still accepts it but now runs the same checks, with
  the 520 byte P2SH script limit in place of the 3600 byte one, so
  `sh(older(10))` or a `sh(multi())` over 15 keys raise `DescriptorError`.
  Miniscript now computes all of Core's type properties (`e`, `f`,
  `m`, `x` and the `g`, `h`, `i`, `j`, `k` timelock ones), and `multi_a` is
  no longer `n`, so `j:multi_a(...)` is rejected.

## [0.8.2] - 2026-08-08

### Changed

- Align PSBT version parsing and serialization with BIP 174 and BIP 370 across
  `PSBT` and `PSBTView`.

## [0.8.1] - 2026-06-01

### Added

- Add support for Taproot key spend signature in PSBT - `PSBT_IN_TAP_KEY_SIG`.
- Add miniscript boolean literal support for `0` and `1`.
- Add GitHub Actions CI for Python 3.10, 3.11, 3.12, and 3.13.
- Add release hardening workflows for package verification, dependency review,
  CodeQL scanning, release SBOM generation, and PyPI Trusted Publisher
  publishing.
- Add package inspection and artifact verification tools.
- Add `SECURITY.md`, `RELEASING.md`, `CODEOWNERS`, and package content policy
  documentation.
- Add hashed development constraints, `poetry.lock`, Ruff configuration, and
  updated development tooling.

### Changed

- Declare CPython support as Python 3.10+ in package metadata.
- Update secp256k1 ctypes backend discovery to prefer repo-local build outputs,
  then system `libsecp256k1`, then system `secp256k1`, then the legacy in-tree
  `src/embit/util/prebuilt` path.
- Use pure-Python fallbacks for optional secp256k1 modules when the loaded
  ctypes library does not expose the required symbols.
- Make BIP39 mnemonic validation stricter by rejecting leading spaces, trailing
  spaces, double spaces, newline-separated words, phrases shorter than 12 words,
  and phrases longer than 24 words.
- Enforce BIP39 entropy length of 16 to 32 bytes, in multiples of 4.
- Change several invalid input paths from `assert` checks to explicit
  `ValueError` or `embit`-specific exceptions.
- Use deterministic insertion order when collecting PSBT signing derivations and
  derived keypairs, making signing output reproducible.
- Update README and docs to describe pure Python artifacts, optional ctypes
  backend lookup, package inspection, security reporting, and release process.

### Fixed

- Fix descriptor parser offset handling for `tr(...)`, `sh(wsh(...))`,
  `wsh(...)`, `sh(wpkh(...))`, `wpkh(...)`, `pkh(...)`, and `sh(...)`.
- Fix descriptor and miniscript branch counting.
- Fix miniscript `t:` wrapper validation so it only accepts `V` fragments.
- Fix MicroPython test source path precedence so local sources are preferred.
- Fix the MicroPython-style unittest shim so `assertRaises(...) as exc` stores
  the caught exception.
- Fix CPython import discrimination so the repo-local `secp256k1/` build
  directory is not accidentally treated as an empty module.

### Removed

- Remove bundled native `libsecp256k1` binaries from package artifacts.
- Remove native libraries, `.pth` files, startup hook files, nested
  distributions, and unexpected metadata payloads from allowed package contents.

### Security

- Harden release artifacts to verify that no native binaries, install-time
  hooks, `.pth` files, nested distributions, or unexpected metadata payloads are
  shipped.
- Add dependency review gating for newly added dependencies.
- Add CodeQL scanning for Python and GitHub Actions workflows.
- Add release checksums, SBOM generation, and build provenance attestations.

### Compatibility

- CPython users now need Python 3.10 or newer.
- Users who need the ctypes backend must provide a compatible system
  `libsecp256k1`; otherwise `embit` falls back to pure Python where possible.
- Liquid and ZKP operations still require a secp256k1 library exposing the
  required ZKP symbols.
- Applications that accepted BIP39 phrases with extra whitespace or newline
  separators should normalize input before passing it to `embit`.
- Some invalid inputs now raise `ValueError` or `embit`-specific errors instead
  of `AssertionError`.
