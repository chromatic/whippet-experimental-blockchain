# Vendored: mldsa-native

- Upstream: https://github.com/pq-code-package/mldsa-native
- Tag: v2.1.0
- Commit: c9999d77599a9f0f0281ad745ad59a83f177b22c (tagged 2026-11-26)
- Vendored: 2026-12-08
- Licence: each source file says `Apache-2.0 OR ISC OR MIT`. We use it under the MIT terms. The upstream LICENSE file is kept here unchanged.
- Tree hash: `1c909331e72c19f5068782143ed5d7ed21458a51e5ca9d77694518f8ad89f6a8` (SHA256 of the sorted `sha256sum` list of every file here except this one: `find . -type f ! -name VENDORED.md | LC_ALL=C sort | xargs sha256sum | sha256sum`)

## What is here

The `mldsa/` directory of the upstream tree at the commit above, copied as is, with two omissions:

- `src/native/` and `src/fips202/native/` (the assembly backends), and `mldsa_native_asm.S`. We build the portable C backend only.
- `mldsa/README.md`.

`mldsa_native_config.h` is the upstream default. It selects ML-DSA-44 (`MLD_CONFIG_PARAMETER_SET 44`). It asks the embedding code for `int randombytes(uint8_t *out, size_t outlen)`, which `src/pqcrypto.cpp` provides.

## Updating

Do not track upstream. To move to a new release, replace the files, recompute the hash, update this page, and rerun `--run_test=pqcrypto_tests`.
