# VaultCore

The encryption code of an offline iPhone photo and video vault. Swift, Apple frameworks only
(CryptoKit, CommonCrypto, Security, LocalAuthentication, Foundation). No dependencies, no
networking. Nothing here has been audited.

## Files
- `EncryptedFile.swift`: chunked AES-256-GCM file format, streaming writer, random-access reader.
- `KeySlot.swift`: master key wrapped under Face ID key, passphrase, recovery key or other secret.
- `KeyHierarchy.swift`: keys derived from the master key and from the recovery key.
- `RecoveryKey.swift`, `Base32.swift`: the recovery key and how it is written down.
- `Archive.swift`: export archive with its own key and a hash per entry.
- `EncryptedIndex.swift`: the metadata index as one encrypted file.
- `SecureEnclaveKeys.swift`: the Face ID bound Secure Enclave key.
- `PBKDF2.swift`, `Primitives.swift`, `Bytes.swift`, `IO.swift`: building blocks.

Byte layouts: [FORMAT.md](FORMAT.md).

## Tests
`swift test`. Covers published vectors (AES-GCM, HKDF, PBKDF2, SHA-256, Base32), round trips,
every-byte tamper, every truncation, chunk reorder and drop, wrong keys, frozen v1 fixtures,
and a mutation fuzzer (`VAULT_FUZZ_SECONDS=180 swift test --filter FuzzTests`).

## Limits, stated plainly
- Key bytes this code copies into buffers are zeroed after use. Copies made inside
  CryptoKit or by Swift itself are outside its control.
- Strings (passphrase, recovery key text) cannot be zeroed in Swift.
- The Secure Enclave path is tested on the phone, not in `swift test`.
- An attacker with write access to the files can replace a file or the index with an older
  copy made under the same keys. Detecting that needs a counter outside the files.
