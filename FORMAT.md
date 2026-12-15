# VaultCore format, version 1

All integers are big-endian. All keys are 256 bits. AES-GCM output is always written as
nonce (12 bytes, random per call), ciphertext, tag (16 bytes).

## Keys
- MDK: master data key, random. Stored only inside key slots.
- File wrapping key = HKDF-SHA256(MDK, salt empty, info "vault.v1.file-wrap").
- Index key = HKDF-SHA256(MDK, salt empty, info "vault.v1.index").
- Each file has its own random key, wrapped by one of the keys above (or an archive key).
- Export root = HKDF-SHA256(recovery key, salt empty, info "vault.v1.export-root").
  The app may store it wrapped under HKDF(MDK, "vault.v1.export-root-wrap").
- Archive key = HKDF-SHA256(export root, salt = archive salt, info "vault.v1.export-archive" + archive id).

## Encrypted file ("VLTF")
| Bytes | Field |
|---|---|
| 4 | magic "VLTF" |
| 2 | version 1 |
| 1 | kind: 1 media, 2 index, 3 export entry, 4 export manifest |
| 1 | reserved, 0 |
| 4 | chunk size (16 bytes to 16 MiB; 1 MiB by default) |
| 16 | file id |
| 60 | file key wrapped with AES-GCM, authenticated data = the 28 bytes above |

Then chunks. Chunk i is AES-GCM of up to chunk-size bytes under the file key, with
authenticated data = header prefix (28 bytes) + i (8 bytes) + final flag (1 byte, 1 on the
last chunk only). Every chunk but the last is full. There is always at least one chunk
(an empty file has one empty final chunk). So:
- reorder, repeat or drop a chunk: the index or final flag no longer matches;
- cut the file short or add bytes: the last chunk is not marked final, or does not parse;
- change the header: the file key no longer unwraps.

The reader opens the last chunk first, so the plaintext length is authenticated before
any range is served.

## Key slot ("VLTS")
| Bytes | Field |
|---|---|
| 4 | magic "VLTS" |
| 2 | version 1 |
| 1 | factor count (1 to 4) |
| 1 | reserved, 0 |
| 32 | slot salt |
| ... | factors, one of each kind at most, ascending kind |
| 60 | MDK wrapped with AES-GCM under the KEK, authenticated data = everything above |

Factors:
- 1 device key: 64-byte P-256 public key of a throwaway key. Material = ECDH(device key, it).
- 2 passphrase: rounds (4), salt (16). Material = PBKDF2-HMAC-SHA256(NFC UTF-8 text, salt, rounds), 32 bytes.
- 3 recovery key: no fields. Material = the 32-byte recovery key.
- 4 secret: no fields. Material = a 32-byte secret from the app (passkey PRF and similar).

KEK = HKDF-SHA256(materials joined in factor order, salt = slot salt, info "vault.v1.kek").

New slots: a passphrase is only allowed together with a device key (so it cannot be
guessed off the phone), with at least 100,000 PBKDF2 rounds. Readers accept 1 to 50,000,000.

## Recovery key
32 random bytes + first 3 bytes of SHA-256("vault.v1.recovery-checksum" + key), as RFC 4648
Base32 without padding: 56 letters, shown as 14 groups of 4. Input ignores case, spaces
and dashes, and reads 0 as O, 1 as I, 8 as B.

## Export archive ("VLTA")
| Bytes | Field |
|---|---|
| 4 | magic "VLTA" |
| 2 | version 1 |
| 2 | reserved, 0 |
| 16 | archive id |
| 32 | salt |

Then for each entry: plaintext length (8) and an encrypted file of kind 3 whose file id is
the entry id. Last: length (8) and an encrypted file of kind 4 (the manifest) whose file id
is the archive id. Manifest plaintext: count (4), then per entry id (16), plaintext length
(8), SHA-256 of plaintext (32). Readers check the entries match the manifest in count,
order, id and length, and check every hash after decrypting.
