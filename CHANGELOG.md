# Changelog

Every published version, newest first. This file is on the publish
allow-list, so it travels with the package: it is the only thing a
consumer deciding whether to upgrade can read.

## 0.2.3 — 2026-11-30

### Changed

- `asn1tag.length_len` counts the bytes of a long-form length with `bits.bit_len` in place of the private seven-step loop `groups8`, which is removed. No signature or answer changes. The `novo` floor is `>= 0.26.7`, whose `bits.bit_len` links no larger than the loop on a device.

## 0.2.2 — 2026-11-29

### Changed

- `asn1pkix.names_encode_equal` compares the two name spans as `Bytes` with `==` in place of comparing their hexadecimal strings. No signature or answer changes. The dependency range of calendar-nv is `^0.3.1`. The `novo` floor is `>= 0.26.3`.

## 0.2.1 — 2026-11-28

### Changed

- The dependency range of calendar-nv is `^0.3.0`, which resolves to calendar-nv 0.3.0. The range `^0.2.0` resolved to calendar-nv 0.2.1, whose functions carry no `@tier`, so an embedded-tier project that held asn1-nv checked them at its own tier and reported 245 findings; calendar-nv 0.3.0 gives every function a tier. calendar-nv 0.3.0 changes no public signature and no answer, and no line of this package changed.

This release requires novo 0.23.0 or later.

## 0.2.0 — 2026-11-03

### Fixed

- An OBJECT IDENTIFIER arc, a high tag number or a long-form length wider than 63 bits is refused by the byte-at-a-time scanners, and a certificate version of the largest integer is refused, instead of overflowing.

This release requires novo 0.23.0 or later.

## 0.1.1 — 2026-10-25

A call that passes a variable to a `var` parameter now writes the `var` marker, which the 0.21.1 compiler asks for (E2050).  The package needs Novo 0.21.1 or later.  A file that names a sibling module's type, function or constant now has the `use` line for that module (E2033, E2003).  No signature and no behaviour changed.

## 0.1.0 — 2026-09-28

The first implementation of the interface published as 0.0.1: DER and
the tolerated BER forms read by offset and by feeding, the universal
types, OBJECT IDENTIFIERs, a writer into a caller's buffer and a
builder, and the PKIX key and certificate structures.  It requires
novo 0.14.0 and calendar-nv `^0.2.0`.

A test reads a whole document through `asn1read.drain` from a source
that ends its stream.

### Breaking changes

- `AsnEncodeError` has two more variants.  `AsnNothingOpen` is what
  `asn1write.end` answers when no constructed value is open; the
  interface said that would panic.  `AsnNotOneValue(len)` is what
  `asn1write.write_implicit_into` answers when the bytes it is handed are
  not exactly one tag-length-value.  A `match` over `AsnEncodeError`
  needs the two new arms.

### Behaviour the interface left open

- An indefinite length is accepted under `ber_limits` on a constructed
  value only, as X.690 section 8.1.3.2 requires; on a primitive value it
  is `AsnIndefiniteLength` under both limits.
- A tag number below 31 written in the high-tag form is
  `AsnBadTagNumber`.
- A value longer than `max_length` is `AsnDocumentTooLarge`.
- A BOOLEAN whose content is not one byte is `AsnBadBoolean` with
  `byte` -1, a BIT STRING with no content is `AsnBadBitString` with
  `unused` -1, and an INTEGER with no content is `AsnTruncated`.
- UTCTime and GeneralizedTime require the seconds.  A GeneralizedTime
  fraction must have no trailing zero, and digits past the ninth are
  dropped.
- The feeding reader reads one document: bytes after its first complete
  value are `AsnTrailingBytes`.  `drain` reads its source 4096 bytes at a
  time, and a failure of the source other than `IoClosed` is
  `AsnTruncated` at the offset reached.
- `asn1pkix.ec_public_key_point` and `ec_public_key_xy` refuse a key
  that does not start with `04` as `AsnMissingField("uncompressed
  point")`.  The wrong algorithm is `AsnUnexpectedTag(0, 6, 6)`.
- `asn1pkix.name_text` writes an attribute this package has no short
  name for as its dotted OID, and escapes values as RFC 4514 section 2.4
  says.
- An `AsnBuilder` value past `max_length` is `AsnBufferTooSmall`, naming
  the length and the limit.
- `asn1oid.oid_name` answers `id-Ed25519`, `id-X25519` and `id-sha256`
  for those three, and the `id-ce-` names for the four extensions.

### Tests

- `tests/openssl_tests.nv`, written by `tools/openssl_vectors.py`,
  compares every value of OpenSSL's certificates and keys with
  `openssl asn1parse`, and the certificate fields with `openssl x509`.
- `tests/edges_tests.nv` covers each refusal by name, the BER forms, and
  feeding a document one byte at a time.
- Two API test vectors were wrong and are corrected: the twenty-byte
  serial number began with a redundant zero byte, which DER refuses, and
  the EC key fixture was 65 zero bytes rather than an uncompressed point.
- `tests/alloc_scan.sh` checks that nothing in `asn1tag` allocates.
- Line coverage over `src/` is 100%, measured by `tests/coverage.sh`.

## 0.0.2 — 2026-09-15

README rewritten to the package README style guide (docs/writing-a-readme.md); no change to the interface.

## 0.0.1 — 2026-09-11

The **interface**, before anyone implements it.  Every signature, every
type and every effect row is published; every body is `todo()`, and the
release is stamped `NOT IMPLEMENTED — interface only`.  Adding this
package works and calling it panics.

- Six modules.  `asn1tag` is the identifier and length octets as
  integer arithmetic; `asn1read` is the reader, by offset and by
  feeding; `asn1univ` is the universal types; `asn1oid` is object
  identifiers and their arcs; `asn1write` is a writer into the caller's
  buffer with a builder beside it; `asn1pkix` is the four structures
  the crypto tier parses keys and certificates out of.
- **`AsnSpan` is the load-bearing interface.**  Every reader answers a
  span into the caller's own bytes rather than a copy, because a
  certificate's signature is computed over the DER bytes of its
  TBSCertificate exactly as they arrived.  A parser that made the
  caller rebuild those bytes would fail on documents that are perfectly
  valid.
- **DER by default, BER by a flag, and the writer has no flag at
  all.**  The five rules BER allows and DER does not each have a
  refusal of their own name, `asn1err.is_der_only` says which those
  are, and the README says why accepting a second encoding is how a
  signature checks out over something the reader did not read.  One BER
  rule is never lifted: a time without a `Z`.
- **The device claim is built.**  `tests/embedded_probe.nv` compiles
  `asn1tag` to a Cortex-M4 ELF for `--target=nrf52-qemu`.  The consumer
  is a device provisioned with a public key that has to walk a
  certificate's headers and compare one OBJECT IDENTIFIER, and every
  step of that is arithmetic in registers.
- **Four things a wrong parser gets wrong quietly** are each a test:
  the first two OID arcs share one byte and the division by 40 is
  capped at 2 (X.690's own `2.100.3` vector); an Ed25519 key's
  algorithm parameters are ABSENT and not NULL; an Ed25519 PKCS#8 seed
  is wrapped in two OCTET STRINGs; an ECDSA signature is a DER
  SEQUENCE of two shortest-form INTEGERs and not sixty-four fixed
  bytes.
- **No signature verification, and the boundary is stated.**
  `ec_public_key_point` hands over exactly what
  `p256.public_key_from_bytes` takes and `ed25519_public_key` exactly
  what `ed25519.verifying_key_from_bytes` takes; digests, signatures
  and chains belong to those packages.
- **No PEM, no SEC 1 `EC PRIVATE KEY`, no RSA.**  Each is named in the
  README with its reason, and `asn1oid.oid_rsa_encryption` exists so a
  parser can say "this is an RSA key and nothing here reads one".
- Depends on calendar-nv, which is what turns UTCTime's two-digit year
  into a civil date — the rule nobody should have to rediscover.
- Every vector is X.690's, RFC 5280's, or RFC 8410 § 10's, decoded from
  the base64 the RFC prints.
