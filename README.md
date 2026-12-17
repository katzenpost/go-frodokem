# go-frodokem

FrodoKEM-640-SHAKE, FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE in pure Go,
as [circl](https://github.com/katzenpost/circl) KEM schemes
(`github.com/katzenpost/circl/kem.Scheme`).

FrodoKEM is the conservative post-quantum KEM built on plain
(unstructured) learning with errors. This module implements the NIST
round-3 specification, which ISO/IEC 18033-2 Amd 2 calls eFrodoKEM: no
salt, shared secrets of 16, 24 and 32 bytes. The AES variants and the
salted ISO FrodoKEM are not implemented.

```go
import "github.com/katzenpost/go-frodokem"

s := frodokem.Scheme1344SHAKE()
pk, sk, _ := s.GenerateKeyPair()
ct, ss, _ := s.Encapsulate(pk)
ss2, _ := s.Decapsulate(sk, ct)
```

| Scheme | Public key | Private key | Ciphertext | Shared secret | Seed | Encapsulation seed |
|---|---|---|---|---|---|---|
| `FrodoKEM-640-SHAKE` | 9616 | 19888 | 9720 | 16 | 48 | 16 |
| `FrodoKEM-976-SHAKE` | 15632 | 31296 | 15744 | 24 | 64 | 24 |
| `FrodoKEM-1344-SHAKE` | 21520 | 43088 | 21632 | 32 | 80 | 32 |

`DeriveKeyPair` takes the reference implementation's key-generation
randomness `s || seedSE || z`, and `EncapsulateDeterministically` its
encapsulation randomness `mu`.

## Compatibility and tests

- Known-answer tests: the tests regenerate the round-3 reference
  implementation's `PQCkemKAT_{19888,31296,43088}_shake.rsp` with NIST's
  AES-256 CTR DRBG and check their SHA-256 against the published files from
  [microsoft/PQCrypto-LWEKE@66fc774](https://github.com/microsoft/PQCrypto-LWEKE/tree/66fc7744c3aae6acfc5fcc587ec7f2cdec48d216/KAT).
- FrodoKEM-640-SHAKE is checked byte for byte against circl's
  `kem/frodo/frodo640shake`, including implicit rejection.
- Encodings match the RustCrypto `frodo-kem` crate's `EphemeralFrodoKem*Shake`;
  [hpqc](https://github.com/katzenpost/hpqc) checks this with shared test
  vectors.

## Constant time

Code that touches secrets has no secret-dependent branches or memory
indices: error sampling is inversion sampling by full table scan,
decoding is arithmetic, and decapsulation's re-encryption check compares
in constant time and picks `k` or `s` with `subtle.ConstantTimeCopy`
(the FO timing attack of Guo, Johansson and Nilsson, CRYPTO 2020). The
matrix arithmetic runs in time that depends only on the parameter set.
This relies on the Go compiler and the CPU keeping integer multiplication
constant time; the code has not been independently audited.

The matrix A is expanded one row at a time with SHAKE128 rather than held
whole, so memory use stays small (A is 3.6 MB at n = 1344); the matrix
products are plain Go loops with no SIMD.

## License

MIT. The structure follows circl's `frodo640shake` (BSD-3-Clause,
Cloudflare), generalised over the parameter set.
