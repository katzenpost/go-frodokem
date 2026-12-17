// SPDX-License-Identifier: MIT

// Package frodokem implements FrodoKEM-640-SHAKE, FrodoKEM-976-SHAKE and
// FrodoKEM-1344-SHAKE, the learning-with-errors KEM FrodoKEM at NIST
// security categories 1, 3 and 5, as circl KEM schemes
// (github.com/katzenpost/circl/kem).
//
// The variant is NIST round-3 FrodoKEM [1], which ISO/IEC 18033-2 Amd 2
// calls eFrodoKEM, and which circl's frodo640shake implements for 640:
// no salt, and a shared secret of 16, 24 or 32 bytes. Keys and
// ciphertexts use the specification's encodings, so they are byte
// compatible with the round-3 reference implementation [2], whose
// known-answer tests this package passes, with circl's frodo640shake, and
// with the eFrodoKEM-*-SHAKE of the RustCrypto frodo-kem crate.
//
// DeriveKeyPair takes the reference implementation's key generation
// randomness s || seedSE || z, and EncapsulateDeterministically its
// encapsulation randomness mu.
//
// [1] https://frodokem.org/files/FrodoKEM-specification-20210604.pdf
// [2] https://github.com/microsoft/PQCrypto-LWEKE
package frodokem

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"io"

	"github.com/katzenpost/circl/kem"
)

const (
	// nbar is the FrodoKEM parameter n̄ (and m̄).
	nbar = 8
	// seedASize is len_seedA / 8.
	seedASize = 16
)

// params is a FrodoKEM-SHAKE parameter set.
type params struct {
	name string
	n    int
	logQ int
	// extractedBits is B, the bits encoded per matrix entry.
	extractedBits int
	// secretSize is len_s / 8, which in round 3 is also len_seedSE,
	// len_k, len_pkh and len_ss.
	secretSize int
	cdf        []uint16
	// shake is SHAKE128 for FrodoKEM-640 and SHAKE256 for 976 and 1344.
	// The matrix A is always expanded with SHAKE128.
	shake func() *sha3.SHAKE
}

var (
	params640 = &params{
		name:          "FrodoKEM-640-SHAKE",
		n:             640,
		logQ:          15,
		extractedBits: 2,
		secretSize:    16,
		cdf:           []uint16{4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767},
		shake:         sha3.NewSHAKE128,
	}
	params976 = &params{
		name:          "FrodoKEM-976-SHAKE",
		n:             976,
		logQ:          16,
		extractedBits: 3,
		secretSize:    24,
		cdf:           []uint16{5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767},
		shake:         sha3.NewSHAKE256,
	}
	params1344 = &params{
		name:          "FrodoKEM-1344-SHAKE",
		n:             1344,
		logQ:          16,
		extractedBits: 4,
		secretSize:    32,
		cdf:           []uint16{9142, 23462, 30338, 32361, 32725, 32765, 32767},
		shake:         sha3.NewSHAKE256,
	}

	scheme640  = &scheme{params640}
	scheme976  = &scheme{params976}
	scheme1344 = &scheme{params1344}
)

// Scheme640SHAKE returns FrodoKEM-640-SHAKE.
func Scheme640SHAKE() kem.Scheme { return scheme640 }

// Scheme976SHAKE returns FrodoKEM-976-SHAKE.
func Scheme976SHAKE() kem.Scheme { return scheme976 }

// Scheme1344SHAKE returns FrodoKEM-1344-SHAKE.
func Scheme1344SHAKE() kem.Scheme { return scheme1344 }

func (p *params) qMask() uint16 { return uint16(uint32(1)<<p.logQ - 1) }

// matrixSize is the size of a packed n×n̄ matrix.
func (p *params) matrixSize() int { return p.logQ * p.n * nbar / 8 }

func (p *params) publicKeySize() int { return seedASize + p.matrixSize() }

func (p *params) privateKeySize() int {
	return p.secretSize + p.publicKeySize() + 2*p.n*nbar + p.secretSize
}

func (p *params) ciphertextSize() int { return p.matrixSize() + p.logQ*nbar*nbar/8 }

// muSize is len_mu / 8 = B·n̄·n̄ / 8.
func (p *params) muSize() int { return p.extractedBits * nbar * nbar / 8 }

// keySeedSize is the size of s || seedSE || z.
func (p *params) keySeedSize() int { return 2*p.secretSize + seedASize }

// PublicKey is a FrodoKEM public key.
type PublicKey struct {
	p      *params
	packed []byte
	seedA  []byte
	// b is the n×n̄ matrix B, row-major.
	b []uint16
}

// PrivateKey is a FrodoKEM private key.
type PrivateKey struct {
	p  *params
	pk *PublicKey
	// s is returned as the shared secret when decapsulation fails.
	s []byte
	// sT is the n̄×n matrix Sᵀ, row-major.
	sT []uint16
	// pkh is G₁(packed pk).
	pkh []byte
}

func (p *params) hash(out []byte, in ...[]byte) {
	h := p.shake()
	for _, b := range in {
		_, _ = h.Write(b)
	}
	_, _ = h.Read(out)
}

// sampleMatrix fills m from SHAKE(sep || seed), sampled from the error
// distribution.
func (p *params) sampleMatrix(m []uint16, sep byte, seed []byte) {
	buf := make([]byte, 2*len(m))
	p.hash(buf, []byte{sep}, seed)
	for i := range m {
		m[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	clear(buf)
	p.sample(m)
}

// sample turns uniform 16-bit values into samples of the error distribution
// in constant time by inversion sampling.
func (p *params) sample(m []uint16) {
	for i, r := range m {
		sign := r & 1
		u := r >> 1
		var e uint16
		for _, c := range p.cdf[:len(p.cdf)-1] {
			e += (c - u) >> 15
		}
		m[i] = ((-sign) ^ e) + sign
	}
}

// rowsOfA calls f with each row of the n×n matrix A expanded from seedA:
// row i is SHAKE128(uint16le(i) || seedA).
func (p *params) rowsOfA(seedA []byte, f func(i int, row []uint16)) {
	in := make([]byte, 2+seedASize)
	copy(in[2:], seedA)
	buf := make([]byte, 2*p.n)
	row := make([]uint16, p.n)
	h := sha3.NewSHAKE128()
	for i := 0; i < p.n; i++ {
		in[0], in[1] = byte(i), byte(i>>8)
		h.Reset()
		_, _ = h.Write(in)
		_, _ = h.Read(buf)
		for j := range row {
			row[j] = uint16(buf[2*j]) | uint16(buf[2*j+1])<<8
		}
		f(i, row)
	}
}

// mulAddASPlusE returns A·S + E (n×n̄), for sT = Sᵀ and E n×n̄.
func (p *params) mulAddASPlusE(seedA []byte, sT, e []uint16) []uint16 {
	out := make([]uint16, p.n*nbar)
	copy(out, e)
	p.rowsOfA(seedA, func(i int, a []uint16) {
		for k := 0; k < nbar; k++ {
			s := sT[k*p.n : (k+1)*p.n]
			var sum uint16
			for j, aj := range a {
				sum += aj * s[j]
			}
			out[i*nbar+k] += sum
		}
	})
	return out
}

// mulAddSAPlusE returns Sp·A + Ep (n̄×n), for Sp and Ep n̄×n.
func (p *params) mulAddSAPlusE(seedA []byte, s, e []uint16) []uint16 {
	out := make([]uint16, nbar*p.n)
	copy(out, e)
	p.rowsOfA(seedA, func(j int, a []uint16) {
		for k := 0; k < nbar; k++ {
			skj := s[k*p.n+j]
			o := out[k*p.n : (k+1)*p.n]
			for i, aji := range a {
				o[i] += skj * aji
			}
		}
	})
	return out
}

// mulAddSBPlusE returns Sp·B + Epp mod q (n̄×n̄), for Sp n̄×n, B n×n̄ and
// Epp n̄×n̄.
func (p *params) mulAddSBPlusE(s, b, e []uint16) []uint16 {
	out := make([]uint16, nbar*nbar)
	for k := 0; k < nbar; k++ {
		for i := 0; i < nbar; i++ {
			sum := e[k*nbar+i]
			for j := 0; j < p.n; j++ {
				sum += s[k*p.n+j] * b[j*nbar+i]
			}
			out[k*nbar+i] = sum & p.qMask()
		}
	}
	return out
}

// mulBS returns Bp·S mod q (n̄×n̄), for Bp n̄×n and sT = Sᵀ.
func (p *params) mulBS(b, sT []uint16) []uint16 {
	out := make([]uint16, nbar*nbar)
	for i := 0; i < nbar; i++ {
		for j := 0; j < nbar; j++ {
			var sum uint16
			for k := 0; k < p.n; k++ {
				sum += b[i*p.n+k] * sT[j*p.n+k]
			}
			out[i*nbar+j] = sum & p.qMask()
		}
	}
	return out
}

// pack writes the low logQ bits of each entry of in to out, most
// significant bit first.
func (p *params) pack(out []byte, in []uint16) {
	var acc uint32
	bits := 0
	o := 0
	for _, v := range in {
		acc = acc<<p.logQ | uint32(v&p.qMask())
		bits += p.logQ
		for bits >= 8 {
			bits -= 8
			out[o] = byte(acc >> bits)
			o++
		}
	}
}

// unpack is the inverse of pack.
func (p *params) unpack(out []uint16, in []byte) {
	var acc uint32
	bits := 0
	o := 0
	for _, b := range in {
		acc = acc<<8 | uint32(b)
		bits += 8
		if bits >= p.logQ {
			bits -= p.logQ
			out[o] = uint16(acc>>bits) & p.qMask()
			o++
		}
	}
}

// encode maps mu to an n̄×n̄ matrix, B bits per entry, taking mu as a
// little-endian bit string.
func (p *params) encode(mu []byte) []uint16 {
	out := make([]uint16, nbar*nbar)
	mask := uint64(1)<<p.extractedBits - 1
	for i := 0; i < nbar*nbar/8; i++ {
		var t uint64
		for j := 0; j < p.extractedBits; j++ {
			t |= uint64(mu[i*p.extractedBits+j]) << (8 * j)
		}
		for j := 0; j < 8; j++ {
			out[i*8+j] = uint16(t&mask) << (p.logQ - p.extractedBits)
			t >>= p.extractedBits
		}
	}
	return out
}

// decode is the inverse of encode, rounding each entry to the nearest
// multiple of q/2^B.
func (p *params) decode(m []uint16) []byte {
	out := make([]byte, p.muSize())
	mask := uint64(1)<<p.extractedBits - 1
	shift := p.logQ - p.extractedBits
	for i := 0; i < nbar*nbar/8; i++ {
		var t uint64
		for j := 0; j < 8; j++ {
			v := (uint64(m[i*8+j]&p.qMask()) + 1<<(shift-1)) >> shift
			t |= (v & mask) << (p.extractedBits * j)
		}
		for j := 0; j < p.extractedBits; j++ {
			out[i*p.extractedBits+j] = byte(t >> (8 * j))
		}
	}
	return out
}

func (p *params) addMod(a, b []uint16) []uint16 {
	out := make([]uint16, len(a))
	for i := range a {
		out[i] = (a[i] + b[i]) & p.qMask()
	}
	return out
}

func (p *params) subMod(a, b []uint16) []uint16 {
	out := make([]uint16, len(a))
	for i := range a {
		out[i] = (a[i] - b[i]) & p.qMask()
	}
	return out
}

// ctEqualU16 returns 1 if a and b are equal and 0 otherwise, in time that
// depends only on their lengths.
func ctEqualU16(a, b []uint16) int {
	if len(a) != len(b) {
		return 0
	}
	var v uint16
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return subtle.ConstantTimeEq(int32(v), 0)
}

func (p *params) newKeyFromSeed(seed []byte) (*PublicKey, *PrivateKey) {
	randS := seed[:p.secretSize]
	seedSE := seed[p.secretSize : 2*p.secretSize]
	z := seed[2*p.secretSize:]

	pk := &PublicKey{p: p, packed: make([]byte, p.publicKeySize())}
	pk.seedA = pk.packed[:seedASize]
	p.hash(pk.seedA, z)

	se := make([]uint16, 2*p.n*nbar)
	p.sampleMatrix(se, 0x5F, seedSE)
	sT, e := se[:p.n*nbar], se[p.n*nbar:]

	pk.b = p.mulAddASPlusE(pk.seedA, sT, e)
	for i := range pk.b {
		pk.b[i] &= p.qMask()
	}
	p.pack(pk.packed[seedASize:], pk.b)

	sk := &PrivateKey{
		p:   p,
		pk:  pk,
		s:   bytes.Clone(randS),
		sT:  sT,
		pkh: make([]byte, p.secretSize),
	}
	p.hash(sk.pkh, pk.packed)
	clear(e)
	return pk, sk
}

// encrypt returns the ciphertext of mu and the key k it derives, given
// pkh = G₁(pk).
func (p *params) encrypt(pk *PublicKey, pkh, mu []byte) (ct, k []byte, bp, c []uint16) {
	g2 := make([]byte, 2*p.secretSize)
	p.hash(g2, pkh, mu)
	seedSE, k := g2[:p.secretSize], g2[p.secretSize:]

	spepepp := make([]uint16, 2*p.n*nbar+nbar*nbar)
	p.sampleMatrix(spepepp, 0x96, seedSE)
	sp := spepepp[:p.n*nbar]
	ep := spepepp[p.n*nbar : 2*p.n*nbar]
	epp := spepepp[2*p.n*nbar:]

	bp = p.mulAddSAPlusE(pk.seedA, sp, ep)
	for i := range bp {
		bp[i] &= p.qMask()
	}
	v := p.mulAddSBPlusE(sp, pk.b, epp)
	c = p.addMod(v, p.encode(mu))

	ct = make([]byte, p.ciphertextSize())
	p.pack(ct[:p.matrixSize()], bp)
	p.pack(ct[p.matrixSize():], c)
	clear(spepepp)
	clear(seedSE)
	return ct, k, bp, c
}

func (p *params) encapsulate(pk *PublicKey, mu []byte) (ct, ss []byte) {
	pkh := make([]byte, p.secretSize)
	p.hash(pkh, pk.packed)
	ct, k, _, _ := p.encrypt(pk, pkh, mu)
	ss = make([]byte, p.secretSize)
	p.hash(ss, ct, k)
	clear(k)
	return ct, ss
}

func (p *params) decapsulate(sk *PrivateKey, ct []byte) []byte {
	bp := make([]uint16, nbar*p.n)
	c := make([]uint16, nbar*nbar)
	p.unpack(bp, ct[:p.matrixSize()])
	p.unpack(c, ct[p.matrixSize():])

	w := p.subMod(c, p.mulBS(bp, sk.sT))
	mu := p.decode(w)

	_, k, bbp, cc := p.encrypt(sk.pk, sk.pkh, mu)

	// Use k if the ciphertext re-encrypts to itself and s otherwise,
	// without branching on secret data.
	ok := ctEqualU16(bp, bbp) & ctEqualU16(c, cc)
	subtle.ConstantTimeCopy(1-ok, k, sk.s)

	ss := make([]byte, p.secretSize)
	p.hash(ss, ct, k)
	clear(k)
	clear(mu)
	return ss
}

// MarshalBinary returns s || pk || Sᵀ (little-endian) || pkh.
func (sk *PrivateKey) MarshalBinary() ([]byte, error) {
	p := sk.p
	out := make([]byte, 0, p.privateKeySize())
	out = append(out, sk.s...)
	out = append(out, sk.pk.packed...)
	for _, v := range sk.sT {
		out = append(out, byte(v), byte(v>>8))
	}
	out = append(out, sk.pkh...)
	return out, nil
}

func (p *params) unmarshalPublicKey(buf []byte) *PublicKey {
	pk := &PublicKey{p: p, packed: bytes.Clone(buf), b: make([]uint16, p.n*nbar)}
	pk.seedA = pk.packed[:seedASize]
	p.unpack(pk.b, pk.packed[seedASize:])
	return pk
}

func (p *params) unmarshalPrivateKey(buf []byte) *PrivateKey {
	sk := &PrivateKey{p: p, s: bytes.Clone(buf[:p.secretSize])}
	buf = buf[p.secretSize:]
	sk.pk = p.unmarshalPublicKey(buf[:p.publicKeySize()])
	buf = buf[p.publicKeySize():]
	sk.sT = make([]uint16, p.n*nbar)
	for i := range sk.sT {
		sk.sT[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	sk.pkh = bytes.Clone(buf[2*p.n*nbar:])
	return sk
}

func (pk *PublicKey) Scheme() kem.Scheme  { return pk.p.scheme() }
func (sk *PrivateKey) Scheme() kem.Scheme { return sk.p.scheme() }

func (p *params) scheme() *scheme {
	switch p {
	case params640:
		return scheme640
	case params976:
		return scheme976
	default:
		return scheme1344
	}
}

// MarshalBinary returns seedA || pack(B).
func (pk *PublicKey) MarshalBinary() ([]byte, error) { return bytes.Clone(pk.packed), nil }

func (sk *PrivateKey) Public() kem.PublicKey { return sk.pk }

func (pk *PublicKey) Equal(other kem.PublicKey) bool {
	o, ok := other.(*PublicKey)
	return ok && o.p == pk.p && bytes.Equal(pk.packed, o.packed)
}

func (sk *PrivateKey) Equal(other kem.PrivateKey) bool {
	o, ok := other.(*PrivateKey)
	if !ok || o.p != sk.p {
		return false
	}
	a, _ := sk.MarshalBinary()
	b, _ := o.MarshalBinary()
	return subtle.ConstantTimeCompare(a, b) == 1
}

type scheme struct{ p *params }

func (s *scheme) Name() string               { return s.p.name }
func (s *scheme) PublicKeySize() int         { return s.p.publicKeySize() }
func (s *scheme) PrivateKeySize() int        { return s.p.privateKeySize() }
func (s *scheme) SeedSize() int              { return s.p.keySeedSize() }
func (s *scheme) SharedKeySize() int         { return s.p.secretSize }
func (s *scheme) CiphertextSize() int        { return s.p.ciphertextSize() }
func (s *scheme) EncapsulationSeedSize() int { return s.p.muSize() }

func (s *scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	seed := make([]byte, s.SeedSize())
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, nil, err
	}
	pk, sk := s.p.newKeyFromSeed(seed)
	clear(seed)
	return pk, sk, nil
}

func (s *scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != s.SeedSize() {
		panic(kem.ErrSeedSize)
	}
	return s.p.newKeyFromSeed(seed)
}

func (s *scheme) publicKey(pk kem.PublicKey) (*PublicKey, error) {
	pub, ok := pk.(*PublicKey)
	if !ok || pub.p != s.p {
		return nil, kem.ErrTypeMismatch
	}
	return pub, nil
}

func (s *scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	mu := make([]byte, s.EncapsulationSeedSize())
	if _, err := io.ReadFull(rand.Reader, mu); err != nil {
		return nil, nil, err
	}
	defer clear(mu)
	return s.EncapsulateDeterministically(pk, mu)
}

func (s *scheme) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) (ct, ss []byte, err error) {
	if len(seed) != s.EncapsulationSeedSize() {
		return nil, nil, kem.ErrSeedSize
	}
	pub, err := s.publicKey(pk)
	if err != nil {
		return nil, nil, err
	}
	ct, ss = s.p.encapsulate(pub, seed)
	return ct, ss, nil
}

func (s *scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	if len(ct) != s.CiphertextSize() {
		return nil, kem.ErrCiphertextSize
	}
	priv, ok := sk.(*PrivateKey)
	if !ok || priv.p != s.p {
		return nil, kem.ErrTypeMismatch
	}
	return s.p.decapsulate(priv, ct), nil
}

func (s *scheme) UnmarshalBinaryPublicKey(buf []byte) (kem.PublicKey, error) {
	if len(buf) != s.PublicKeySize() {
		return nil, kem.ErrPubKeySize
	}
	return s.p.unmarshalPublicKey(buf), nil
}

func (s *scheme) UnmarshalBinaryPrivateKey(buf []byte) (kem.PrivateKey, error) {
	if len(buf) != s.PrivateKeySize() {
		return nil, kem.ErrPrivKeySize
	}
	return s.p.unmarshalPrivateKey(buf), nil
}
