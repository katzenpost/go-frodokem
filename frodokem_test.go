// SPDX-License-Identifier: MIT

package frodokem

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"testing/cryptotest"

	"github.com/katzenpost/circl/kem"
	"github.com/katzenpost/circl/kem/frodo/frodo640shake"
)

// TestKAT regenerates the round-3 reference implementation's known-answer
// files and checks their SHA-256 against that of the published files,
// https://github.com/microsoft/PQCrypto-LWEKE/blob/66fc7744c3aae6acfc5fcc587ec7f2cdec48d216/KAT/PQCkemKAT_{19888,31296,43088}_shake.rsp
func TestKAT(t *testing.T) {
	for _, kat := range []struct {
		scheme kem.Scheme
		want   string
	}{
		{Scheme640SHAKE(), "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa"},
		{Scheme976SHAKE(), "32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c"},
		{Scheme1344SHAKE(), "591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96"},
	} {
		t.Run(kat.scheme.Name(), func(t *testing.T) {
			if got := katHash(t, kat.scheme); got != kat.want {
				t.Fatalf("KAT SHA-256 %s, want %s", got, kat.want)
			}
		})
	}
}

// katHash is the SHA-256 of the scheme's PQCkemKAT .rsp file, generated as
// NIST's PQCgenKAT_kem.c does.
func katHash(t *testing.T, s kem.Scheme) string {
	h := sha256.New()
	fmt.Fprintf(h, "# %s\n\n", s.Name())
	var seed [48]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	g := newDRBG(&seed)
	for i := 0; i < 100; i++ {
		g.fill(seed[:])
		fmt.Fprintf(h, "count = %d\nseed = %X\n", i, seed)

		g2 := newDRBG(&seed)
		kseed := make([]byte, s.SeedSize())
		g2.fill(kseed)
		pk, sk := s.DeriveKeyPair(kseed)
		mu := make([]byte, s.EncapsulationSeedSize())
		g2.fill(mu)
		ct, ss, err := s.EncapsulateDeterministically(pk, mu)
		mustNot(t, err)
		ss2, err := s.Decapsulate(sk, ct)
		mustNot(t, err)
		if !bytes.Equal(ss, ss2) {
			t.Fatalf("count %d: decapsulation disagrees", i)
		}

		fmt.Fprintf(h, "pk = %X\nsk = %X\nct = %X\nss = %X\n\n", encode(t, pk), encode(t, sk), ct, ss)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// drbg is the AES-256 CTR DRBG of NIST's rng.c.
type drbg struct {
	key [32]byte
	v   [16]byte
}

func newDRBG(seed *[48]byte) *drbg {
	g := new(drbg)
	g.update(seed)
	return g
}

func (g *drbg) incV() {
	for j := 15; j >= 0; j-- {
		g.v[j]++
		if g.v[j] != 0 {
			break
		}
	}
}

func (g *drbg) update(pd *[48]byte) {
	var buf [48]byte
	b, _ := aes.NewCipher(g.key[:])
	for i := 0; i < 3; i++ {
		g.incV()
		b.Encrypt(buf[i*16:], g.v[:])
	}
	if pd != nil {
		for i := range buf {
			buf[i] ^= pd[i]
		}
	}
	copy(g.key[:], buf[:32])
	copy(g.v[:], buf[32:])
}

func (g *drbg) fill(x []byte) {
	var block [16]byte
	b, _ := aes.NewCipher(g.key[:])
	for len(x) > 0 {
		g.incV()
		b.Encrypt(block[:], g.v[:])
		x = x[copy(x, block[:]):]
	}
	g.update(nil)
}

func mustNot(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func encode(t *testing.T, k interface{ MarshalBinary() ([]byte, error) }) []byte {
	t.Helper()
	b, err := k.MarshalBinary()
	mustNot(t, err)
	return b
}

func requireEqual(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs", what)
	}
}

// FrodoKEM-640-SHAKE is byte for byte circl's frodo640shake, including
// implicit rejection.
func TestMatchesCircl640(t *testing.T) {
	ours, theirs := Scheme640SHAKE(), frodo640shake.Scheme()
	r := newDRBG(&[48]byte{1})
	for i := 0; i < 4; i++ {
		seed := make([]byte, theirs.SeedSize())
		r.fill(seed)
		pk1, sk1 := ours.DeriveKeyPair(seed)
		pk2, sk2 := theirs.DeriveKeyPair(seed)
		requireEqual(t, "public key", encode(t, pk1), encode(t, pk2))
		requireEqual(t, "private key", encode(t, sk1), encode(t, sk2))

		mu := make([]byte, theirs.EncapsulationSeedSize())
		r.fill(mu)
		ct1, ss1, err := ours.EncapsulateDeterministically(pk1, mu)
		mustNot(t, err)
		ct2, ss2, err := theirs.EncapsulateDeterministically(pk2, mu)
		mustNot(t, err)
		requireEqual(t, "ciphertext", ct1, ct2)
		requireEqual(t, "shared secret", ss1, ss2)

		ct1[i*1000] ^= 1
		bad1, err := ours.Decapsulate(sk1, ct1)
		mustNot(t, err)
		bad2, err := theirs.Decapsulate(sk2, ct1)
		mustNot(t, err)
		requireEqual(t, "rejection secret", bad1, bad2)
		if bytes.Equal(ss1, bad1) {
			t.Fatal("modified ciphertext decapsulated to the shared secret")
		}
	}
}

// The sizes are the specification's.
func TestSizes(t *testing.T) {
	for _, c := range []struct {
		s    kem.Scheme
		want [6]int
	}{
		{Scheme640SHAKE(), [6]int{9616, 19888, 9720, 16, 48, 16}},
		{Scheme976SHAKE(), [6]int{15632, 31296, 15744, 24, 64, 24}},
		{Scheme1344SHAKE(), [6]int{21520, 43088, 21632, 32, 80, 32}},
	} {
		s := c.s
		got := [6]int{
			s.PublicKeySize(), s.PrivateKeySize(), s.CiphertextSize(),
			s.SharedKeySize(), s.SeedSize(), s.EncapsulationSeedSize(),
		}
		if got != c.want {
			t.Errorf("%s: sizes %v, want %v", s.Name(), got, c.want)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme640SHAKE(), Scheme976SHAKE(), Scheme1344SHAKE()} {
		t.Run(s.Name(), func(t *testing.T) {
			pk, sk, err := s.GenerateKeyPair()
			mustNot(t, err)
			if !sk.Public().Equal(pk) || pk.Scheme() != s || sk.Scheme() != s {
				t.Fatal("key does not belong to its scheme")
			}

			pkb, skb := encode(t, pk), encode(t, sk)
			pk2, err := s.UnmarshalBinaryPublicKey(pkb)
			mustNot(t, err)
			sk2, err := s.UnmarshalBinaryPrivateKey(skb)
			mustNot(t, err)
			if !pk.Equal(pk2) || !sk.Equal(sk2) {
				t.Fatal("keys do not round-trip")
			}
			requireEqual(t, "public key", encode(t, pk2), pkb)
			requireEqual(t, "private key", encode(t, sk2), skb)

			ct, ss, err := s.Encapsulate(pk2)
			mustNot(t, err)
			if len(ct) != s.CiphertextSize() || len(ss) != s.SharedKeySize() {
				t.Fatal("wrong output sizes")
			}
			got, err := s.Decapsulate(sk2, ct)
			mustNot(t, err)
			requireEqual(t, "shared secret", got, ss)

			// Implicit rejection: a modified ciphertext decapsulates to
			// F(ct || s), not to the shared secret.
			ct[len(ct)-1] ^= 1
			bad, err := s.Decapsulate(sk, ct)
			mustNot(t, err)
			want := make([]byte, s.SharedKeySize())
			priv := sk.(*PrivateKey)
			priv.p.hash(want, ct, priv.s)
			requireEqual(t, "rejection secret", bad, want)

			for _, c := range []struct {
				err, want error
			}{
				{second(s.Decapsulate(sk, ct[1:])), kem.ErrCiphertextSize},
				{third(s.EncapsulateDeterministically(pk, []byte{1})), kem.ErrSeedSize},
				{second(s.UnmarshalBinaryPublicKey(pkb[1:])), kem.ErrPubKeySize},
				{second(s.UnmarshalBinaryPrivateKey(skb[1:])), kem.ErrPrivKeySize},
			} {
				if !errors.Is(c.err, c.want) {
					t.Errorf("got %v, want %v", c.err, c.want)
				}
			}
		})
	}
}

func second[T any](_ T, err error) error { return err }

func third[T, U any](_ T, _ U, err error) error { return err }

// Keys of one parameter set are rejected by another.
func TestTypeMismatch(t *testing.T) {
	pk, sk, err := Scheme976SHAKE().GenerateKeyPair()
	mustNot(t, err)
	other := Scheme1344SHAKE()
	if _, _, err := other.Encapsulate(pk); !errors.Is(err, kem.ErrTypeMismatch) {
		t.Errorf("Encapsulate: %v", err)
	}
	if _, err := other.Decapsulate(sk, make([]byte, other.CiphertextSize())); !errors.Is(err, kem.ErrTypeMismatch) {
		t.Errorf("Decapsulate: %v", err)
	}
	pk2, _, err := other.GenerateKeyPair()
	mustNot(t, err)
	if pk.Equal(pk2) {
		t.Error("keys of different parameter sets are equal")
	}
}

func TestDeriveKeyPair(t *testing.T) {
	s := Scheme976SHAKE()
	seed := bytes.Repeat([]byte{7}, s.SeedSize())
	pk1, sk1 := s.DeriveKeyPair(seed)
	pk2, sk2 := s.DeriveKeyPair(seed)
	requireEqual(t, "public key", encode(t, pk1), encode(t, pk2))
	requireEqual(t, "private key", encode(t, sk1), encode(t, sk2))

	defer func() {
		if recover() == nil {
			t.Error("a short seed did not panic")
		}
	}()
	s.DeriveKeyPair(seed[1:])
}

// Encapsulate draws EncapsulationSeedSize bytes from crypto/rand and
// encapsulates deterministically with them.
func TestEncapsulateMatchesDeterministic(t *testing.T) {
	for _, s := range []kem.Scheme{Scheme640SHAKE(), Scheme976SHAKE(), Scheme1344SHAKE()} {
		pk, _, err := s.GenerateKeyPair()
		mustNot(t, err)

		cryptotest.SetGlobalRandom(t, 1)
		seed := make([]byte, s.EncapsulationSeedSize())
		_, err = rand.Read(seed)
		mustNot(t, err)

		cryptotest.SetGlobalRandom(t, 1)
		ct, ss, err := s.Encapsulate(pk)
		mustNot(t, err)
		ctD, ssD, err := s.EncapsulateDeterministically(pk, seed)
		mustNot(t, err)
		requireEqual(t, s.Name()+" ciphertext", ct, ctD)
		requireEqual(t, s.Name()+" shared secret", ss, ssD)
	}
}

func BenchmarkFrodoKEM(b *testing.B) {
	for _, s := range []kem.Scheme{Scheme640SHAKE(), Scheme976SHAKE(), Scheme1344SHAKE()} {
		pk, sk, _ := s.GenerateKeyPair()
		ct, _, _ := s.Encapsulate(pk)
		b.Run(s.Name()+"/keygen", func(b *testing.B) {
			for b.Loop() {
				_, _, _ = s.GenerateKeyPair()
			}
		})
		b.Run(s.Name()+"/encaps", func(b *testing.B) {
			for b.Loop() {
				_, _, _ = s.Encapsulate(pk)
			}
		})
		b.Run(s.Name()+"/decaps", func(b *testing.B) {
			for b.Loop() {
				_, _ = s.Decapsulate(sk, ct)
			}
		})
	}
}
