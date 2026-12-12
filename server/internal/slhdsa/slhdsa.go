// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package slhdsa implements SLH-DSA-SHA2-128s, the stateless hash-based
// signature of FIPS 205 (August 2024), with the standard library only.
//
// Its security rests on SHA-256 alone: it resists an adversary holding a
// quantum computer, which Ed25519 does not. It signs slowly (about a second)
// and its signatures are large (7 856 bytes): the platform uses it where
// signatures are rare and must last decades — the daily seals of the event
// archive — next to Ed25519, never instead of it.
//
// Validated against the NIST ACVP vectors (key generation, internal and
// external "pure" signature, deterministic and randomised).
package slhdsa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding"
	"encoding/binary"
	"errors"
	"hash"
)

// Parameters of SLH-DSA-SHA2-128s (FIPS 205, table 2).
const (
	n    = 16
	hTot = 63
	d    = 7
	hp   = 9 // h' = h/d
	a    = 12
	k    = 14
	lgw  = 4
	w    = 16
	len1 = 2 * n // 8n/lg_w
	len2 = 3
	wlen = len1 + len2
	m    = 30

	PublicKeySize  = 2 * n
	PrivateKeySize = 4 * n
	SignatureSize  = n + k*(1+a)*n + (hTot+d*wlen)*n // 7856
	SeedSize       = 3 * n
)

// Address types (FIPS 205, §4.2).
const (
	wotsHash  = 0
	wotsPK    = 1
	tree      = 2
	forsTree  = 3
	forsRoots = 4
	wotsPRF   = 5
	forsPRF   = 6
)

type adrs [32]byte

func (x *adrs) setLayer(l uint32)        { binary.BigEndian.PutUint32(x[0:4], l) }
func (x *adrs) setTree(t uint64)         { clear(x[4:8]); binary.BigEndian.PutUint64(x[8:16], t) }
func (x *adrs) setTypeAndClear(t uint32) { binary.BigEndian.PutUint32(x[16:20], t); clear(x[20:32]) }
func (x *adrs) setKeyPair(i uint32)      { binary.BigEndian.PutUint32(x[20:24], i) }
func (x *adrs) keyPair() uint32          { return binary.BigEndian.Uint32(x[20:24]) }
func (x *adrs) setChain(i uint32)        { binary.BigEndian.PutUint32(x[24:28], i) }
func (x *adrs) setTreeHeight(i uint32)   { binary.BigEndian.PutUint32(x[24:28], i) }
func (x *adrs) setHash(i uint32)         { binary.BigEndian.PutUint32(x[28:32], i) }
func (x *adrs) setTreeIndex(i uint32)    { binary.BigEndian.PutUint32(x[28:32], i) }
func (x *adrs) treeIndex() uint32        { return binary.BigEndian.Uint32(x[28:32]) }

// compressed address ADRSc (22 bytes) used by the SHA-2 instantiation
func (x *adrs) compressed(out *[22]byte) {
	out[0] = x[3]
	copy(out[1:9], x[8:16])
	out[9] = x[19]
	copy(out[10:22], x[20:32])
}

// ctx carries PK.seed and the SHA-256 state after its padded block, which
// every F, H, T and PRF call starts with.
type ctx struct {
	pkSeed []byte
	skSeed []byte
	state  []byte // marshalled SHA-256 state after PK.seed || 0^(64-n)
	h      hash.Hash
	buf    []byte
}

func newCtx(pkSeed, skSeed []byte) *ctx {
	h := sha256.New()
	var blk [64]byte
	copy(blk[:], pkSeed)
	h.Write(blk[:])
	st, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	return &ctx{pkSeed: pkSeed, skSeed: skSeed, state: st, h: sha256.New(), buf: make([]byte, 0, 32)}
}

// thash computes Trunc_n(SHA-256(PK.seed || 0^(64-n) || ADRSc || inputs...)):
// F, H, T_l and PRF of the SHA-2 instantiation for security category 1.
func (c *ctx) thash(out []byte, ad *adrs, in ...[]byte) {
	c.h.(encoding.BinaryUnmarshaler).UnmarshalBinary(c.state)
	var ac [22]byte
	ad.compressed(&ac)
	c.h.Write(ac[:])
	for _, b := range in {
		c.h.Write(b)
	}
	c.buf = c.h.Sum(c.buf[:0])
	copy(out, c.buf[:n])
}

func (c *ctx) prf(out []byte, ad *adrs) { c.thash(out, ad, c.skSeed) }

func base2b(x []byte, b, outLen int) []int {
	out := make([]int, outLen)
	in, bits, total := 0, 0, 0
	for i := range out {
		for bits < b {
			total = total<<8 | int(x[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = (total >> bits) & (1<<b - 1)
	}
	return out
}

func (c *ctx) chain(out, x []byte, i, s int, ad *adrs) {
	copy(out, x)
	for j := i; j < i+s; j++ {
		ad.setHash(uint32(j))
		c.thash(out, ad, out)
	}
}

func wotsDigits(msg []byte) []int {
	d := base2b(msg, lgw, len1)
	csum := 0
	for _, v := range d {
		csum += w - 1 - v
	}
	csum <<= (8 - (len2*lgw)%8) % 8
	cb := []byte{byte(csum >> 8), byte(csum)}
	return append(d, base2b(cb, lgw, len2)...)
}

func (c *ctx) wotsSK(out []byte, ad *adrs, i int) {
	sk := *ad
	sk.setTypeAndClear(wotsPRF)
	sk.setKeyPair(ad.keyPair())
	sk.setChain(uint32(i))
	c.prf(out, &sk)
}

func (c *ctx) wotsPKFromChains(out []byte, ad *adrs, tmp []byte) {
	pk := *ad
	pk.setTypeAndClear(wotsPK)
	pk.setKeyPair(ad.keyPair())
	c.thash(out, &pk, tmp)
}

func (c *ctx) wotsPKGen(out []byte, ad *adrs) {
	tmp := make([]byte, wlen*n)
	sk := make([]byte, n)
	for i := 0; i < wlen; i++ {
		c.wotsSK(sk, ad, i)
		ad.setChain(uint32(i))
		c.chain(tmp[i*n:(i+1)*n], sk, 0, w-1, ad)
	}
	c.wotsPKFromChains(out, ad, tmp)
}

func (c *ctx) wotsSign(sig, msg []byte, ad *adrs) {
	sk := make([]byte, n)
	for i, v := range wotsDigits(msg) {
		c.wotsSK(sk, ad, i)
		ad.setChain(uint32(i))
		c.chain(sig[i*n:(i+1)*n], sk, 0, v, ad)
	}
}

func (c *ctx) wotsPKFromSig(out, sig, msg []byte, ad *adrs) {
	tmp := make([]byte, wlen*n)
	for i, v := range wotsDigits(msg) {
		ad.setChain(uint32(i))
		c.chain(tmp[i*n:(i+1)*n], sig[i*n:(i+1)*n], v, w-1-v, ad)
	}
	c.wotsPKFromChains(out, ad, tmp)
}

func (c *ctx) xmssNode(out []byte, i, z uint32, ad *adrs) {
	if z == 0 {
		ad.setTypeAndClear(wotsHash)
		ad.setKeyPair(i)
		c.wotsPKGen(out, ad)
		return
	}
	var lr [2 * n]byte
	c.xmssNode(lr[:n], 2*i, z-1, ad)
	c.xmssNode(lr[n:], 2*i+1, z-1, ad)
	ad.setTypeAndClear(tree)
	ad.setTreeHeight(z)
	ad.setTreeIndex(i)
	c.thash(out, ad, lr[:])
}

const xmssSigSize = (wlen + hp) * n

func (c *ctx) xmssSign(sig, msg []byte, idx uint32, ad *adrs) {
	auth := sig[wlen*n:]
	for j := uint32(0); j < hp; j++ {
		c.xmssNode(auth[j*n:(j+1)*n], (idx>>j)^1, j, ad)
	}
	ad.setTypeAndClear(wotsHash)
	ad.setKeyPair(idx)
	c.wotsSign(sig[:wlen*n], msg, ad)
}

func (c *ctx) xmssPKFromSig(out []byte, idx uint32, sig, msg []byte, ad *adrs) {
	ad.setTypeAndClear(wotsHash)
	ad.setKeyPair(idx)
	node := make([]byte, n)
	c.wotsPKFromSig(node, sig[:wlen*n], msg, ad)
	auth := sig[wlen*n:]
	ad.setTypeAndClear(tree)
	ad.setTreeIndex(idx)
	var buf [2 * n]byte
	for j := uint32(0); j < hp; j++ {
		ad.setTreeHeight(j + 1)
		if (idx>>j)&1 == 0 {
			ad.setTreeIndex(ad.treeIndex() / 2)
			copy(buf[:n], node)
			copy(buf[n:], auth[j*n:(j+1)*n])
		} else {
			ad.setTreeIndex((ad.treeIndex() - 1) / 2)
			copy(buf[:n], auth[j*n:(j+1)*n])
			copy(buf[n:], node)
		}
		c.thash(node, ad, buf[:])
	}
	copy(out, node)
}

func (c *ctx) htSign(sig, msg []byte, idxTree uint64, idxLeaf uint32) {
	var ad adrs
	ad.setTree(idxTree)
	c.xmssSign(sig[:xmssSigSize], msg, idxLeaf, &ad)
	root := make([]byte, n)
	c.xmssPKFromSig(root, idxLeaf, sig[:xmssSigSize], msg, &ad)
	for j := 1; j < d; j++ {
		idxLeaf = uint32(idxTree & (1<<hp - 1))
		idxTree >>= hp
		ad = adrs{}
		ad.setLayer(uint32(j))
		ad.setTree(idxTree)
		s := sig[j*xmssSigSize : (j+1)*xmssSigSize]
		c.xmssSign(s, root, idxLeaf, &ad)
		if j < d-1 {
			c.xmssPKFromSig(root, idxLeaf, s, root, &ad)
		}
	}
}

func (c *ctx) htVerify(msg, sig []byte, idxTree uint64, idxLeaf uint32, pkRoot []byte) bool {
	var ad adrs
	ad.setTree(idxTree)
	node := make([]byte, n)
	c.xmssPKFromSig(node, idxLeaf, sig[:xmssSigSize], msg, &ad)
	for j := 1; j < d; j++ {
		idxLeaf = uint32(idxTree & (1<<hp - 1))
		idxTree >>= hp
		ad = adrs{}
		ad.setLayer(uint32(j))
		ad.setTree(idxTree)
		c.xmssPKFromSig(node, idxLeaf, sig[j*xmssSigSize:(j+1)*xmssSigSize], node, &ad)
	}
	return subtle.ConstantTimeCompare(node, pkRoot) == 1
}

func (c *ctx) forsSK(out []byte, ad *adrs, idx uint32) {
	sk := *ad
	sk.setTypeAndClear(forsPRF)
	sk.setKeyPair(ad.keyPair())
	sk.setTreeIndex(idx)
	c.prf(out, &sk)
}

func (c *ctx) forsNode(out []byte, i, z uint32, ad *adrs) {
	if z == 0 {
		sk := make([]byte, n)
		c.forsSK(sk, ad, i)
		ad.setTreeHeight(0)
		ad.setTreeIndex(i)
		c.thash(out, ad, sk)
		return
	}
	var lr [2 * n]byte
	c.forsNode(lr[:n], 2*i, z-1, ad)
	c.forsNode(lr[n:], 2*i+1, z-1, ad)
	ad.setTreeHeight(z)
	ad.setTreeIndex(i)
	c.thash(out, ad, lr[:])
}

const forsSigSize = k * (1 + a) * n

func (c *ctx) forsSign(sig, md []byte, ad *adrs) {
	for i, v := range base2b(md, a, k) {
		part := sig[i*(1+a)*n : (i+1)*(1+a)*n]
		c.forsSK(part[:n], ad, uint32(i<<a+v))
		for j := 0; j < a; j++ {
			s := (v >> j) ^ 1
			c.forsNode(part[(1+j)*n:(2+j)*n], uint32(i<<(a-j)+s), uint32(j), ad)
		}
	}
}

func (c *ctx) forsPKFromSig(out, sig, md []byte, ad *adrs) {
	roots := make([]byte, k*n)
	var buf [2 * n]byte
	for i, v := range base2b(md, a, k) {
		part := sig[i*(1+a)*n : (i+1)*(1+a)*n]
		node := roots[i*n : (i+1)*n]
		ad.setTreeHeight(0)
		ad.setTreeIndex(uint32(i<<a + v))
		c.thash(node, ad, part[:n])
		for j := 0; j < a; j++ {
			auth := part[(1+j)*n : (2+j)*n]
			ad.setTreeHeight(uint32(j + 1))
			if (v>>j)&1 == 0 {
				ad.setTreeIndex(ad.treeIndex() / 2)
				copy(buf[:n], node)
				copy(buf[n:], auth)
			} else {
				ad.setTreeIndex((ad.treeIndex() - 1) / 2)
				copy(buf[:n], auth)
				copy(buf[n:], node)
			}
			c.thash(node, ad, buf[:])
		}
	}
	pk := *ad
	pk.setTypeAndClear(forsRoots)
	pk.setKeyPair(ad.keyPair())
	c.thash(out, &pk, roots)
}

// hMsg is MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m).
func hMsg(r, pkSeed, pkRoot, msg []byte) []byte {
	h := sha256.New()
	h.Write(r)
	h.Write(pkSeed)
	h.Write(pkRoot)
	h.Write(msg)
	inner := h.Sum(nil)
	seed := append(append(append([]byte{}, r...), pkSeed...), inner...)
	var out []byte
	for ctr := uint32(0); len(out) < m; ctr++ {
		h.Reset()
		h.Write(seed)
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], ctr)
		h.Write(cb[:])
		out = h.Sum(out)
	}
	return out[:m]
}

func prfMsg(skPRF, optRand, msg []byte) []byte {
	mac := hmac.New(sha256.New, skPRF)
	mac.Write(optRand)
	mac.Write(msg)
	return mac.Sum(nil)[:n]
}

func splitDigest(dg []byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	md = dg[:21]
	var t uint64
	for _, b := range dg[21:28] {
		t = t<<8 | uint64(b)
	}
	idxTree = t & (1<<(hTot-hp) - 1)
	idxLeaf = uint32(binary.BigEndian.Uint16(dg[28:30])) & (1<<hp - 1)
	return
}

// KeyFromSeed derives a key pair from SK.seed || SK.prf || PK.seed (48 bytes):
// slh_keygen_internal.
func KeyFromSeed(seed []byte) (priv, pub []byte, err error) {
	if len(seed) != SeedSize {
		return nil, nil, errors.New("slhdsa: graine de 48 octets attendue")
	}
	skSeed, skPRF, pkSeed := seed[:n], seed[n:2*n], seed[2*n:]
	c := newCtx(pkSeed, skSeed)
	var ad adrs
	ad.setLayer(d - 1)
	root := make([]byte, n)
	c.xmssNode(root, 0, hp, &ad)
	priv = append(append(append(append([]byte{}, skSeed...), skPRF...), pkSeed...), root...)
	return priv, append([]byte{}, priv[2*n:]...), nil
}

// GenerateKey creates a key pair from the system random source.
func GenerateKey() (priv, pub []byte, err error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	return KeyFromSeed(seed)
}

// SignInternal is slh_sign_internal: addRnd nil gives the deterministic variant.
func SignInternal(priv, msg, addRnd []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, errors.New("slhdsa: clé privée de 64 octets attendue")
	}
	skSeed, skPRF, pkSeed, pkRoot := priv[:n], priv[n:2*n], priv[2*n:3*n], priv[3*n:]
	if addRnd == nil {
		addRnd = pkSeed
	}
	sig := make([]byte, SignatureSize)
	r := prfMsg(skPRF, addRnd, msg)
	copy(sig, r)
	md, idxTree, idxLeaf := splitDigest(hMsg(r, pkSeed, pkRoot, msg))
	c := newCtx(pkSeed, skSeed)
	var ad adrs
	ad.setTree(idxTree)
	ad.setTypeAndClear(forsTree)
	ad.setKeyPair(idxLeaf)
	fs := sig[n : n+forsSigSize]
	c.forsSign(fs, md, &ad)
	pkFors := make([]byte, n)
	c.forsPKFromSig(pkFors, fs, md, &ad)
	c.htSign(sig[n+forsSigSize:], pkFors, idxTree, idxLeaf)
	return sig, nil
}

// VerifyInternal is slh_verify_internal.
func VerifyInternal(pub, msg, sig []byte) bool {
	if len(pub) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	pkSeed, pkRoot := pub[:n], pub[n:]
	r := sig[:n]
	md, idxTree, idxLeaf := splitDigest(hMsg(r, pkSeed, pkRoot, msg))
	c := newCtx(pkSeed, nil)
	var ad adrs
	ad.setTree(idxTree)
	ad.setTypeAndClear(forsTree)
	ad.setKeyPair(idxLeaf)
	pkFors := make([]byte, n)
	c.forsPKFromSig(pkFors, sig[n:n+forsSigSize], md, &ad)
	return c.htVerify(pkFors, sig[n+forsSigSize:], idxTree, idxLeaf, pkRoot)
}

func wrap(msg, context []byte) ([]byte, error) {
	if len(context) > 255 {
		return nil, errors.New("slhdsa: contexte de plus de 255 octets")
	}
	return append(append([]byte{0, byte(len(context))}, context...), msg...), nil
}

// Sign is the "pure" slh_sign of FIPS 205 (randomised, hedged).
func Sign(priv, msg, context []byte) ([]byte, error) {
	mp, err := wrap(msg, context)
	if err != nil {
		return nil, err
	}
	rnd := make([]byte, n)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	return SignInternal(priv, mp, rnd)
}

// Verify is the "pure" slh_verify of FIPS 205.
func Verify(pub, msg, context, sig []byte) bool {
	mp, err := wrap(msg, context)
	if err != nil {
		return false
	}
	return VerifyInternal(pub, mp, sig)
}

// SignWithRandomness is Sign with caller-supplied randomness (tests, vectors).
func SignWithRandomness(priv, msg, context, addRnd []byte) ([]byte, error) {
	mp, err := wrap(msg, context)
	if err != nil {
		return nil, err
	}
	return SignInternal(priv, mp, addRnd)
}
