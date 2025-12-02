package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
	"math/big"

	"github.com/golibs-common/jwx/jwa"
)

// ECDSASigner implements ECDSA-based signing
type ECDSASigner struct {
	hash     func() hash.Hash
	hashType crypto.Hash
	alg      jwa.SignatureAlgorithm
}

// NewECDSASigner creates a new ECDSA signer for the specified algorithm
func NewECDSASigner(alg jwa.SignatureAlgorithm) (*ECDSASigner, error) {
	var h func() hash.Hash
	var ht crypto.Hash

	switch alg {
	case jwa.ES256:
		h = sha256.New
		ht = crypto.SHA256
	case jwa.ES384:
		h = sha512.New384
		ht = crypto.SHA384
	case jwa.ES512:
		h = sha512.New
		ht = crypto.SHA512
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &ECDSASigner{
		hash:     h,
		hashType: ht,
		alg:      alg,
	}, nil
}

// Algorithm returns the signing algorithm
func (s *ECDSASigner) Algorithm() jwa.SignatureAlgorithm {
	return s.alg
}

// Sign creates a signature using ECDSA
func (s *ECDSASigner) Sign(header Header, payload []byte, key interface{}) ([]byte, error) {
	privateKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, ErrInvalidKey
	}

	h := s.hash()
	h.Write([]byte(header.Algorithm))
	h.Write([]byte("."))
	h.Write(payload)
	hashed := h.Sum(nil)

	r, ss, err := ecdsa.Sign(rand.Reader, privateKey, hashed)
	if err != nil {
		return nil, err
	}

	// Convert signature to format expected by JWS
	// Concatenate R and S into a single byte slice
	rBytes := r.Bytes()
	sBytes := ss.Bytes()
	keySize := (privateKey.Curve.Params().BitSize + 7) / 8

	signature := make([]byte, keySize*2)
	copy(signature[keySize-len(rBytes):keySize], rBytes)
	copy(signature[keySize*2-len(sBytes):], sBytes)

	return signature, nil
}

// Verify validates an ECDSA signature
func (s *ECDSASigner) Verify(header Header, payload []byte, signature []byte, key interface{}) error {
	publicKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return ErrInvalidKey
	}

	h := s.hash()
	h.Write([]byte(header.Algorithm))
	h.Write([]byte("."))
	h.Write(payload)
	hashed := h.Sum(nil)

	keySize := (publicKey.Curve.Params().BitSize + 7) / 8
	if len(signature) != keySize*2 {
		return errors.New("invalid signature length")
	}

	r := new(big.Int).SetBytes(signature[:keySize])
	ss := new(big.Int).SetBytes(signature[keySize:])

	if !ecdsa.Verify(publicKey, hashed, r, ss) {
		return errors.New("invalid signature")
	}

	return nil
}
