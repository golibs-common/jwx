package jws

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"

	"github.com/golibs-common/jwx/jwa"
)

// HMACSigner implements HMAC-based signing
type HMACSigner struct {
	hash func() hash.Hash
	alg  jwa.SignatureAlgorithm
}

// NewHMACSigner creates a new HMAC signer for the specified algorithm
func NewHMACSigner(alg jwa.SignatureAlgorithm) (*HMACSigner, error) {
	var h func() hash.Hash

	switch alg {
	case jwa.HS256:
		h = sha256.New
	case jwa.HS384:
		h = sha512.New384
	case jwa.HS512:
		h = sha512.New
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &HMACSigner{
		hash: h,
		alg:  alg,
	}, nil
}

// Algorithm returns the signing algorithm
func (s *HMACSigner) Algorithm() jwa.SignatureAlgorithm {
	return s.alg
}

// Sign creates a signature using HMAC
func (s *HMACSigner) Sign(header Header, payload []byte, key interface{}) ([]byte, error) {
	keyBytes, ok := key.([]byte)
	if !ok {
		return nil, ErrInvalidKey
	}

	h := hmac.New(s.hash, keyBytes)
	h.Write([]byte(header.Algorithm))
	h.Write([]byte("."))
	h.Write(payload)

	return h.Sum(nil), nil
}

// Verify validates an HMAC signature
func (s *HMACSigner) Verify(header Header, payload []byte, signature []byte, key interface{}) error {
	expectedSignature, err := s.Sign(header, payload, key)
	if err != nil {
		return err
	}

	if !hmac.Equal(signature, expectedSignature) {
		return errors.New("invalid signature")
	}

	return nil
}
