package jws

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"

	"github.com/golibs-common/jwx/jwa"
)

// RSASigner implements RSA-based signing
type RSASigner struct {
	hash     func() hash.Hash
	hashType crypto.Hash
	alg      jwa.SignatureAlgorithm
	opts     *rsa.PSSOptions // nil for PKCS1v15
}

// NewRSASigner creates a new RSA signer for the specified algorithm
func NewRSASigner(alg jwa.SignatureAlgorithm) (*RSASigner, error) {
	var h func() hash.Hash
	var ht crypto.Hash
	var opts *rsa.PSSOptions

	switch alg {
	case jwa.RS256:
		h = sha256.New
		ht = crypto.SHA256
	case jwa.RS384:
		h = sha512.New384
		ht = crypto.SHA384
	case jwa.RS512:
		h = sha512.New
		ht = crypto.SHA512
	case jwa.PS256:
		h = sha256.New
		ht = crypto.SHA256
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
	case jwa.PS384:
		h = sha512.New384
		ht = crypto.SHA384
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
	case jwa.PS512:
		h = sha512.New
		ht = crypto.SHA512
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &RSASigner{
		hash:     h,
		hashType: ht,
		alg:      alg,
		opts:     opts,
	}, nil
}

// Algorithm returns the signing algorithm
func (s *RSASigner) Algorithm() jwa.SignatureAlgorithm {
	return s.alg
}

// Sign creates a signature using RSA
func (s *RSASigner) Sign(header Header, payload []byte, key interface{}) ([]byte, error) {
	privateKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrInvalidKey
	}

	h := s.hash()
	h.Write([]byte(header.Algorithm))
	h.Write([]byte("."))
	h.Write(payload)
	hashed := h.Sum(nil)

	if s.opts != nil {
		return rsa.SignPSS(rand.Reader, privateKey, s.hashType, hashed, s.opts)
	}
	return rsa.SignPKCS1v15(rand.Reader, privateKey, s.hashType, hashed)
}

// Verify validates an RSA signature
func (s *RSASigner) Verify(header Header, payload []byte, signature []byte, key interface{}) error {
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return ErrInvalidKey
	}

	h := s.hash()
	h.Write([]byte(header.Algorithm))
	h.Write([]byte("."))
	h.Write(payload)
	hashed := h.Sum(nil)

	if s.opts != nil {
		return rsa.VerifyPSS(publicKey, s.hashType, hashed, signature, s.opts)
	}
	return rsa.VerifyPKCS1v15(publicKey, s.hashType, hashed, signature)
}
