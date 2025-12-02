package jwk

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
)

// RSAKey represents an RSA key as a JWK
type RSAKey struct {
	HeaderParameters
	N  string `json:"n"`            // Modulus
	E  string `json:"e"`            // Public Exponent
	D  string `json:"d,omitempty"`  // Private Exponent
	P  string `json:"p,omitempty"`  // First Prime Factor
	Q  string `json:"q,omitempty"`  // Second Prime Factor
	Dp string `json:"dp,omitempty"` // First Factor CRT Exponent
	Dq string `json:"dq,omitempty"` // Second Factor CRT Exponent
	Qi string `json:"qi,omitempty"` // First CRT Coefficient
}

// NewRSAPublicKey creates a new RSA public key
func NewRSAPublicKey(key *rsa.PublicKey) (*RSAKey, error) {
	if key == nil {
		return nil, errors.New("nil key")
	}

	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())

	return &RSAKey{
		HeaderParameters: HeaderParameters{
			KeyType: KeyTypeRSA,
		},
		N: n,
		E: e,
	}, nil
}

// NewRSAPrivateKey creates a new RSA private key
func NewRSAPrivateKey(key *rsa.PrivateKey) (*RSAKey, error) {
	if key == nil {
		return nil, errors.New("nil key")
	}

	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
	d := base64.RawURLEncoding.EncodeToString(key.D.Bytes())
	p := base64.RawURLEncoding.EncodeToString(key.Primes[0].Bytes())
	q := base64.RawURLEncoding.EncodeToString(key.Primes[1].Bytes())
	dp := base64.RawURLEncoding.EncodeToString(key.Precomputed.Dp.Bytes())
	dq := base64.RawURLEncoding.EncodeToString(key.Precomputed.Dq.Bytes())
	qi := base64.RawURLEncoding.EncodeToString(key.Precomputed.Qinv.Bytes())

	return &RSAKey{
		HeaderParameters: HeaderParameters{
			KeyType: KeyTypeRSA,
		},
		N:  n,
		E:  e,
		D:  d,
		P:  p,
		Q:  q,
		Dp: dp,
		Dq: dq,
		Qi: qi,
	}, nil
}

// Implementation of Key interface

func (k *RSAKey) GetKeyType() KeyType {
	return k.KeyType
}

func (k *RSAKey) GetKeyID() string {
	return k.KeyID
}

func (k *RSAKey) GetAlgorithm() string {
	return k.Algorithm
}

func (k *RSAKey) GetKeyUse() KeyUse {
	return k.KeyUse
}

func (k *RSAKey) GetKeyOps() []KeyOperation {
	return k.KeyOps
}

func (k *RSAKey) GetX509URL() string {
	return k.X509URL
}

func (k *RSAKey) GetX509CertChain() []*x509.Certificate {
	var certs []*x509.Certificate
	for _, certStr := range k.X509CertChain {
		certBytes, err := base64.StdEncoding.DecodeString(certStr)
		if err != nil {
			continue
		}
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	return certs
}

func (k *RSAKey) GetX509CertThumbprint() string {
	return k.X509CertThumbprint
}

func (k *RSAKey) GetX509CertThumbprintS256() string {
	return k.X509CertThumbprintS256
}

func (k *RSAKey) IsPrivate() bool {
	return k.D != ""
}

func (k *RSAKey) PublicKey() (Key, error) {
	if !k.IsPrivate() {
		return k, nil
	}
	return &RSAKey{
		HeaderParameters: k.HeaderParameters,
		N:                k.N,
		E:                k.E,
	}, nil
}

func (k *RSAKey) Materialize() (interface{}, error) {
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("invalid modulus: %v", err)
	}

	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("invalid public exponent: %v", err)
	}

	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(n),
		E: int(new(big.Int).SetBytes(e).Int64()),
	}

	if !k.IsPrivate() {
		return pub, nil
	}

	d, err := base64.RawURLEncoding.DecodeString(k.D)
	if err != nil {
		return nil, fmt.Errorf("invalid private exponent: %v", err)
	}

	p, err := base64.RawURLEncoding.DecodeString(k.P)
	if err != nil {
		return nil, fmt.Errorf("invalid first prime factor: %v", err)
	}

	q, err := base64.RawURLEncoding.DecodeString(k.Q)
	if err != nil {
		return nil, fmt.Errorf("invalid second prime factor: %v", err)
	}

	return &rsa.PrivateKey{
		PublicKey: *pub,
		D:         new(big.Int).SetBytes(d),
		Primes: []*big.Int{
			new(big.Int).SetBytes(p),
			new(big.Int).SetBytes(q),
		},
	}, nil
}
