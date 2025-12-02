package jwk

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
)

// SymmetricKey represents a symmetric key as a JWK
type SymmetricKey struct {
	HeaderParameters
	K string `json:"k"` // Key value
}

// NewSymmetricKey creates a new symmetric key
func NewSymmetricKey(key []byte) (*SymmetricKey, error) {
	if len(key) == 0 {
		return nil, errors.New("empty key")
	}

	return &SymmetricKey{
		HeaderParameters: HeaderParameters{
			KeyType: KeyTypeOct,
		},
		K: base64.RawURLEncoding.EncodeToString(key),
	}, nil
}

// Implementation of Key interface

func (k *SymmetricKey) GetKeyType() KeyType {
	return k.KeyType
}

func (k *SymmetricKey) GetKeyID() string {
	return k.KeyID
}

func (k *SymmetricKey) GetAlgorithm() string {
	return k.Algorithm
}

func (k *SymmetricKey) GetKeyUse() KeyUse {
	return k.KeyUse
}

func (k *SymmetricKey) GetKeyOps() []KeyOperation {
	return k.KeyOps
}

func (k *SymmetricKey) GetX509URL() string {
	return k.X509URL
}

func (k *SymmetricKey) GetX509CertChain() []*x509.Certificate {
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

func (k *SymmetricKey) GetX509CertThumbprint() string {
	return k.X509CertThumbprint
}

func (k *SymmetricKey) GetX509CertThumbprintS256() string {
	return k.X509CertThumbprintS256
}

func (k *SymmetricKey) IsPrivate() bool {
	return true // Symmetric keys are always private
}

func (k *SymmetricKey) PublicKey() (Key, error) {
	return nil, errors.New("symmetric keys do not have public key representations")
}

func (k *SymmetricKey) Materialize() (interface{}, error) {
	return base64.RawURLEncoding.DecodeString(k.K)
}
