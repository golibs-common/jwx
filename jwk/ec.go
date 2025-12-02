package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
)

// ECKey represents an Elliptic Curve key as a JWK
type ECKey struct {
	HeaderParameters
	Curve string `json:"crv"`         // Curve name (P-256, P-384, P-521)
	X     string `json:"x"`           // X Coordinate
	Y     string `json:"y"`           // Y Coordinate
	D     string `json:"d,omitempty"` // Private key
}

// Supported elliptic curves
const (
	P256 = "P-256" // NIST P-256 curve
	P384 = "P-384" // NIST P-384 curve
	P521 = "P-521" // NIST P-521 curve
)

// getCurve returns the elliptic.Curve instance for the given curve name
func getCurve(name string) (elliptic.Curve, error) {
	switch name {
	case P256:
		return elliptic.P256(), nil
	case P384:
		return elliptic.P384(), nil
	case P521:
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported curve: %s", name)
	}
}

// getCurveName returns the curve name for the given elliptic.Curve
func getCurveName(curve elliptic.Curve) (string, error) {
	switch curve {
	case elliptic.P256():
		return P256, nil
	case elliptic.P384():
		return P384, nil
	case elliptic.P521():
		return P521, nil
	default:
		return "", errors.New("unsupported curve")
	}
}

// NewECPublicKey creates a new EC public key
func NewECPublicKey(key *ecdsa.PublicKey) (*ECKey, error) {
	if key == nil {
		return nil, errors.New("nil key")
	}

	curveName, err := getCurveName(key.Curve)
	if err != nil {
		return nil, err
	}

	return &ECKey{
		HeaderParameters: HeaderParameters{
			KeyType: KeyTypeEC,
		},
		Curve: curveName,
		X:     base64.RawURLEncoding.EncodeToString(key.X.Bytes()),
		Y:     base64.RawURLEncoding.EncodeToString(key.Y.Bytes()),
	}, nil
}

// NewECPrivateKey creates a new EC private key
func NewECPrivateKey(key *ecdsa.PrivateKey) (*ECKey, error) {
	if key == nil {
		return nil, errors.New("nil key")
	}

	curveName, err := getCurveName(key.Curve)
	if err != nil {
		return nil, err
	}

	return &ECKey{
		HeaderParameters: HeaderParameters{
			KeyType: KeyTypeEC,
		},
		Curve: curveName,
		X:     base64.RawURLEncoding.EncodeToString(key.X.Bytes()),
		Y:     base64.RawURLEncoding.EncodeToString(key.Y.Bytes()),
		D:     base64.RawURLEncoding.EncodeToString(key.D.Bytes()),
	}, nil
}

// Implementation of Key interface

func (k *ECKey) GetKeyType() KeyType {
	return k.KeyType
}

func (k *ECKey) GetKeyID() string {
	return k.KeyID
}

func (k *ECKey) GetAlgorithm() string {
	return k.Algorithm
}

func (k *ECKey) GetKeyUse() KeyUse {
	return k.KeyUse
}

func (k *ECKey) GetKeyOps() []KeyOperation {
	return k.KeyOps
}

func (k *ECKey) GetX509URL() string {
	return k.X509URL
}

func (k *ECKey) GetX509CertChain() []*x509.Certificate {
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

func (k *ECKey) GetX509CertThumbprint() string {
	return k.X509CertThumbprint
}

func (k *ECKey) GetX509CertThumbprintS256() string {
	return k.X509CertThumbprintS256
}

func (k *ECKey) IsPrivate() bool {
	return k.D != ""
}

func (k *ECKey) PublicKey() (Key, error) {
	if !k.IsPrivate() {
		return k, nil
	}
	return &ECKey{
		HeaderParameters: k.HeaderParameters,
		Curve:            k.Curve,
		X:                k.X,
		Y:                k.Y,
	}, nil
}

func (k *ECKey) Materialize() (interface{}, error) {
	curve, err := getCurve(k.Curve)
	if err != nil {
		return nil, err
	}

	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("invalid x coordinate: %v", err)
	}

	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("invalid y coordinate: %v", err)
	}

	pub := &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}

	if !k.IsPrivate() {
		return pub, nil
	}

	d, err := base64.RawURLEncoding.DecodeString(k.D)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %v", err)
	}

	return &ecdsa.PrivateKey{
		PublicKey: *pub,
		D:         new(big.Int).SetBytes(d),
	}, nil
}
