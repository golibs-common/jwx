package jwa

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
)

// SignatureAlgorithm represents the algorithms used for signing and verifying
type SignatureAlgorithm string

const (
	NoSignature SignatureAlgorithm = "none"

	// HMAC signing algorithms
	HS256 SignatureAlgorithm = "HS256" // HMAC using SHA-256
	HS384 SignatureAlgorithm = "HS384" // HMAC using SHA-384
	HS512 SignatureAlgorithm = "HS512" // HMAC using SHA-512

	// RSA signing algorithms
	RS256 SignatureAlgorithm = "RS256" // RSASSA-PKCS1-v1_5 using SHA-256
	RS384 SignatureAlgorithm = "RS384" // RSASSA-PKCS1-v1_5 using SHA-384
	RS512 SignatureAlgorithm = "RS512" // RSASSA-PKCS1-v1_5 using SHA-512

	// RSA PSS signing algorithms
	PS256 SignatureAlgorithm = "PS256" // RSASSA-PSS using SHA-256 and MGF1 with SHA-256
	PS384 SignatureAlgorithm = "PS384" // RSASSA-PSS using SHA-384 and MGF1 with SHA-384
	PS512 SignatureAlgorithm = "PS512" // RSASSA-PSS using SHA-512 and MGF1 with SHA-512

	// ECDSA signing algorithms
	ES256 SignatureAlgorithm = "ES256" // ECDSA using P-256 and SHA-256
	ES384 SignatureAlgorithm = "ES384" // ECDSA using P-384 and SHA-384
	ES512 SignatureAlgorithm = "ES512" // ECDSA using P-521 and SHA-512
)

// PublicKeyFromPrivate generates a public key from the given private key based on the signature algorithm.
// Returns an error if the key type doesn't match the algorithm.
func (alg SignatureAlgorithm) PublicKeyFromPrivate(privateKey crypto.PrivateKey) (crypto.PublicKey, error) {
	switch alg {
	case HS256, HS384, HS512:
		// HMAC algorithms use symmetric keys, no public key generation
		return crypto.PublicKey(privateKey), nil

	case NoSignature:
		return nil, fmt.Errorf("algorithm %s does not use keys", alg)

	case RS256, RS384, RS512, PS256, PS384, PS512:
		// RSA algorithms
		rsaPriv, ok := privateKey.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("algorithm %s requires RSA private key, got %T", alg, privateKey)
		}
		return &rsaPriv.PublicKey, nil

	case ES256, ES384, ES512:
		// ECDSA algorithms
		ecdsaPriv, ok := privateKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("algorithm %s requires ECDSA private key, got %T", alg, privateKey)
		}
		return &ecdsaPriv.PublicKey, nil

	default:
		return nil, fmt.Errorf("unsupported signature algorithm: %s", alg)
	}
}

func (alg SignatureAlgorithm) PrivateKeyFromBase64(base64Key string) (crypto.PrivateKey, error) {
	if alg == NoSignature {
		return nil, nil
	} else if alg.IsRSA() {
		return ReadRSAPrivateKeyFromBase64(base64Key)
	} else if alg.IsECDSA() {
		return ReadECDSAPrivateKeyFromBase64(base64Key)
	} else {
		return DecodeBase64(base64Key)
	}
}

func (alg SignatureAlgorithm) IsSupported() bool {
	switch alg {
	case NoSignature, HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512:
		return true
	default:
		return false
	}
}

// IsHMAC returns true if the algorithm is an HMAC algorithm
func (alg SignatureAlgorithm) IsHMAC() bool {
	switch alg {
	case HS256, HS384, HS512:
		return true
	default:
		return false
	}
}

// IsRSA returns true if the algorithm is an RSA algorithm
func (alg SignatureAlgorithm) IsRSA() bool {
	switch alg {
	case RS256, RS384, RS512, PS256, PS384, PS512:
		return true
	default:
		return false
	}
}

// IsECDSA returns true if the algorithm is an ECDSA algorithm
func (alg SignatureAlgorithm) IsECDSA() bool {
	switch alg {
	case ES256, ES384, ES512:
		return true
	default:
		return false
	}
}

// String returns the string representation of the algorithm
func (alg SignatureAlgorithm) String() string {
	return string(alg)
}
