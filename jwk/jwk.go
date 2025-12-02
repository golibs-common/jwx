package jwk

import (
	"crypto/x509"
)

// KeyType represents the "kty" (key type) parameter in JWK
type KeyType string

// KeyUse represents the "use" parameter in JWK
type KeyUse string

// KeyOperation represents the "key_ops" parameter in JWK
type KeyOperation string

const (
	// Key Types
	KeyTypeRSA KeyType = "RSA"
	KeyTypeEC  KeyType = "EC"
	KeyTypeOct KeyType = "oct" // Symmetric key

	// Key Uses
	KeyUseSig KeyUse = "sig" // Digital Signature/MAC
	KeyUseEnc KeyUse = "enc" // Encryption

	// Key Operations
	KeyOpSign       KeyOperation = "sign"       // Computing digital signature or MAC
	KeyOpVerify     KeyOperation = "verify"     // Verifying digital signature or MAC
	KeyOpEncrypt    KeyOperation = "encrypt"    // Encrypting content
	KeyOpDecrypt    KeyOperation = "decrypt"    // Decrypting content
	KeyOpWrapKey    KeyOperation = "wrapKey"    // Encrypting key
	KeyOpUnwrapKey  KeyOperation = "unwrapKey"  // Decrypting key
	KeyOpDeriveKey  KeyOperation = "deriveKey"  // Deriving key
	KeyOpDeriveBits KeyOperation = "deriveBits" // Deriving bits not to be used as a key
)

// Key represents a JSON Web Key as described in RFC 7517
type Key interface {
	// GetKeyType returns the key type (kty)
	GetKeyType() KeyType

	// GetKeyID returns the key ID (kid)
	GetKeyID() string

	// GetAlgorithm returns the algorithm (alg)
	GetAlgorithm() string

	// GetKeyUse returns the key use (use)
	GetKeyUse() KeyUse

	// GetKeyOps returns the key operations (key_ops)
	GetKeyOps() []KeyOperation

	// GetX509URL returns the X.509 URL (x5u)
	GetX509URL() string

	// GetX509CertChain returns the X.509 certificate chain (x5c)
	GetX509CertChain() []*x509.Certificate

	// GetX509CertThumbprint returns the X.509 certificate SHA-1 thumbprint (x5t)
	GetX509CertThumbprint() string

	// GetX509CertThumbprintS256 returns the X.509 certificate SHA-256 thumbprint (x5t#S256)
	GetX509CertThumbprintS256() string

	// IsPrivate returns true if the key is a private key
	IsPrivate() bool

	// PublicKey returns the public key version of this key
	PublicKey() (Key, error)

	// Materialize creates a crypto.PublicKey or crypto.PrivateKey from the JWK
	Materialize() (interface{}, error)
}

// HeaderParameters represents the common JWK parameters
type HeaderParameters struct {
	KeyType                KeyType        `json:"kty"`
	KeyID                  string         `json:"kid,omitempty"`
	Algorithm              string         `json:"alg,omitempty"`
	KeyUse                 KeyUse         `json:"use,omitempty"`
	KeyOps                 []KeyOperation `json:"key_ops,omitempty"`
	X509URL                string         `json:"x5u,omitempty"`
	X509CertChain          []string       `json:"x5c,omitempty"`
	X509CertThumbprint     string         `json:"x5t,omitempty"`
	X509CertThumbprintS256 string         `json:"x5t#S256,omitempty"`
}
