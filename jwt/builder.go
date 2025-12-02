package jwt

import (
	"encoding/json"
	"errors"

	"github.com/golibs-common/jwx/jwa"
	"github.com/golibs-common/jwx/jwe"
	"github.com/golibs-common/jwx/jws"
)

// Builder helps construct JWT tokens
type Builder struct {
	signKey    interface{}
	signAlg    jwa.SignatureAlgorithm
	encryptKey interface{}
	encryptAlg jwa.KeyEncryptionAlgorithm
	encryptEnc jwa.ContentEncryptionAlgorithm
}

// NewBuilder creates a new JWT builder
func NewBuilder() *Builder {
	return &Builder{}
}

// SignatureKey sets the key and algorithm for signing
func (b *Builder) SignatureKey(key interface{}, alg jwa.SignatureAlgorithm) *Builder {
	b.signKey = key
	b.signAlg = alg
	return b
}

// EncryptionKey sets the key and algorithms for encryption
func (b *Builder) EncryptionKey(key interface{}, alg jwa.KeyEncryptionAlgorithm, enc jwa.ContentEncryptionAlgorithm) *Builder {
	b.encryptKey = key
	b.encryptAlg = alg
	b.encryptEnc = enc
	return b
}

// Build creates a JWT with the specified claims
func (b *Builder) Build(claims Claims) (string, error) {
	if b.signKey == nil && b.encryptKey == nil {
		return "", errors.New("either signing or encryption key must be provided")
	}

	// Marshal claims to JSON
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	// If encryption is requested, encrypt the claims first
	if b.encryptKey != nil {
		// Create encryptors
		keyEncryptor, err := createKeyEncryptor(b.encryptAlg)
		if err != nil {
			return "", err
		}

		contentEncryptor, err := createContentEncryptor(b.encryptEnc)
		if err != nil {
			return "", err
		}

		// Encrypt the payload
		encrypted, err := jwe.Encrypt(payload, keyEncryptor, contentEncryptor, b.encryptKey)
		if err != nil {
			return "", err
		}

		// Get the compact form of the encrypted payload
		encryptedStr, err := encrypted.CompactSerialize()
		if err != nil {
			return "", err
		}
		payload = []byte(encryptedStr)
	}

	// If signing is requested, sign the payload
	if b.signKey != nil {
		// Create signer
		signer, err := createSigner(b.signAlg)
		if err != nil {
			return "", err
		}

		// Create token
		token := jws.NewToken(jws.Header{
			Algorithm: string(b.signAlg),
			Type:      "JWT",
		}, payload)

		// Sign the token
		if err := token.Sign(signer, b.signKey); err != nil {
			return "", err
		}

		// Get the compact form
		return token.CompactSerialize()
	} else {
		return string(payload), nil
	}
}
