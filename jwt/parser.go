package jwt

import (
	"errors"

	"github.com/golibs-common/jwx/jwa"
	"github.com/golibs-common/jwx/jwe"
	"github.com/golibs-common/jwx/jws"
)

// Parser helps parse and validate JWT tokens
type Parser struct {
	verifyKey  interface{}
	decryptKey interface{}
}

// NewParser creates a new JWT parser
func NewParser() *Parser {
	return &Parser{}
}

// VerificationKey sets the key for signature verification
func (p *Parser) VerificationKey(key interface{}) *Parser {
	p.verifyKey = key
	return p
}

// DecryptionKey sets the key for decryption
func (p *Parser) DecryptionKey(key interface{}) *Parser {
	p.decryptKey = key
	return p
}

// Parse parses and validates a JWT token
func (p *Parser) Parse(tokenString string, claims Claims) error {
	// First try to parse as JWS
	if p.verifyKey != nil {
		token, err := jws.ParseCompact(tokenString)
		if err == nil {
			// Determine the algorithm from the header
			alg := jwa.SignatureAlgorithm(token.Header.Algorithm)
			signer, err := createSigner(alg)
			if err != nil {
				return err
			}

			// Verify the signature
			if err := token.Verify(signer, p.verifyKey); err != nil {
				return err
			}

			// If we have a decryption key, try to decrypt the payload
			if p.decryptKey != nil {
				// Decrypt the payload
				decrypted, err := decrypt(string(token.Payload), p.decryptKey)
				if err != nil {
					return err
				}
				token.Payload = decrypted
			}

			// Parse the claims
			return ParseClaims(token.Payload, claims)
		}
	}

	// If no signature or signature verification failed, try parsing as JWE
	if p.decryptKey != nil {
		decrypted, err := decrypt(tokenString, p.decryptKey)
		if err != nil {
			return err
		}

		// Parse the claims
		return ParseClaims(decrypted, claims)
	}

	return ErrInvalidToken
}

func decrypt(content string, key interface{}) ([]byte, error) {
	if key == nil {
		return nil, errors.New("decrypt key is not set")
	}

	encrypted, err := jwe.ParseCompact(content)
	if err != nil {
		return nil, err
	}

	// Extract encryption algorithms from header
	keyAlg := jwa.KeyEncryptionAlgorithm(encrypted.Protected.Algorithm)
	encAlg := jwa.ContentEncryptionAlgorithm(encrypted.Protected.Enc)

	// Create decryptors
	keyEncryptor, err := createKeyEncryptor(keyAlg)
	if err != nil {
		return nil, err
	}

	contentEncryptor, err := createContentEncryptor(encAlg)
	if err != nil {
		return nil, err
	}

	// Decrypt the payload
	return encrypted.Decrypt(keyEncryptor, contentEncryptor, key)
}
