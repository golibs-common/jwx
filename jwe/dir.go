
package jwe

import (
	"errors"

	"github.com/golibs-common/jwx/jwa"
)

// DIREncryptor implements direct key agreement where the shared symmetric key
// is used directly as the Content Encryption Key (CEK)
type DIREncryptor struct{}

// NewDIREncryptor creates a new DIR encryptor
func NewDIREncryptor() *DIREncryptor {
	return &DIREncryptor{}
}

// Algorithm returns the key encryption algorithm
func (d *DIREncryptor) Algorithm() jwa.KeyEncryptionAlgorithm {
	return jwa.DIR
}

// Encrypt for DIR algorithm returns an empty byte slice since the key is used directly
// The cek parameter is ignored as the key parameter itself is the CEK
func (d *DIREncryptor) Encrypt(cek []byte, header *Header, key interface{}) ([]byte, error) {
	// Validate that a key was provided
	if key == nil {
		return nil, errors.New("key cannot be nil for DIR algorithm")
	}

	// Validate that the key is a byte slice
	_, ok := key.([]byte)
	if !ok {
		return nil, ErrInvalidKey
	}

	// For DIR algorithm, no encrypted key is produced (empty byte array)
	// The key is used directly as the CEK
	return []byte{}, nil
}

// Decrypt for DIR algorithm returns the provided key directly as the CEK
// The encryptedKey parameter should be empty for DIR algorithm
func (d *DIREncryptor) Decrypt(encryptedKey []byte, header *Header, key interface{}) ([]byte, error) {
	// Validate that encryptedKey is empty (as per JWE spec for DIR)
	if len(encryptedKey) != 0 {
		return nil, errors.New("encrypted key must be empty for DIR algorithm")
	}

	// Validate that a key was provided
	if key == nil {
		return nil, errors.New("key cannot be nil for DIR algorithm")
	}

	// Validate that the key is a byte slice
	cek, ok := key.([]byte)
	if !ok {
		return nil, ErrInvalidKey
	}

	// Return the key directly as it is the CEK
	return cek, nil
}
