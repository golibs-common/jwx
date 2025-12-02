package jwe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"github.com/golibs-common/jwx/jwa"
)

// AESGCM implements AES GCM content encryption
type AESGCM struct {
	keySize int
	alg     jwa.ContentEncryptionAlgorithm
}

// NewAESGCM creates a new AES GCM content encryptor
func NewAESGCM(alg jwa.ContentEncryptionAlgorithm) (*AESGCM, error) {
	var keySize int

	switch alg {
	case jwa.A128GCM:
		keySize = 16
	case jwa.A192GCM:
		keySize = 24
	case jwa.A256GCM:
		keySize = 32
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &AESGCM{
		keySize: keySize,
		alg:     alg,
	}, nil
}

// Algorithm returns the content encryption algorithm
func (ae *AESGCM) Algorithm() jwa.ContentEncryptionAlgorithm {
	return ae.alg
}

// GenerateKey generates a new content encryption key
func (ae *AESGCM) GenerateKey() ([]byte, error) {
	key := make([]byte, ae.keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// IVSize returns the size of the initialization vector
func (ae *AESGCM) IVSize() int {
	return 12 // GCM standard nonce size
}

// Encrypt encrypts the content using AES GCM
func (ae *AESGCM) Encrypt(cek, plaintext, aad []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	// Generate nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}

	// Encrypt and authenticate
	ciphertext := gcm.Seal(nonce, nonce, plaintext, aad)

	return ciphertext, ciphertext[len(ciphertext)-gcm.Overhead():], nil
}

// Decrypt decrypts the content using AES GCM
func (ae *AESGCM) Decrypt(cek, ciphertext, aad, tag []byte) ([]byte, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}

	nonce := ciphertext[:gcm.NonceSize()]
	ciphertext = ciphertext[gcm.NonceSize():]

	// Verify the authentication tag
	if len(tag) != gcm.Overhead() {
		return nil, errors.New("invalid authentication tag")
	}

	// Add the tag to the ciphertext
	ciphertext = append(ciphertext, tag...)

	// Decrypt and verify
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("decryption failed: invalid ciphertext or authentication tag")
	}

	return plaintext, nil
}
