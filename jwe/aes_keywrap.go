package jwe

import (
	"crypto/aes"
	"errors"

	"github.com/golibs-common/jwx/jwa"
)

// AESKeyWrap implements AES Key Wrap key encryption (RFC 3394)
type AESKeyWrap struct {
	keySize int
	alg     jwa.KeyEncryptionAlgorithm
}

// NewAESKeyWrap creates a new AES Key Wrap encryptor
func NewAESKeyWrap(alg jwa.KeyEncryptionAlgorithm) (*AESKeyWrap, error) {
	var keySize int

	switch alg {
	case jwa.A128KW:
		keySize = 16
	case jwa.A192KW:
		keySize = 24
	case jwa.A256KW:
		keySize = 32
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &AESKeyWrap{
		keySize: keySize,
		alg:     alg,
	}, nil
}

// Algorithm returns the key encryption algorithm
func (ae *AESKeyWrap) Algorithm() jwa.KeyEncryptionAlgorithm {
	return ae.alg
}

// Default initial value for AES Key Wrap
var defaultIV = []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

// Encrypt encrypts a key using AES Key Wrap
func (ae *AESKeyWrap) Encrypt(cek []byte, header *Header, key interface{}) ([]byte, error) {
	kek, ok := key.([]byte)
	if !ok {
		return nil, ErrInvalidKey
	}

	if len(kek) != ae.keySize {
		return nil, errors.New("invalid key size")
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	// Implementation of RFC 3394 key wrapping
	n := len(cek)
	if n%8 != 0 {
		return nil, errors.New("invalid input length")
	}

	// Initialize variables
	a := make([]byte, 8)
	copy(a, defaultIV)
	r := make([][]byte, n/8)
	for i := 0; i < n/8; i++ {
		r[i] = make([]byte, 8)
		copy(r[i], cek[i*8:(i+1)*8])
	}

	// Calculate intermediate values
	for j := 0; j < 6; j++ {
		for i := 0; i < len(r); i++ {
			t := make([]byte, 16)
			copy(t, a)
			copy(t[8:], r[i])

			block.Encrypt(t, t)

			copy(a, t[:8])
			for k := 0; k < 8; k++ {
				a[7-k] ^= byte((j*len(r)+i+1)>>(k*8)) & 0xFF
			}
			copy(r[i], t[8:])
		}
	}

	// Output the results
	out := make([]byte, n+8)
	copy(out, a)
	for i := 0; i < len(r); i++ {
		copy(out[(i+1)*8:], r[i])
	}

	return out, nil
}

// Decrypt decrypts a key using AES Key Wrap
func (ae *AESKeyWrap) Decrypt(encryptedKey []byte, header *Header, key interface{}) ([]byte, error) {
	kek, ok := key.([]byte)
	if !ok {
		return nil, ErrInvalidKey
	}

	if len(kek) != ae.keySize {
		return nil, errors.New("invalid key size")
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	// Implementation of RFC 3394 key unwrapping
	n := len(encryptedKey)
	if n < 16 || n%8 != 0 {
		return nil, errors.New("invalid input length")
	}

	// Initialize variables
	a := make([]byte, 8)
	copy(a, encryptedKey[:8])
	r := make([][]byte, (n-8)/8)
	for i := 0; i < len(r); i++ {
		r[i] = make([]byte, 8)
		copy(r[i], encryptedKey[(i+1)*8:(i+2)*8])
	}

	// Calculate intermediate values
	for j := 5; j >= 0; j-- {
		for i := len(r) - 1; i >= 0; i-- {
			for k := 0; k < 8; k++ {
				a[7-k] ^= byte((j*len(r)+i+1)>>(k*8)) & 0xFF
			}

			t := make([]byte, 16)
			copy(t, a)
			copy(t[8:], r[i])

			block.Decrypt(t, t)

			copy(a, t[:8])
			copy(r[i], t[8:])
		}
	}

	// Verify the initial value
	for i := 0; i < 8; i++ {
		if a[i] != defaultIV[i] {
			return nil, errors.New("key unwrap authentication failed")
		}
	}

	// Output the results
	out := make([]byte, n-8)
	for i := 0; i < len(r); i++ {
		copy(out[i*8:], r[i])
	}

	return out, nil
}
