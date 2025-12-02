package jwe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/golibs-common/jwx/jwa"
)

// AESCBCHMAC implements AES-CBC-HMAC-SHA content encryption
type AESCBCHMAC struct {
	keySize    int
	macKeySize int
	encKeySize int
	tagSize    int
	hashFunc   func() hash.Hash
	alg        jwa.ContentEncryptionAlgorithm
}

// NewAESCBCHMAC creates a new AES-CBC-HMAC-SHA content encryptor
func NewAESCBCHMAC(alg jwa.ContentEncryptionAlgorithm) (*AESCBCHMAC, error) {
	var keySize, macKeySize, encKeySize, tagSize int
	var hashFunc func() hash.Hash

	switch alg {
	case jwa.A128CBC_HS256:
		// AES-128-CBC + HMAC-SHA-256
		encKeySize = 16 // 128 bits for AES
		macKeySize = 16 // 128 bits for HMAC
		keySize = 32    // Total 256 bits
		tagSize = 16    // 128 bits authentication tag
		hashFunc = sha256.New
	case jwa.A192CBC_HS384:
		// AES-192-CBC + HMAC-SHA-384
		encKeySize = 24 // 192 bits for AES
		macKeySize = 24 // 192 bits for HMAC
		keySize = 48    // Total 384 bits
		tagSize = 24    // 192 bits authentication tag
		hashFunc = sha512.New384
	case jwa.A256CBC_HS512:
		// AES-256-CBC + HMAC-SHA-512
		encKeySize = 32 // 256 bits for AES
		macKeySize = 32 // 256 bits for HMAC
		keySize = 64    // Total 512 bits
		tagSize = 32    // 256 bits authentication tag
		hashFunc = sha512.New
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &AESCBCHMAC{
		keySize:    keySize,
		macKeySize: macKeySize,
		encKeySize: encKeySize,
		tagSize:    tagSize,
		hashFunc:   hashFunc,
		alg:        alg,
	}, nil
}

// Algorithm returns the content encryption algorithm
func (ae *AESCBCHMAC) Algorithm() jwa.ContentEncryptionAlgorithm {
	return ae.alg
}

// GenerateKey generates a new content encryption key
func (ae *AESCBCHMAC) GenerateKey() ([]byte, error) {
	key := make([]byte, ae.keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// IVSize returns the size of the initialization vector
func (ae *AESCBCHMAC) IVSize() int {
	return aes.BlockSize // 16 bytes for AES
}

// Encrypt encrypts the content using AES-CBC-HMAC-SHA
func (ae *AESCBCHMAC) Encrypt(cek, plaintext, aad []byte) ([]byte, []byte, error) {
	if len(cek) != ae.keySize {
		return nil, nil, errors.New("invalid key size")
	}

	// Split the key into MAC and encryption keys
	macKey := cek[:ae.macKeySize]
	encKey := cek[ae.macKeySize:]

	// Generate IV
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}

	// Apply PKCS7 padding
	paddedPlaintext := pkcs7Pad(plaintext, aes.BlockSize)

	// Encrypt using AES-CBC
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, nil, err
	}

	ciphertext := make([]byte, len(paddedPlaintext))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, paddedPlaintext)

	// Prepend IV to ciphertext
	ciphertextWithIV := append(iv, ciphertext...)

	// Compute authentication tag
	tag, err := ae.computeAuthTag(macKey, aad, ciphertextWithIV)
	if err != nil {
		return nil, nil, err
	}

	return ciphertextWithIV, tag, nil
}

// Decrypt decrypts the content using AES-CBC-HMAC-SHA
func (ae *AESCBCHMAC) Decrypt(cek, ciphertext, aad, tag []byte) ([]byte, error) {
	if len(cek) != ae.keySize {
		return nil, errors.New("invalid key size")
	}

	if len(ciphertext) < aes.BlockSize {
		return nil, errors.New("ciphertext too short")
	}

	// Split the key into MAC and encryption keys
	macKey := cek[:ae.macKeySize]
	encKey := cek[ae.macKeySize:]

	// Verify authentication tag
	expectedTag, err := ae.computeAuthTag(macKey, aad, ciphertext)
	if err != nil {
		return nil, err
	}

	if !hmac.Equal(tag, expectedTag) {
		return nil, errors.New("authentication failed: invalid tag")
	}

	// Extract IV and ciphertext
	iv := ciphertext[:aes.BlockSize]
	ciphertextData := ciphertext[aes.BlockSize:]

	// Decrypt using AES-CBC
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}

	if len(ciphertextData)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext is not a multiple of block size")
	}

	plaintext := make([]byte, len(ciphertextData))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertextData)

	// Remove PKCS7 padding
	plaintext, err = pkcs7Unpad(plaintext, aes.BlockSize)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// computeAuthTag computes the authentication tag using HMAC
func (ae *AESCBCHMAC) computeAuthTag(macKey, aad, ciphertext []byte) ([]byte, error) {
	// Compute AAD length in bits as 64-bit big-endian integer
	aadLen := make([]byte, 8)
	binary.BigEndian.PutUint64(aadLen, uint64(len(aad)*8))

	// Compute HMAC over AAD || IV || Ciphertext || AAD Length
	h := hmac.New(ae.hashFunc, macKey)
	h.Write(aad)
	h.Write(ciphertext)
	h.Write(aadLen)

	// Truncate to the specified tag size
	fullTag := h.Sum(nil)
	return fullTag[:ae.tagSize], nil
}

// pkcs7Pad applies PKCS7 padding to the data
func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padText := make([]byte, padding)
	for i := range padText {
		padText[i] = byte(padding)
	}
	return append(data, padText...)
}

// pkcs7Unpad removes PKCS7 padding from the data
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("invalid padding: empty data")
	}

	if len(data)%blockSize != 0 {
		return nil, errors.New("invalid padding: data length is not a multiple of block size")
	}

	padding := int(data[len(data)-1])
	if padding > blockSize || padding == 0 {
		return nil, errors.New("invalid padding: padding value out of range")
	}

	// Verify all padding bytes are correct
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, errors.New("invalid padding: incorrect padding bytes")
		}
	}

	return data[:len(data)-padding], nil
}
