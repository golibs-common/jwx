package jwe

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/golibs-common/jwx/jwa"
)

var (
	ErrInvalidFormat = errors.New("invalid JWE format")
	ErrInvalidHeader = errors.New("invalid JWE header")
	ErrInvalidKey    = errors.New("invalid encryption key")
)

// Header represents the JWE Header
type Header struct {
	Algorithm   string   `json:"alg"`            // Key encryption algorithm
	Enc         string   `json:"enc"`            // Content encryption algorithm
	KeyID       string   `json:"kid,omitempty"`  // Key ID
	Type        string   `json:"typ,omitempty"`  // Type
	ContentType string   `json:"cty,omitempty"`  // Content type
	Zip         string   `json:"zip,omitempty"`  // Compression algorithm
	Critical    []string `json:"crit,omitempty"` // Critical headers
}

// Recipient represents a recipient of the encrypted content
type Recipient struct {
	Header       Header // Per-recipient header
	EncryptedKey []byte // Encrypted content encryption key
}

// Encrypted represents a JWE encrypted content
type Encrypted struct {
	Protected  Header      // Protected header
	Recipients []Recipient // Recipients
	IV         []byte      // Initialization vector
	Ciphertext []byte      // Encrypted content
	Tag        []byte      // Authentication tag
	AAD        []byte      // Additional authenticated data
}

// KeyEncryptor handles the encryption of the content encryption key
type KeyEncryptor interface {
	// Encrypt encrypts the content encryption key for a recipient
	Encrypt(cek []byte, header *Header, key interface{}) ([]byte, error)

	// Decrypt decrypts the encrypted content encryption key
	Decrypt(encryptedKey []byte, header *Header, key interface{}) ([]byte, error)

	// Algorithm returns the key encryption algorithm
	Algorithm() jwa.KeyEncryptionAlgorithm
}

// ContentEncryptor handles the encryption of the content
type ContentEncryptor interface {
	// Encrypt encrypts the content
	Encrypt(cek, plaintext, aad []byte) (ciphertext, tag []byte, err error)

	// Decrypt decrypts the content
	Decrypt(cek, ciphertext, aad, tag []byte) ([]byte, error)

	// GenerateKey generates a new content encryption key
	GenerateKey() ([]byte, error)

	// Algorithm returns the content encryption algorithm
	Algorithm() jwa.ContentEncryptionAlgorithm

	// IVSize returns the size of the initialization vector
	IVSize() int
}

// ParseCompact parses a JWE in compact serialization format
func ParseCompact(token string) (*Encrypted, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return nil, ErrInvalidFormat
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidHeader
	}

	var header Header
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, ErrInvalidHeader
	}

	encryptedKey, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid encrypted key")
	}

	iv, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid iv")
	}

	ciphertext, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, errors.New("invalid ciphertext")
	}

	tag, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, errors.New("invalid authentication tag")
	}

	return &Encrypted{
		Protected: header,
		Recipients: []Recipient{{
			Header:       header,
			EncryptedKey: encryptedKey,
		}},
		IV:         iv,
		Ciphertext: ciphertext,
		Tag:        tag,
		AAD:        []byte(parts[0]),
	}, nil
}

// CompactSerialize creates the compact serialization of a JWE
func (e *Encrypted) CompactSerialize() (string, error) {
	if len(e.Recipients) != 1 {
		return "", errors.New("compact serialization requires exactly one recipient")
	}

	headerBytes, err := json.Marshal(e.Protected)
	if err != nil {
		return "", err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerBytes)
	encodedKey := base64.RawURLEncoding.EncodeToString(e.Recipients[0].EncryptedKey)
	encodedIV := base64.RawURLEncoding.EncodeToString(e.IV)
	encodedCiphertext := base64.RawURLEncoding.EncodeToString(e.Ciphertext)
	encodedTag := base64.RawURLEncoding.EncodeToString(e.Tag)

	return strings.Join([]string{
		encodedHeader,
		encodedKey,
		encodedIV,
		encodedCiphertext,
		encodedTag,
	}, "."), nil
}

// Encrypt encrypts the content using the specified encryptors and key
func Encrypt(plaintext []byte, keyEncryptor KeyEncryptor, contentEncryptor ContentEncryptor, key interface{}) (*Encrypted, error) {
	// Generate content encryption key
	cek, err := contentEncryptor.GenerateKey()
	if err != nil {
		return nil, err
	}

	// Create protected header
	header := Header{
		Algorithm: string(keyEncryptor.Algorithm()),
		Enc:       string(contentEncryptor.Algorithm()),
	}

	// Encrypt the CEK
	encryptedKey, err := keyEncryptor.Encrypt(cek, &header, key)
	if err != nil {
		return nil, err
	}

	// Marshal the protected header
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerBytes)

	// Encrypt the content
	ciphertext, tag, err := contentEncryptor.Encrypt(cek, plaintext, []byte(encodedHeader))
	if err != nil {
		return nil, err
	}

	return &Encrypted{
		Protected: header,
		Recipients: []Recipient{{
			Header:       header,
			EncryptedKey: encryptedKey,
		}},
		IV:         ciphertext[:contentEncryptor.IVSize()],
		Ciphertext: ciphertext[contentEncryptor.IVSize():],
		Tag:        tag,
		AAD:        []byte(encodedHeader),
	}, nil
}

// Decrypt decrypts the content using the specified decryptors and key
func (e *Encrypted) Decrypt(keyEncryptor KeyEncryptor, contentEncryptor ContentEncryptor, key interface{}) ([]byte, error) {
	if len(e.Recipients) != 1 {
		return nil, errors.New("only one recipient is supported")
	}

	// Decrypt the CEK
	cek, err := keyEncryptor.Decrypt(e.Recipients[0].EncryptedKey, &e.Protected, key)
	if err != nil {
		return nil, err
	}

	// Combine IV and ciphertext
	fullCiphertext := make([]byte, len(e.IV)+len(e.Ciphertext))
	copy(fullCiphertext, e.IV)
	copy(fullCiphertext[len(e.IV):], e.Ciphertext)

	// Decrypt the content
	return contentEncryptor.Decrypt(cek, fullCiphertext, e.AAD, e.Tag)
}
