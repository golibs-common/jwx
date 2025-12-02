package jwe

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"hash"

	"github.com/golibs-common/jwx/jwa"
)

// RSAEncryptor implements RSA key encryption
type RSAEncryptor struct {
	hash func() hash.Hash
	alg  jwa.KeyEncryptionAlgorithm
}

// NewRSAEncryptor creates a new RSA key encryptor
func NewRSAEncryptor(alg jwa.KeyEncryptionAlgorithm) (*RSAEncryptor, error) {
	var h func() hash.Hash

	switch alg {
	case jwa.RSA1_5:
		h = sha1.New
	case jwa.RSA_OAEP:
		h = sha256.New
	default:
		return nil, errors.New("unsupported algorithm")
	}

	return &RSAEncryptor{
		hash: h,
		alg:  alg,
	}, nil
}

// Algorithm returns the key encryption algorithm
func (re *RSAEncryptor) Algorithm() jwa.KeyEncryptionAlgorithm {
	return re.alg
}

// Encrypt encrypts the content encryption key using RSA
func (re *RSAEncryptor) Encrypt(cek []byte, header *Header, key interface{}) ([]byte, error) {
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, ErrInvalidKey
	}

	switch re.alg {
	case jwa.RSA1_5:
		return rsa.EncryptPKCS1v15(rand.Reader, publicKey, cek)
	case jwa.RSA_OAEP:
		return rsa.EncryptOAEP(re.hash(), rand.Reader, publicKey, cek, nil)
	default:
		return nil, errors.New("unsupported algorithm")
	}
}

// Decrypt decrypts the encrypted content encryption key using RSA
func (re *RSAEncryptor) Decrypt(encryptedKey []byte, header *Header, key interface{}) ([]byte, error) {
	privateKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrInvalidKey
	}

	switch re.alg {
	case jwa.RSA1_5:
		return rsa.DecryptPKCS1v15(rand.Reader, privateKey, encryptedKey)
	case jwa.RSA_OAEP:
		return rsa.DecryptOAEP(re.hash(), rand.Reader, privateKey, encryptedKey, nil)
	default:
		return nil, errors.New("unsupported algorithm")
	}
}
