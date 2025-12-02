package jwa

import (
	"crypto"
	"crypto/rsa"
	"fmt"
)

// KeyEncryptionAlgorithm represents the algorithms for Key Encryption
type KeyEncryptionAlgorithm string

const (
	// RSA key encryption algorithms
	RSA1_5   KeyEncryptionAlgorithm = "RSA1_5"   // RSAES-PKCS1-v1_5
	RSA_OAEP KeyEncryptionAlgorithm = "RSA-OAEP" // RSAES OAEP using default parameters

	// AES key encryption algorithms
	A128KW KeyEncryptionAlgorithm = "A128KW" // AES Key Wrap with default initial value using 128-bit key
	A192KW KeyEncryptionAlgorithm = "A192KW" // AES Key Wrap with default initial value using 192-bit key
	A256KW KeyEncryptionAlgorithm = "A256KW" // AES Key Wrap with default initial value using 256-bit key

	// Direct key encryption
	DIR KeyEncryptionAlgorithm = "dir" // Direct use of a shared symmetric key
)

// PublicKeyFromPrivate generates a public key from the given private key based on the key encryption algorithm.
// Returns an error if the key type doesn't match the algorithm.
func (alg KeyEncryptionAlgorithm) PublicKeyFromPrivate(privateKey crypto.PrivateKey) (crypto.PublicKey, error) {
	switch alg {
	case RSA1_5, RSA_OAEP:
		// RSA key encryption algorithms
		rsaPriv, ok := privateKey.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("algorithm %s requires RSA private key, got %T", alg, privateKey)
		}
		return &rsaPriv.PublicKey, nil

	case A128KW, A192KW, A256KW, DIR:
		// AES key wrap and direct encryption use symmetric keys, no public key generation
		return crypto.PublicKey(privateKey), nil

	default:
		return nil, fmt.Errorf("unsupported key encryption algorithm: %s", alg)
	}
}

func (alg KeyEncryptionAlgorithm) PrivateKeyFromBase64(base64Key string) (crypto.PrivateKey, error) {
	if alg.IsRSA() {
		return ReadRSAPrivateKeyFromBase64(base64Key)
	} else {
		return DecodeBase64(base64Key)
	}
}

func (alg KeyEncryptionAlgorithm) IsSupported() bool {
	switch alg {
	case RSA1_5, RSA_OAEP, A128KW, A192KW, A256KW, DIR:
		return true
	default:
		return false
	}
}

func (alg KeyEncryptionAlgorithm) IsSymmetric() bool {
	return alg == A128KW || alg == A192KW || alg == A256KW
}

func (alg KeyEncryptionAlgorithm) IsRSA() bool {
	return alg == RSA1_5 || alg == RSA_OAEP
}

// String returns the string representation of the algorithm
func (algo KeyEncryptionAlgorithm) String() string {
	return string(algo)
}
