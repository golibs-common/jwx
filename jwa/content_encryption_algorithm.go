package jwa

// ContentEncryptionAlgorithm represents the algorithms for Content Encryption
type ContentEncryptionAlgorithm string

const (
	A128CBC_HS256 ContentEncryptionAlgorithm = "A128CBC-HS256" // AES_128_CBC_HMAC_SHA_256
	A192CBC_HS384 ContentEncryptionAlgorithm = "A192CBC-HS384" // AES_192_CBC_HMAC_SHA_384
	A256CBC_HS512 ContentEncryptionAlgorithm = "A256CBC-HS512" // AES_256_CBC_HMAC_SHA_512

	A128GCM ContentEncryptionAlgorithm = "A128GCM" // AES GCM using 128-bit key
	A192GCM ContentEncryptionAlgorithm = "A192GCM" // AES GCM using 192-bit key
	A256GCM ContentEncryptionAlgorithm = "A256GCM" // AES GCM using 256-bit key
)

func (alg ContentEncryptionAlgorithm) IsSupported() bool {
	switch alg {
	case A128CBC_HS256, A192CBC_HS384, A256CBC_HS512,
		A128GCM, A192GCM, A256GCM:
		return true
	default:
		return false
	}
}

// String returns the string representation of the algorithm
func (algo ContentEncryptionAlgorithm) String() string {
	return string(algo)
}
