package jwt

import (
	"errors"

	"github.com/golibs-common/jwx/jwa"
	"github.com/golibs-common/jwx/jwe"
	"github.com/golibs-common/jwx/jws"
)

// Create a key encryptor based on the algorithm
func createKeyEncryptor(alg jwa.KeyEncryptionAlgorithm) (jwe.KeyEncryptor, error) {
	switch {
	case alg == jwa.RSA1_5 || alg == jwa.RSA_OAEP:
		return jwe.NewRSAEncryptor(alg)
	case alg == jwa.A128KW || alg == jwa.A192KW || alg == jwa.A256KW:
		return jwe.NewAESKeyWrap(alg)
	case alg == jwa.DIR:
		return jwe.NewDIREncryptor(), nil
	default:
		return nil, errors.New("unsupported algorithm. supported algorithms: RSA1_5, RSA_OAEP, A128KW, A192KW, A256KW, DIR")
	}
}

// Create a content encryptor based on the algorithm
func createContentEncryptor(alg jwa.ContentEncryptionAlgorithm) (jwe.ContentEncryptor, error) {
	switch alg {
	case jwa.A128GCM, jwa.A192GCM, jwa.A256GCM:
		return jwe.NewAESGCM(alg)
	case jwa.A128CBC_HS256, jwa.A192CBC_HS384, jwa.A256CBC_HS512:
		return jwe.NewAESCBCHMAC(alg)
	default:
		return nil, errors.New("unsupported algorithm. supported algorithms: A128GCM, A192GCM, A256GCM, A128CBC_HS256, A192CBC_HS384, A256CBC_HS512")
	}
}

// Create a signer based on the algorithm
func createSigner(alg jwa.SignatureAlgorithm) (jws.Signer, error) {
	switch {
	case alg == jwa.HS256 || alg == jwa.HS384 || alg == jwa.HS512:
		return jws.NewHMACSigner(alg)
	case alg == jwa.RS256 || alg == jwa.RS384 || alg == jwa.RS512 ||
		alg == jwa.PS256 || alg == jwa.PS384 || alg == jwa.PS512:
		return jws.NewRSASigner(alg)
	case alg == jwa.ES256 || alg == jwa.ES384 || alg == jwa.ES512:
		return jws.NewECDSASigner(alg)
	default:
		return nil, errors.New("unsupported algorithm. supported algorithms: HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512")
	}
}
