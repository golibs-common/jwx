package jwx

import (
	"github.com/golibs-common/jwx/jwa"
	"github.com/golibs-common/jwx/jwt"
)

var sharedJWT *jwt.JWT = jwt.NewJWT()

func SetSigningKeys(privateKey interface{}, alg jwa.SignatureAlgorithm) error {
	return sharedJWT.SetSigningKeys(privateKey, alg)
}

func SetEncryptionKeys(privateKey interface{},
	alg jwa.KeyEncryptionAlgorithm, enc jwa.ContentEncryptionAlgorithm) error {
	return sharedJWT.SetEncryptionKeys(privateKey, alg, enc)
}

func GenerateToken(claims jwt.Claims) (string, error) {
	return sharedJWT.GenerateToken(claims)
}

func ParseToken(tokenString string, claims jwt.Claims) error {
	return sharedJWT.ParseToken(tokenString, claims)
}

func SigningAlgorithm() jwa.SignatureAlgorithm {
	return sharedJWT.SigningAlgorithm()
}

func EncryptionAlgorithm() (jwa.KeyEncryptionAlgorithm, jwa.ContentEncryptionAlgorithm) {
	return sharedJWT.EncryptionAlgorithm()
}
