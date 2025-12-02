package jwt

import (
	"crypto/rsa"
	"sync"

	"github.com/golibs-common/jwx/jwa"
)

type JWT struct {
	mu sync.RWMutex
	*Builder
	*Parser
}

func NewJWT() *JWT {
	return &JWT{
		Builder: NewBuilder(),
		Parser:  NewParser(),
	}
}

func (j *JWT) SigningAlgorithm() jwa.SignatureAlgorithm {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.signAlg
}

func (j *JWT) SetSigningKeys(privateKey interface{}, alg jwa.SignatureAlgorithm) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	var publicKey interface{}
	if alg != jwa.NoSignature {
		key, err := alg.PublicKeyFromPrivate(privateKey)
		if err != nil {
			return err
		}
		publicKey = key
	}

	// Validate key types based on algorithm
	switch alg {
	case jwa.HS256, jwa.HS384, jwa.HS512:
		if _, ok := privateKey.([]byte); !ok {
			return ErrInvalidKeyType
		}
	case jwa.RS256, jwa.RS384, jwa.RS512, jwa.PS256, jwa.PS384, jwa.PS512:
		if _, ok := privateKey.(*rsa.PrivateKey); !ok {
			return ErrInvalidKeyType
		}
		if _, ok := publicKey.(*rsa.PublicKey); !ok {
			return ErrInvalidKeyType
		}
	}

	j.signKey = privateKey
	j.verifyKey = publicKey
	j.signAlg = alg
	return nil
}

func (j *JWT) EncryptionAlgorithm() (jwa.KeyEncryptionAlgorithm, jwa.ContentEncryptionAlgorithm) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.encryptAlg, j.encryptEnc
}

func (j *JWT) SetEncryptionKeys(privateKey interface{}, alg jwa.KeyEncryptionAlgorithm, enc jwa.ContentEncryptionAlgorithm) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	publicKey, err := alg.PublicKeyFromPrivate(privateKey)
	if err != nil {
		return err
	}

	// Validate key types based on algorithm
	switch alg {
	case jwa.RSA1_5, jwa.RSA_OAEP:
		if _, ok := publicKey.(*rsa.PublicKey); !ok {
			return ErrInvalidKeyType
		}
		if _, ok := privateKey.(*rsa.PrivateKey); !ok {
			return ErrInvalidKeyType
		}
	case jwa.A128KW, jwa.A192KW, jwa.A256KW:
		if _, ok := publicKey.([]byte); !ok {
			return ErrInvalidKeyType
		}
		if _, ok := privateKey.([]byte); !ok {
			return ErrInvalidKeyType
		}
	}

	j.encryptKey = publicKey
	j.decryptKey = privateKey
	j.encryptAlg = alg
	j.encryptEnc = enc
	return nil
}

func (j *JWT) GenerateToken(claims Claims) (string, error) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.Builder.Build(claims)
}

func (j *JWT) ParseToken(tokenString string, claims Claims) error {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.Parser.Parse(tokenString, claims)
}
