package jws

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/golibs-common/jwx/jwa"
)

var (
	ErrInvalidFormat = errors.New("invalid JWS format")
	ErrInvalidHeader = errors.New("invalid JWS header")
	ErrInvalidKey    = errors.New("invalid key for signing method")
)

// Header represents the JOSE Header in a JWS
type Header struct {
	Algorithm              string   `json:"alg"`                // The cryptographic algorithm used to secure the JWS
	Type                   string   `json:"typ,omitempty"`      // Type of the JWS
	ContentType            string   `json:"cty,omitempty"`      // Content type of the secured content
	KeyID                  string   `json:"kid,omitempty"`      // Key ID used to determine which key was used
	X509URL                string   `json:"x5u,omitempty"`      // URL for the X.509 public key certificate
	X509CertChain          []string `json:"x5c,omitempty"`      // X.509 certificate chain
	X509CertThumbprint     string   `json:"x5t,omitempty"`      // X.509 certificate SHA-1 thumbprint
	X509CertThumbprintS256 string   `json:"x5t#S256,omitempty"` // X.509 certificate SHA-256 thumbprint
	Critical               []string `json:"crit,omitempty"`     // Critical headers that must be understood
}

// Token represents a JWS token
type Token struct {
	Header    Header // JOSE Header
	Payload   []byte // The message to be secured
	Signature []byte // The digital signature or MAC value
}

// Signer represents a JWS signing method
type Signer interface {
	// Sign creates a JWS signature
	Sign(header Header, payload []byte, key interface{}) ([]byte, error)

	// Verify validates a JWS signature
	Verify(header Header, payload []byte, signature []byte, key interface{}) error

	// Algorithm returns the signing algorithm
	Algorithm() jwa.SignatureAlgorithm
}

// ParseCompact parses a JWS in compact serialization format
func ParseCompact(token string) (*Token, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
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

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid payload")
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid signature")
	}

	return &Token{
		Header:    header,
		Payload:   payload,
		Signature: signature,
	}, nil
}

// CompactSerialize creates the compact serialization of a JWS
func (t *Token) CompactSerialize() (string, error) {
	headerBytes, err := json.Marshal(t.Header)
	if err != nil {
		return "", err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerBytes)
	encodedPayload := base64.RawURLEncoding.EncodeToString(t.Payload)
	encodedSignature := base64.RawURLEncoding.EncodeToString(t.Signature)

	return strings.Join([]string{
		encodedHeader,
		encodedPayload,
		encodedSignature,
	}, "."), nil
}

// NewToken creates a new JWS token with the specified header and payload
func NewToken(header Header, payload []byte) *Token {
	return &Token{
		Header:  header,
		Payload: payload,
	}
}

// Sign signs the token using the specified signer and key
func (t *Token) Sign(signer Signer, key interface{}) error {
	signature, err := signer.Sign(t.Header, t.Payload, key)
	if err != nil {
		return err
	}
	t.Signature = signature
	return nil
}

// Verify verifies the token's signature using the specified signer and key
func (t *Token) Verify(signer Signer, key interface{}) error {
	return signer.Verify(t.Header, t.Payload, t.Signature, key)
}
