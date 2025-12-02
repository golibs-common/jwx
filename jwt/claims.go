package jwt

import (
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrTokenExpired     = errors.New("token is expired")
	ErrTokenNotValidYet = errors.New("token not valid yet")
	ErrInvalidToken     = errors.New("invalid token")
)

// RegisteredClaims represents the standard JWT claims
type RegisteredClaims struct {
	// Issuer
	Issuer string `json:"iss,omitempty"`

	// Subject
	Subject string `json:"sub,omitempty"`

	// Audience
	Audience []string `json:"aud,omitempty"`

	// Expiration Time
	ExpiresAt *time.Time `json:"exp,omitempty"`

	// Not Before
	NotBefore *time.Time `json:"nbf,omitempty"`

	// Issued At
	IssuedAt *time.Time `json:"iat,omitempty"`

	// JWT ID
	ID string `json:"jti,omitempty"`

	// Metadata
	Metadata map[string]interface{} `json:"metadata,omitempty"`
}

// Valid validates the registered claims
func (c RegisteredClaims) Valid() error {
	now := time.Now()

	// Check expiration time
	if !c.ExpiresAt.IsZero() && now.After(*c.ExpiresAt) {
		return ErrTokenExpired
	}

	// Check not before time
	if !c.NotBefore.IsZero() && now.Before(*c.NotBefore) {
		return ErrTokenNotValidYet
	}

	return nil
}

// Claims interface for JWT claims
type Claims interface {
	Valid() error
}

// MapClaims represents claims as a map
type MapClaims map[string]interface{}

// Valid validates the map claims
func (m MapClaims) Valid() error {
	now := time.Now()

	if exp, ok := m["exp"].(float64); ok {
		if now.Unix() > int64(exp) {
			return ErrTokenExpired
		}
	}

	if nbf, ok := m["nbf"].(float64); ok {
		if now.Unix() < int64(nbf) {
			return ErrTokenNotValidYet
		}
	}

	return nil
}

// Token represents a JWT token
type Token struct {
	Raw       string // The raw token string
	Method    string // The signing/encryption method
	Header    map[string]interface{}
	Claims    Claims
	Signature []byte
	Valid     bool
}

// NewWithClaims creates a new Token with the specified signing method and claims
func NewWithClaims(method string, claims Claims) *Token {
	return &Token{
		Method: method,
		Claims: claims,
	}
}

// ParseClaims parses the claims from JSON into the provided Claims interface
func ParseClaims(data []byte, claims Claims) error {
	return json.Unmarshal(data, claims)
}
