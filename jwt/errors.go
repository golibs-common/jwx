package jwt

import "errors"

var (
	ErrKeyNotSet             = errors.New("key not set")
	ErrInvalidKeyType        = errors.New("invalid key type")
	ErrAlgorithmNotSet       = errors.New("algorithm not set")
	ErrAlgorithmNotSupported = errors.New("algorithm not supported")
)
