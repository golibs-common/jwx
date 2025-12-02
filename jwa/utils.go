package jwa

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
)

func DecodeBase64(base64String string) ([]byte, error) {
	bytes, err := base64.StdEncoding.DecodeString(base64String)
	if err != nil {
		return nil, err
	}
	return bytes, nil
}

func ReadRSAPrivateKeyFromBase64(base64KeyString string) (*rsa.PrivateKey, error) {
	// 1. Decode the Base64 string into DER bytes
	derBytes, err := base64.StdEncoding.DecodeString(base64KeyString)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	// 2. Wrap the DER bytes in a PEM block structure
	// This helps standard libraries parse the key type (PKCS#1 or PKCS#8)
	pemBlock, _ := pem.Decode(derBytes)
	if pemBlock == nil {
		pemBlock = &pem.Block{
			Type:  "RSA PRIVATE KEY", // Can also be "PRIVATE KEY" for PKCS#8
			Bytes: derBytes,
		}
	}

	// 3. Encode the PEM block into bytes (optional, but a common intermediary step)
	pemBytes := pem.EncodeToMemory(pemBlock)
	if pemBytes == nil {
		return nil, fmt.Errorf("failed to encode PEM block")
	}

	// 4. Parse the private key from the PEM bytes
	// The standard library's ParsePKCS1PrivateKey or ParsePKCS8PrivateKey can work
	// The x509.ParsePKCS1PrivateKey function is appropriate for "RSA PRIVATE KEY" type
	privateKey, err := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	if err != nil {
		// If it's not PKCS#1, try PKCS#8 (type "PRIVATE KEY")
		keyInterface, errPKCS8 := x509.ParsePKCS8PrivateKey(pemBlock.Bytes)
		if errPKCS8 != nil {
			return nil, fmt.Errorf("failed to parse RSA private key (PKCS#1 and PKCS#8): %w", errPKCS8)
		}
		var ok bool
		privateKey, ok = keyInterface.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("parsed key is not RSA private key")
		}
	}

	return privateKey, nil
}

func ReadECDSAPrivateKeyFromBase64(base64KeyString string) (*ecdsa.PrivateKey, error) {
	// 1. Decode the Base64 string into DER bytes
	derBytes, err := base64.StdEncoding.DecodeString(base64KeyString)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	// The key might be raw DER or wrapped in PEM headers.
	// Try parsing as raw ECPrivateKey or PKCS#8
	privateKey, err := x509.ParseECPrivateKey(derBytes)
	if err == nil {
		return privateKey, nil
	}

	// If that fails, it might be a PKCS#8 encoded key
	keyInterface, err := x509.ParsePKCS8PrivateKey(derBytes)
	if err == nil {
		var ok bool
		privateKey, ok = keyInterface.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("parsed key is not an ECDSA private key")
		}
		return privateKey, nil
	}

	return nil, fmt.Errorf("failed to parse ECDSA private key: %w", err)
}
