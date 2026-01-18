package jwt

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"

	jwtV5 "github.com/golang-jwt/jwt/v5"
)

type Options struct {
	signingMethod jwtV5.SigningMethod
	keyFunc       jwtV5.Keyfunc
}

type Option func(d *Options)

// WithSigningMethod set signing method
func WithSigningMethod(alg string) Option {
	return func(o *Options) {
		o.signingMethod = jwtV5.GetSigningMethod(alg)
	}
}

// WithKey set key (for HMAC algorithms like HS256)
func WithKey(key []byte) Option {
	return func(o *Options) {
		o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
			return key, nil
		}
	}
}

// WithRSAPrivateKey set RSA private key for signing (for RS256, RS384, RS512)
func WithRSAPrivateKey(privateKeyPEM []byte) Option {
	return func(o *Options) {
		privateKey, err := parseRSAPrivateKeyFromPEM(privateKeyPEM)
		if err != nil {
			// Store the error in a closure to be returned when keyFunc is called
			o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
				return nil, err
			}
			return
		}
		o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
			return privateKey, nil
		}
	}
}

// WithRSAPublicKey set RSA public key for verification (for RS256, RS384, RS512)
func WithRSAPublicKey(publicKeyPEM []byte) Option {
	return func(o *Options) {
		publicKey, err := parseRSAPublicKeyFromPEM(publicKeyPEM)
		if err != nil {
			// Store the error in a closure to be returned when keyFunc is called
			o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
				return nil, err
			}
			return
		}
		o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
			return publicKey, nil
		}
	}
}

// WithRSAKeyPair set RSA key pair for both signing and verification
// Uses private key for signing and automatically derives public key for verification
func WithRSAKeyPair(privateKeyPEM []byte) Option {
	return func(o *Options) {
		privateKey, err := parseRSAPrivateKeyFromPEM(privateKeyPEM)
		if err != nil {
			o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
				return nil, err
			}
			return
		}
		o.keyFunc = func(token *jwtV5.Token) (interface{}, error) {
			// For signing, return private key; for verification, return public key
			if token.Method.Alg()[:2] == "RS" {
				// Check if we're signing (no signature yet) or verifying
				if len(token.Signature) == 0 {
					return privateKey, nil
				}
				return &privateKey.PublicKey, nil
			}
			return privateKey, nil
		}
	}
}

// parseRSAPrivateKeyFromPEM parses PEM encoded RSA private key
func parseRSAPrivateKeyFromPEM(key []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("failed to parse PEM block containing the private key")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		// Try PKCS8 format
		keyInterface, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		var ok bool
		privateKey, ok = keyInterface.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an RSA private key")
		}
	}

	return privateKey, nil
}

// parseRSAPublicKeyFromPEM parses PEM encoded RSA public key
func parseRSAPublicKeyFromPEM(key []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("failed to parse PEM block containing the public key")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	rsaPublicKey, ok := publicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}

	return rsaPublicKey, nil
}
