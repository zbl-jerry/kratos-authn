# RS256 JWT Implementation

This document describes the RS256 (RSA Signature with SHA-256) implementation for JWT authentication in kratos-authn.

## Overview

RS256 is an asymmetric algorithm that uses a private/public key pair:
- **Private Key**: Used to sign JWT tokens
- **Public Key**: Used to verify JWT tokens

This is different from HS256 (HMAC) which uses the same symmetric key for both signing and verification.

## Key Generation

RSA key pairs for testing have been generated using OpenSSL:

```bash
# Generate private key (2048 bits)
openssl genrsa -out testdata/rs256_private.pem 2048

# Extract public key from private key
openssl rsa -in testdata/rs256_private.pem -pubout -out testdata/rs256_public.pem
```

## Usage Examples

### 1. Token Generation with Private Key

```go
package main

import (
    "fmt"
    "os"

    "github.com/tx7do/kratos-authn/engine"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
    // Load RSA private key
    privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
    if err != nil {
        panic(err)
    }

    // Create authenticator with RS256 and private key
    auth, err := jwt.NewAuthenticator(
        jwt.WithSigningMethod("RS256"),
        jwt.WithRSAPrivateKey(privateKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // Create claims
    claims := engine.AuthClaims{
        engine.ClaimFieldSubject: "user123",
        engine.ClaimFieldScope:   []string{"read", "write"},
    }

    // Generate JWT token
    token, err := auth.CreateIdentity(claims)
    if err != nil {
        panic(err)
    }

    fmt.Println("Generated Token:", token)
}
```

### 2. Token Verification with Public Key

```go
package main

import (
    "fmt"
    "os"

    "github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
    // Load RSA public key
    publicKeyPEM, err := os.ReadFile("testdata/rs256_public.pem")
    if err != nil {
        panic(err)
    }

    // Create authenticator with RS256 and public key
    auth, err := jwt.NewAuthenticator(
        jwt.WithSigningMethod("RS256"),
        jwt.WithRSAPublicKey(publicKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // Verify token
    token := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
    claims, err := auth.AuthenticateToken(token)
    if err != nil {
        panic(err)
    }

    subject, _ := claims.GetSubject()
    fmt.Println("Subject:", subject)

    scopes, _ := claims.GetScopes()
    fmt.Println("Scopes:", scopes)
}
```

### 3. Using Key Pair for Both Signing and Verification

```go
package main

import (
    "os"

    "github.com/tx7do/kratos-authn/engine"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
    // Load RSA private key
    privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
    if err != nil {
        panic(err)
    }

    // Create authenticator with key pair (can both sign and verify)
    auth, err := jwt.NewAuthenticator(
        jwt.WithSigningMethod("RS256"),
        jwt.WithRSAKeyPair(privateKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // Sign token
    claims := engine.AuthClaims{
        engine.ClaimFieldSubject: "user123",
    }
    token, err := auth.CreateIdentity(claims)
    if err != nil {
        panic(err)
    }

    // Verify token with the same authenticator
    verifiedClaims, err := auth.AuthenticateToken(token)
    if err != nil {
        panic(err)
    }

    // Success!
    _ = verifiedClaims
}
```

## API Reference

### New Options

#### `WithRSAPrivateKey(privateKeyPEM []byte) Option`
Set RSA private key for signing tokens. Use this when you need to generate JWT tokens.

**Parameters:**
- `privateKeyPEM`: PEM-encoded RSA private key (PKCS#1 or PKCS#8 format)

**Example:**
```go
jwt.WithRSAPrivateKey(privateKeyPEM)
```

#### `WithRSAPublicKey(publicKeyPEM []byte) Option`
Set RSA public key for verifying tokens. Use this when you only need to verify JWT tokens.

**Parameters:**
- `publicKeyPEM`: PEM-encoded RSA public key

**Example:**
```go
jwt.WithRSAPublicKey(publicKeyPEM)
```

#### `WithRSAKeyPair(privateKeyPEM []byte) Option`
Set RSA key pair for both signing and verification. The public key is automatically derived from the private key.

**Parameters:**
- `privateKeyPEM`: PEM-encoded RSA private key

**Example:**
```go
jwt.WithRSAKeyPair(privateKeyPEM)
```

## Test Coverage

The implementation includes comprehensive test cases:

1. **TestRS256TokenGeneration**: Tests token generation with RS256 private key
2. **TestRS256TokenVerification**: Tests token verification with separate private/public keys
3. **TestRS256TokenWithContext**: Tests RS256 with Kratos context integration
4. **TestRS256InvalidToken**: Tests error handling for invalid tokens
5. **TestRS256WrongPublicKey**: Tests security - verifying with wrong algorithm fails
6. **TestRS256KeyPair**: Tests using key pair for both signing and verification

Run tests with:
```bash
go test -v
```

## Security Considerations

1. **Private Key Security**: Never expose or commit private keys to version control. The keys in `testdata/` are for testing only.

2. **Key Size**: Use at least 2048-bit RSA keys for production. 4096-bit keys provide better security.

3. **Algorithm Verification**: The implementation validates that the token's signing method matches the configured method to prevent algorithm substitution attacks.

4. **Separate Keys**: In production, use separate authenticators for signing (with private key) and verification (with public key) to follow the principle of least privilege.

## Key Format Support

The implementation supports both PKCS#1 and PKCS#8 formats for private keys:

- **PKCS#1**: `-----BEGIN RSA PRIVATE KEY-----`
- **PKCS#8**: `-----BEGIN PRIVATE KEY-----`

Public keys should be in PKIX format:
- **PKIX**: `-----BEGIN PUBLIC KEY-----`

## Migration from HS256 to RS256

If you're migrating from HS256 to RS256:

```go
// Before (HS256)
auth, err := jwt.NewAuthenticator(
    jwt.WithSigningMethod("HS256"),
    jwt.WithKey([]byte("secret-key")),
)

// After (RS256)
privateKeyPEM, _ := os.ReadFile("private.pem")
auth, err := jwt.NewAuthenticator(
    jwt.WithSigningMethod("RS256"),
    jwt.WithRSAPrivateKey(privateKeyPEM),
)
```

## Performance Considerations

- RS256 is computationally more expensive than HS256
- Signing with RS256 is slower than HS256
- Verification with RS256 is comparable to HS256
- Consider caching parsed keys if creating many authenticators

## Troubleshooting

### "failed to parse PEM block"
Ensure your key is in valid PEM format with proper headers.

### "not an RSA private key" / "not an RSA public key"
Verify you're loading the correct key type (private vs public) and it's an RSA key, not EC or other types.

### Token signature invalid
Ensure the private key used for signing matches the public key used for verification.
