package jwt

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-kratos/kratos/v2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/tx7do/kratos-authn/engine"
)

type headerCarrier http.Header

func (hc headerCarrier) Get(key string) string {
	return http.Header(hc).Get(key)
}

func (hc headerCarrier) Set(key, value string) {
	http.Header(hc).Set(key, value)
}

func (hc headerCarrier) Keys() []string {
	keys := make([]string, 0, len(hc))
	for k := range http.Header(hc) {
		keys = append(keys, k)
	}
	return keys
}

// Add append value to key-values pair.
func (hc headerCarrier) Add(key string, value string) {
	http.Header(hc).Add(key, value)
}

// Values returns a slice of values associated with the passed key.
func (hc headerCarrier) Values(key string) []string {
	return http.Header(hc).Values(key)
}

type myTransporter struct {
	reqHeader   headerCarrier
	replyHeader headerCarrier
}

func (t *myTransporter) Kind() transport.Kind            { return "test" }
func (t *myTransporter) Endpoint() string                { return "" }
func (t *myTransporter) Operation() string               { return "" }
func (t *myTransporter) RequestHeader() transport.Header { return t.reqHeader }
func (t *myTransporter) ReplyHeader() transport.Header   { return t.replyHeader }

func TestAuthenticator(t *testing.T) {
	ctx := context.Background()

	ctx = transport.NewServerContext(ctx, &myTransporter{reqHeader: headerCarrier{}, replyHeader: headerCarrier{}})
	ctx = transport.NewClientContext(ctx, &myTransporter{reqHeader: headerCarrier{}, replyHeader: headerCarrier{}})

	auth, err := NewAuthenticator(
		WithKey([]byte("test")),
		WithSigningMethod("HS256"),
	)
	assert.Nil(t, err)

	scopes := []string{"local:admin:user_name", "tenant:admin:user_name"}

	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "user_name",
		engine.ClaimFieldScope:   scopes,
	}

	outToken, err := auth.CreateIdentity(principal)
	assert.Nil(t, err)
	assert.Equal(t, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzY29wZSI6WyJsb2NhbDphZG1pbjp1c2VyX25hbWUiLCJ0ZW5hbnQ6YWRtaW46dXNlcl9uYW1lIl0sInN1YiI6InVzZXJfbmFtZSJ9.xIzbQbQSlzdms5ZVaHrg6pZohDlt0DTYopobUo2qqQw", outToken)

	ctx, err = auth.CreateIdentityWithContext(ctx, engine.ContextTypeKratosMetaData, principal)
	assert.Nil(t, err)

	var token string
	if header, ok := transport.FromClientContext(ctx); ok {
		str := header.RequestHeader().Get("Authorization")
		splits := strings.SplitN(str, " ", 2)
		assert.Equal(t, 2, len(splits))
		assert.Equal(t, engine.BearerWord, splits[0])
		token = str
		//fmt.Println(token)
	}

	if header, ok := transport.FromServerContext(ctx); ok {
		header.RequestHeader().Set("Authorization", token)
	}

	authToken, err := auth.Authenticate(ctx, engine.ContextTypeKratosMetaData)
	assert.Nil(t, err)

	sub, _ := authToken.GetSubject()
	assert.Equal(t, "user_name", sub)

	scopesOut, _ := authToken.GetScopes()
	assert.Equal(t, 2, len(scopesOut))
	assert.Equal(t, "local:admin:user_name", scopesOut[0])
	assert.Equal(t, "tenant:admin:user_name", scopesOut[1])
	fmt.Println(authToken)
}

// TestRS256TokenGeneration tests RS256 token generation using private key
func TestRS256TokenGeneration(t *testing.T) {
	// Load RSA private key
	privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
	require.NoError(t, err, "Failed to read private key")

	// Create authenticator with RS256 and private key for signing
	auth, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create authenticator")

	// Create test claims
	scopes := []string{"admin:read", "admin:write"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "test_user",
		engine.ClaimFieldScope:   scopes,
	}

	// Generate token
	token, err := auth.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")
	require.NotEmpty(t, token, "Token should not be empty")

	// Verify token structure (should have 3 parts separated by dots)
	parts := strings.Split(token, ".")
	assert.Equal(t, 3, len(parts), "JWT should have 3 parts")

	fmt.Printf("Generated RS256 Token: %s\n", token)
}

// TestRS256TokenVerification tests RS256 token verification using public key
func TestRS256TokenVerification(t *testing.T) {
	// Load RSA keys
	privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
	require.NoError(t, err, "Failed to read private key")

	publicKeyPEM, err := os.ReadFile("testdata/rs256_public.pem")
	require.NoError(t, err, "Failed to read public key")

	// Create authenticator for signing (with private key)
	authSigner, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create signer authenticator")

	// Create test claims
	scopes := []string{"admin:read", "admin:write", "user:profile"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "test_user_123",
		engine.ClaimFieldScope:   scopes,
	}

	// Generate token with private key
	token, err := authSigner.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")
	require.NotEmpty(t, token, "Token should not be empty")

	fmt.Printf("Generated Token: %s\n", token)

	// Create authenticator for verification (with public key)
	authVerifier, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPublicKey(publicKeyPEM),
	)
	require.NoError(t, err, "Failed to create verifier authenticator")

	// Verify token with public key
	authClaims, err := authVerifier.AuthenticateToken(token)
	require.NoError(t, err, "Failed to authenticate token")
	require.NotNil(t, authClaims, "Auth claims should not be nil")

	// Verify claims
	subject, err := authClaims.GetSubject()
	require.NoError(t, err, "Failed to get subject")
	assert.Equal(t, "test_user_123", subject, "Subject should match")

	scopesOut, err := authClaims.GetScopes()
	require.NoError(t, err, "Failed to get scopes")
	assert.Equal(t, 3, len(scopesOut), "Should have 3 scopes")
	assert.Contains(t, scopesOut, "admin:read")
	assert.Contains(t, scopesOut, "admin:write")
	assert.Contains(t, scopesOut, "user:profile")

	fmt.Printf("Verified Claims: %+v\n", authClaims)
}

// TestRS256TokenWithContext tests RS256 token generation and verification with context
func TestRS256TokenWithContext(t *testing.T) {
	ctx := context.Background()

	ctx = transport.NewServerContext(ctx, &myTransporter{reqHeader: headerCarrier{}, replyHeader: headerCarrier{}})
	ctx = transport.NewClientContext(ctx, &myTransporter{reqHeader: headerCarrier{}, replyHeader: headerCarrier{}})

	// Load RSA keys
	privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
	require.NoError(t, err, "Failed to read private key")

	publicKeyPEM, err := os.ReadFile("testdata/rs256_public.pem")
	require.NoError(t, err, "Failed to read public key")

	// Create authenticator for signing
	authSigner, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create signer authenticator")

	// Create test claims
	scopes := []string{"local:admin:user_rs256", "tenant:admin:user_rs256"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "user_rs256",
		engine.ClaimFieldScope:   scopes,
	}

	// Create identity with context
	ctx, err = authSigner.CreateIdentityWithContext(ctx, engine.ContextTypeKratosMetaData, principal)
	require.NoError(t, err, "Failed to create identity with context")

	// Extract token from context
	var tokenString string
	if header, ok := transport.FromClientContext(ctx); ok {
		str := header.RequestHeader().Get("Authorization")
		splits := strings.SplitN(str, " ", 2)
		require.Equal(t, 2, len(splits), "Authorization header should have 2 parts")
		assert.Equal(t, engine.BearerWord, splits[0], "Should use Bearer authentication")
		tokenString = str
	}

	// Set token in server context for verification
	if header, ok := transport.FromServerContext(ctx); ok {
		header.RequestHeader().Set("Authorization", tokenString)
	}

	// Create authenticator for verification
	authVerifier, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPublicKey(publicKeyPEM),
	)
	require.NoError(t, err, "Failed to create verifier authenticator")

	// Authenticate from context
	authToken, err := authVerifier.Authenticate(ctx, engine.ContextTypeKratosMetaData)
	require.NoError(t, err, "Failed to authenticate from context")
	require.NotNil(t, authToken, "Auth token should not be nil")

	// Verify subject
	sub, err := authToken.GetSubject()
	require.NoError(t, err, "Failed to get subject")
	assert.Equal(t, "user_rs256", sub, "Subject should match")

	// Verify scopes
	scopesOut, err := authToken.GetScopes()
	require.NoError(t, err, "Failed to get scopes")
	assert.Equal(t, 2, len(scopesOut), "Should have 2 scopes")
	assert.Equal(t, "local:admin:user_rs256", scopesOut[0])
	assert.Equal(t, "tenant:admin:user_rs256", scopesOut[1])

	fmt.Printf("RS256 Context Test - Claims: %+v\n", authToken)
}

// TestRS256InvalidToken tests RS256 token verification with invalid token
func TestRS256InvalidToken(t *testing.T) {
	publicKeyPEM, err := os.ReadFile("testdata/rs256_public.pem")
	require.NoError(t, err, "Failed to read public key")

	authVerifier, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPublicKey(publicKeyPEM),
	)
	require.NoError(t, err, "Failed to create verifier authenticator")

	// Test with invalid token
	invalidToken := "invalid.token.here"
	_, err = authVerifier.AuthenticateToken(invalidToken)
	assert.Error(t, err, "Should fail with invalid token")
	assert.ErrorIs(t, err, engine.ErrInvalidToken, "Should return ErrInvalidToken")
}

// TestRS256WrongPublicKey tests RS256 token verification with wrong public key
func TestRS256WrongPublicKey(t *testing.T) {
	// Generate token with the correct private key
	privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
	require.NoError(t, err, "Failed to read private key")

	authSigner, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAPrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create signer authenticator")

	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "test_user",
	}

	token, err := authSigner.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")

	// Try to verify with HS256 (wrong algorithm)
	wrongAuth, err := NewAuthenticator(
		WithSigningMethod("HS256"),
		WithKey([]byte("test_key")),
	)
	require.NoError(t, err, "Failed to create wrong authenticator")

	_, err = wrongAuth.AuthenticateToken(token)
	assert.Error(t, err, "Should fail with wrong signing method")
}

// TestRS256KeyPair tests using key pair option for both signing and verification
func TestRS256KeyPair(t *testing.T) {
	privateKeyPEM, err := os.ReadFile("testdata/rs256_private.pem")
	require.NoError(t, err, "Failed to read private key")

	// Create authenticator with key pair (can both sign and verify)
	auth, err := NewAuthenticator(
		WithSigningMethod("RS256"),
		WithRSAKeyPair(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create authenticator")

	scopes := []string{"test:scope"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "keypair_user",
		engine.ClaimFieldScope:   scopes,
	}

	// Sign token
	token, err := auth.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")
	require.NotEmpty(t, token, "Token should not be empty")

	// Verify token with the same authenticator
	authClaims, err := auth.AuthenticateToken(token)
	require.NoError(t, err, "Failed to authenticate token")

	subject, err := authClaims.GetSubject()
	require.NoError(t, err, "Failed to get subject")
	assert.Equal(t, "keypair_user", subject, "Subject should match")

	fmt.Printf("KeyPair Test - Token verified successfully\n")
}

// TestEdDSATokenGeneration tests EdDSA (Ed25519) token generation using private key
func TestEdDSATokenGeneration(t *testing.T) {
	// Load Ed25519 private key
	privateKeyPEM, err := os.ReadFile("testdata/ed25519_private.pem")
	require.NoError(t, err, "Failed to read private key")

	// Create authenticator with EdDSA and private key for signing
	auth, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create authenticator")

	// Create test claims
	scopes := []string{"admin:read", "admin:write"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "test_user_ed25519",
		engine.ClaimFieldScope:   scopes,
	}

	// Generate token
	token, err := auth.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")
	require.NotEmpty(t, token, "Token should not be empty")

	// Verify token structure (should have 3 parts separated by dots)
	parts := strings.Split(token, ".")
	assert.Equal(t, 3, len(parts), "JWT should have 3 parts")

	fmt.Printf("Generated EdDSA Token: %s\n", token)
}

// TestEdDSATokenVerification tests EdDSA token verification using public key
func TestEdDSATokenVerification(t *testing.T) {
	// Load Ed25519 keys
	privateKeyPEM, err := os.ReadFile("testdata/ed25519_private.pem")
	require.NoError(t, err, "Failed to read private key")

	publicKeyPEM, err := os.ReadFile("testdata/ed25519_public.pem")
	require.NoError(t, err, "Failed to read public key")

	// Create authenticator for signing (with private key)
	authSigner, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create signer authenticator")

	// Create test claims
	scopes := []string{"admin:read", "admin:write", "user:profile"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "test_user_ed25519_verify",
		engine.ClaimFieldScope:   scopes,
	}

	// Generate token with private key
	token, err := authSigner.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")
	require.NotEmpty(t, token, "Token should not be empty")

	fmt.Printf("Generated EdDSA Token: %s\n", token)

	// Create authenticator for verification (with public key)
	authVerifier, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PublicKey(publicKeyPEM),
	)
	require.NoError(t, err, "Failed to create verifier authenticator")

	// Verify token with public key
	authClaims, err := authVerifier.AuthenticateToken(token)
	require.NoError(t, err, "Failed to authenticate token")
	require.NotNil(t, authClaims, "Auth claims should not be nil")

	// Verify claims
	subject, err := authClaims.GetSubject()
	require.NoError(t, err, "Failed to get subject")
	assert.Equal(t, "test_user_ed25519_verify", subject, "Subject should match")

	scopesOut, err := authClaims.GetScopes()
	require.NoError(t, err, "Failed to get scopes")
	assert.Equal(t, 3, len(scopesOut), "Should have 3 scopes")
	assert.Contains(t, scopesOut, "admin:read")
	assert.Contains(t, scopesOut, "admin:write")
	assert.Contains(t, scopesOut, "user:profile")

	fmt.Printf("Verified EdDSA Claims: %+v\n", authClaims)
}

// TestEdDSATokenWithContext tests EdDSA token generation and verification with context
func TestEdDSATokenWithContext(t *testing.T) {
	ctx := context.Background()

	ctx = transport.NewServerContext(ctx, &myTransporter{reqHeader: headerCarrier{}, replyHeader: headerCarrier{}})
	ctx = transport.NewClientContext(ctx, &myTransporter{reqHeader: headerCarrier{}, replyHeader: headerCarrier{}})

	// Load Ed25519 keys
	privateKeyPEM, err := os.ReadFile("testdata/ed25519_private.pem")
	require.NoError(t, err, "Failed to read private key")

	publicKeyPEM, err := os.ReadFile("testdata/ed25519_public.pem")
	require.NoError(t, err, "Failed to read public key")

	// Create authenticator for signing
	authSigner, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create signer authenticator")

	// Create test claims
	scopes := []string{"local:admin:user_ed25519", "tenant:admin:user_ed25519"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "user_ed25519",
		engine.ClaimFieldScope:   scopes,
	}

	// Create identity with context
	ctx, err = authSigner.CreateIdentityWithContext(ctx, engine.ContextTypeKratosMetaData, principal)
	require.NoError(t, err, "Failed to create identity with context")

	// Extract token from context
	var tokenString string
	if header, ok := transport.FromClientContext(ctx); ok {
		str := header.RequestHeader().Get("Authorization")
		splits := strings.SplitN(str, " ", 2)
		require.Equal(t, 2, len(splits), "Authorization header should have 2 parts")
		assert.Equal(t, engine.BearerWord, splits[0], "Should use Bearer authentication")
		tokenString = str
	}

	// Set token in server context for verification
	if header, ok := transport.FromServerContext(ctx); ok {
		header.RequestHeader().Set("Authorization", tokenString)
	}

	// Create authenticator for verification
	authVerifier, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PublicKey(publicKeyPEM),
	)
	require.NoError(t, err, "Failed to create verifier authenticator")

	// Authenticate from context
	authToken, err := authVerifier.Authenticate(ctx, engine.ContextTypeKratosMetaData)
	require.NoError(t, err, "Failed to authenticate from context")
	require.NotNil(t, authToken, "Auth token should not be nil")

	// Verify subject
	sub, err := authToken.GetSubject()
	require.NoError(t, err, "Failed to get subject")
	assert.Equal(t, "user_ed25519", sub, "Subject should match")

	// Verify scopes
	scopesOut, err := authToken.GetScopes()
	require.NoError(t, err, "Failed to get scopes")
	assert.Equal(t, 2, len(scopesOut), "Should have 2 scopes")
	assert.Equal(t, "local:admin:user_ed25519", scopesOut[0])
	assert.Equal(t, "tenant:admin:user_ed25519", scopesOut[1])

	fmt.Printf("EdDSA Context Test - Claims: %+v\n", authToken)
}

// TestEdDSAInvalidToken tests EdDSA token verification with invalid token
func TestEdDSAInvalidToken(t *testing.T) {
	publicKeyPEM, err := os.ReadFile("testdata/ed25519_public.pem")
	require.NoError(t, err, "Failed to read public key")

	authVerifier, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PublicKey(publicKeyPEM),
	)
	require.NoError(t, err, "Failed to create verifier authenticator")

	// Test with invalid token
	invalidToken := "invalid.token.here"
	_, err = authVerifier.AuthenticateToken(invalidToken)
	assert.Error(t, err, "Should fail with invalid token")
	assert.ErrorIs(t, err, engine.ErrInvalidToken, "Should return ErrInvalidToken")
}

// TestEdDSAWrongSigningMethod tests EdDSA token verification with wrong signing method
func TestEdDSAWrongSigningMethod(t *testing.T) {
	// Generate token with EdDSA
	privateKeyPEM, err := os.ReadFile("testdata/ed25519_private.pem")
	require.NoError(t, err, "Failed to read private key")

	authSigner, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519PrivateKey(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create signer authenticator")

	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "test_user",
	}

	token, err := authSigner.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")

	// Try to verify with HS256 (wrong algorithm)
	wrongAuth, err := NewAuthenticator(
		WithSigningMethod("HS256"),
		WithKey([]byte("test_key")),
	)
	require.NoError(t, err, "Failed to create wrong authenticator")

	_, err = wrongAuth.AuthenticateToken(token)
	assert.Error(t, err, "Should fail with wrong signing method")
}

// TestEdDSAKeyPair tests using Ed25519 key pair option for both signing and verification
func TestEdDSAKeyPair(t *testing.T) {
	privateKeyPEM, err := os.ReadFile("testdata/ed25519_private.pem")
	require.NoError(t, err, "Failed to read private key")

	// Create authenticator with key pair (can both sign and verify)
	auth, err := NewAuthenticator(
		WithSigningMethod("EdDSA"),
		WithEd25519KeyPair(privateKeyPEM),
	)
	require.NoError(t, err, "Failed to create authenticator")

	scopes := []string{"test:scope"}
	principal := engine.AuthClaims{
		engine.ClaimFieldSubject: "keypair_user_ed25519",
		engine.ClaimFieldScope:   scopes,
	}

	// Sign token
	token, err := auth.CreateIdentity(principal)
	require.NoError(t, err, "Failed to create identity")
	require.NotEmpty(t, token, "Token should not be empty")

	// Verify token with the same authenticator
	authClaims, err := auth.AuthenticateToken(token)
	require.NoError(t, err, "Failed to authenticate token")

	subject, err := authClaims.GetSubject()
	require.NoError(t, err, "Failed to get subject")
	assert.Equal(t, "keypair_user_ed25519", subject, "Subject should match")

	fmt.Printf("EdDSA KeyPair Test - Token verified successfully\n")
}
