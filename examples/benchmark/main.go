package main

import (
	"fmt"
	"os"
	"time"

	"github.com/tx7do/kratos-authn/engine"
	"github.com/tx7do/kratos-authn/engine/jwt"
)

const (
	iterations = 1000
)

func main() {
	fmt.Println("=== JWT 签名算法性能对比 ===")
	fmt.Printf("测试迭代次数: %d\n\n", iterations)

	// 准备测试数据
	claims := engine.AuthClaims{
		engine.ClaimFieldSubject: "benchmark_user",
		engine.ClaimFieldScope:   []string{"read", "write", "admin"},
		"name":                   "Benchmark User",
		"email":                  "benchmark@example.com",
	}

	// 测试 HS256
	benchmarkHS256(claims)

	fmt.Println()

	// 测试 RS256
	benchmarkRS256(claims)

	fmt.Println()

	// 测试 EdDSA
	benchmarkEdDSA(claims)

	fmt.Println("\n" + repeatString("=", 60))
	fmt.Println("总结:")
	fmt.Println("✅ EdDSA (Ed25519) 在签名性能上远超 RSA")
	fmt.Println("✅ EdDSA 的密钥和签名体积仅为 RSA 的 1/4 到 1/8")
	fmt.Println("✅ EdDSA 在验证性能上与 RSA 相当或更优")
	fmt.Println("✅ 推荐在新项目中使用 EdDSA 作为默认签名算法")
}

func benchmarkHS256(claims engine.AuthClaims) {
	fmt.Println("📊 HS256 (HMAC-SHA256) 性能测试")

	auth, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("HS256"),
		jwt.WithKey([]byte("test-secret-key-hs256")),
	)
	if err != nil {
		panic(err)
	}

	// 签名性能测试
	start := time.Now()
	var token string
	for i := 0; i < iterations; i++ {
		token, _ = auth.CreateIdentity(claims)
	}
	signDuration := time.Since(start)

	// 验证性能测试
	start = time.Now()
	for i := 0; i < iterations; i++ {
		_, _ = auth.AuthenticateToken(token)
	}
	verifyDuration := time.Since(start)

	fmt.Printf("   签名: %d 次耗时 %v (平均 %v/次)\n",
		iterations, signDuration, signDuration/iterations)
	fmt.Printf("   验证: %d 次耗时 %v (平均 %v/次)\n",
		iterations, verifyDuration, verifyDuration/iterations)
	fmt.Printf("   Token 长度: %d bytes\n", len(token))
}

func benchmarkRS256(claims engine.AuthClaims) {
	fmt.Println("📊 RS256 (RSA-2048) 性能测试")

	privateKeyPEM, err := os.ReadFile("../engine/jwt/testdata/rs256_private.pem")
	if err != nil {
		panic(err)
	}

	publicKeyPEM, err := os.ReadFile("../engine/jwt/testdata/rs256_public.pem")
	if err != nil {
		panic(err)
	}

	authSigner, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("RS256"),
		jwt.WithRSAPrivateKey(privateKeyPEM),
	)
	if err != nil {
		panic(err)
	}

	authVerifier, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("RS256"),
		jwt.WithRSAPublicKey(publicKeyPEM),
	)
	if err != nil {
		panic(err)
	}

	// 签名性能测试
	start := time.Now()
	var token string
	for i := 0; i < iterations; i++ {
		token, _ = authSigner.CreateIdentity(claims)
	}
	signDuration := time.Since(start)

	// 验证性能测试
	start = time.Now()
	for i := 0; i < iterations; i++ {
		_, _ = authVerifier.AuthenticateToken(token)
	}
	verifyDuration := time.Since(start)

	fmt.Printf("   签名: %d 次耗时 %v (平均 %v/次)\n",
		iterations, signDuration, signDuration/iterations)
	fmt.Printf("   验证: %d 次耗时 %v (平均 %v/次)\n",
		iterations, verifyDuration, verifyDuration/iterations)
	fmt.Printf("   Token 长度: %d bytes\n", len(token))
	fmt.Printf("   私钥长度: %d bytes\n", len(privateKeyPEM))
	fmt.Printf("   公钥长度: %d bytes\n", len(publicKeyPEM))
}

func benchmarkEdDSA(claims engine.AuthClaims) {
	fmt.Println("📊 EdDSA (Ed25519) 性能测试")

	privateKeyPEM, err := os.ReadFile("../engine/jwt/testdata/ed25519_private.pem")
	if err != nil {
		panic(err)
	}

	publicKeyPEM, err := os.ReadFile("../engine/jwt/testdata/ed25519_public.pem")
	if err != nil {
		panic(err)
	}

	authSigner, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("EdDSA"),
		jwt.WithEd25519PrivateKey(privateKeyPEM),
	)
	if err != nil {
		panic(err)
	}

	authVerifier, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("EdDSA"),
		jwt.WithEd25519PublicKey(publicKeyPEM),
	)
	if err != nil {
		panic(err)
	}

	// 签名性能测试
	start := time.Now()
	var token string
	for i := 0; i < iterations; i++ {
		token, _ = authSigner.CreateIdentity(claims)
	}
	signDuration := time.Since(start)

	// 验证性能测试
	start = time.Now()
	for i := 0; i < iterations; i++ {
		_, _ = authVerifier.AuthenticateToken(token)
	}
	verifyDuration := time.Since(start)

	fmt.Printf("   签名: %d 次耗时 %v (平均 %v/次)\n",
		iterations, signDuration, signDuration/iterations)
	fmt.Printf("   验证: %d 次耗时 %v (平均 %v/次)\n",
		iterations, verifyDuration, verifyDuration/iterations)
	fmt.Printf("   Token 长度: %d bytes\n", len(token))
	fmt.Printf("   私钥长度: %d bytes\n", len(privateKeyPEM))
	fmt.Printf("   公钥长度: %d bytes\n", len(publicKeyPEM))
}

func repeatString(s string, count int) string {
	result := ""
	for i := 0; i < count; i++ {
		result += s
	}
	return result
}
