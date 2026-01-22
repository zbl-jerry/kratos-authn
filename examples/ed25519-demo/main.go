package main

import (
	"fmt"
	"log"
	"os"

	"github.com/tx7do/kratos-authn/engine"
	"github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
	fmt.Println("=== EdDSA (Ed25519) JWT Example ===\n")

	// 示例 1: 使用 KeyPair 进行签名和验证
	example1_KeyPair()

	fmt.Println("\n" + strings.Repeat("-", 60) + "\n")

	// 示例 2: 分离的签名和验证（微服务架构场景）
	example2_SeparateSignAndVerify()
}

// 示例 1: 使用 KeyPair（适用于单体应用或测试）
func example1_KeyPair() {
	fmt.Println("示例 1: 使用 Ed25519 密钥对进行签名和验证")

	// 读取私钥
	privateKeyPEM, err := os.ReadFile("../engine/jwt/testdata/ed25519_private.pem")
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}

	// 创建认证器（可同时签名和验证）
	auth, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("EdDSA"),
		jwt.WithEd25519KeyPair(privateKeyPEM),
	)
	if err != nil {
		log.Fatalf("Failed to create authenticator: %v", err)
	}

	// 创建 Claims
	claims := engine.AuthClaims{
		engine.ClaimFieldSubject: "user_123",
		engine.ClaimFieldScope:   []string{"admin:read", "admin:write", "user:profile"},
		"name":                   "张三",
		"email":                  "zhangsan@example.com",
	}

	// 生成 Token
	token, err := auth.CreateIdentity(claims)
	if err != nil {
		log.Fatalf("Failed to create token: %v", err)
	}

	fmt.Printf("✅ 生成的 Token:\n%s\n\n", token)

	// 验证 Token
	verifiedClaims, err := auth.AuthenticateToken(token)
	if err != nil {
		log.Fatalf("Failed to verify token: %v", err)
	}

	// 提取信息
	subject, _ := verifiedClaims.GetSubject()
	scopes, _ := verifiedClaims.GetScopes()
	name, _ := (*verifiedClaims)["name"].(string)
	email, _ := (*verifiedClaims)["email"].(string)

	fmt.Println("✅ Token 验证成功！")
	fmt.Printf("   用户ID: %s\n", subject)
	fmt.Printf("   权限范围: %v\n", scopes)
	fmt.Printf("   姓名: %s\n", name)
	fmt.Printf("   邮箱: %s\n", email)
}

// 示例 2: 分离的签名和验证（微服务架构）
func example2_SeparateSignAndVerify() {
	fmt.Println("示例 2: 分离的签名和验证（模拟微服务架构）")

	// ========== 认证服务：使用私钥签名 ==========
	fmt.Println("\n🔐 认证服务 - 使用私钥签名 Token")

	privateKeyPEM, err := os.ReadFile("../engine/jwt/testdata/ed25519_private.pem")
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}

	authSigner, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("EdDSA"),
		jwt.WithEd25519PrivateKey(privateKeyPEM),
	)
	if err != nil {
		log.Fatalf("Failed to create signer: %v", err)
	}

	// 用户登录后生成 Token
	loginClaims := engine.AuthClaims{
		engine.ClaimFieldSubject: "user_456",
		engine.ClaimFieldScope:   []string{"api:read", "api:write"},
		"role":                   "developer",
		"department":             "engineering",
	}

	token, err := authSigner.CreateIdentity(loginClaims)
	if err != nil {
		log.Fatalf("Failed to sign token: %v", err)
	}

	fmt.Printf("✅ 认证服务生成 Token:\n%s\n", token)

	// ========== API 网关/微服务：使用公钥验证 ==========
	fmt.Println("\n🔍 API 网关 - 使用公钥验证 Token")

	publicKeyPEM, err := os.ReadFile("../engine/jwt/testdata/ed25519_public.pem")
	if err != nil {
		log.Fatalf("Failed to read public key: %v", err)
	}

	authVerifier, err := jwt.NewAuthenticator(
		jwt.WithSigningMethod("EdDSA"),
		jwt.WithEd25519PublicKey(publicKeyPEM),
	)
	if err != nil {
		log.Fatalf("Failed to create verifier: %v", err)
	}

	// API 网关验证 Token
	verifiedClaims, err := authVerifier.AuthenticateToken(token)
	if err != nil {
		log.Fatalf("Failed to verify token: %v", err)
	}

	subject, _ := verifiedClaims.GetSubject()
	scopes, _ := verifiedClaims.GetScopes()
	role, _ := (*verifiedClaims)["role"].(string)
	department, _ := (*verifiedClaims)["department"].(string)

	fmt.Println("✅ API 网关验证成功！允许访问")
	fmt.Printf("   用户ID: %s\n", subject)
	fmt.Printf("   权限范围: %v\n", scopes)
	fmt.Printf("   角色: %s\n", role)
	fmt.Printf("   部门: %s\n", department)

	// ========== 演示错误的 Token ==========
	fmt.Println("\n❌ 尝试验证无效 Token")

	invalidToken := "invalid.token.here"
	_, err = authVerifier.AuthenticateToken(invalidToken)
	if err != nil {
		fmt.Printf("   验证失败（预期行为）: %v\n", err)
	}
}

// strings.Repeat helper
var strings = struct {
	Repeat func(string, int) string
}{
	Repeat: func(s string, count int) string {
		result := ""
		for i := 0; i < count; i++ {
			result += s
		}
		return result
	},
}
