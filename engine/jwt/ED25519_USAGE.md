# EdDSA (Ed25519) 使用指南

本文档说明如何在 kratos-authn JWT 认证中使用 EdDSA (Ed25519) 签名算法。

## 概述

EdDSA (Edwards-curve Digital Signature Algorithm) 使用 Ed25519 曲线，是一种现代化的非对称签名算法，具有以下优势：

- 🚀 **性能优越**: 签名和验证速度比 RSA 快数倍
- 🔒 **安全性高**: 提供 128-bit 安全级别
- 📦 **体积小**: 密钥和签名体积远小于 RSA（32 bytes vs 256 bytes）
- 🛡️ **抗侧信道攻击**: 设计上更安全

## 密钥生成

使用 OpenSSL 生成 Ed25519 密钥对：

```bash
# 生成私钥
openssl genpkey -algorithm ED25519 -out ed25519_private.pem

# 从私钥提取公钥
openssl pkey -in ed25519_private.pem -pubout -out ed25519_public.pem
```

生成的密钥格式示例：

```pem
# 私钥 (ed25519_private.pem)
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIK0hMUF/h3nv5wUta9aipK98jTwyuyr9cEk7uyl9uR5R
-----END PRIVATE KEY-----

# 公钥 (ed25519_public.pem)
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX=
-----END PUBLIC KEY-----
```

## API 使用

### 1. 使用私钥签名 Token

用于 Token 生成服务（如认证服务器）：

```go
package main

import (
    "fmt"
    "os"

    "github.com/tx7do/kratos-authn/engine"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
    // 读取私钥
    privateKeyPEM, err := os.ReadFile("ed25519_private.pem")
    if err != nil {
        panic(err)
    }

    // 创建认证器（签名用）
    auth, err := jwt.NewAuthenticator(
        jwt.WithSigningMethod("EdDSA"),
        jwt.WithEd25519PrivateKey(privateKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // 创建 Claims
    claims := engine.AuthClaims{
        engine.ClaimFieldSubject: "user123",
        engine.ClaimFieldScope:   []string{"admin:read", "admin:write"},
    }

    // 生成 Token
    token, err := auth.CreateIdentity(claims)
    if err != nil {
        panic(err)
    }

    fmt.Println("Generated Token:", token)
}
```

### 2. 使用公钥验证 Token

用于 Token 验证服务（如 API 网关、微服务）：

```go
package main

import (
    "fmt"
    "os"

    "github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
    // 读取公钥
    publicKeyPEM, err := os.ReadFile("ed25519_public.pem")
    if err != nil {
        panic(err)
    }

    // 创建认证器（验证用）
    auth, err := jwt.NewAuthenticator(
        jwt.WithSigningMethod("EdDSA"),
        jwt.WithEd25519PublicKey(publicKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // 验证 Token
    token := "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzY29wZSI6WyJhZG1pbjpyZWFkIiwiYWRtaW46d3JpdGUiXSwic3ViIjoidXNlcjEyMyJ9..."
    claims, err := auth.AuthenticateToken(token)
    if err != nil {
        panic(err)
    }

    // 获取用户信息
    subject, _ := claims.GetSubject()
    scopes, _ := claims.GetScopes()

    fmt.Println("Subject:", subject)
    fmt.Println("Scopes:", scopes)
}
```

### 3. 使用密钥对（同时签名和验证）

适用于单体服务或测试环境：

```go
package main

import (
    "fmt"
    "os"

    "github.com/tx7do/kratos-authn/engine"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

func main() {
    // 读取私钥（包含公钥信息）
    privateKeyPEM, err := os.ReadFile("ed25519_private.pem")
    if err != nil {
        panic(err)
    }

    // 创建认证器（可同时签名和验证）
    auth, err := jwt.NewAuthenticator(
        jwt.WithSigningMethod("EdDSA"),
        jwt.WithEd25519KeyPair(privateKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // 生成 Token
    claims := engine.AuthClaims{
        engine.ClaimFieldSubject: "user456",
        engine.ClaimFieldScope:   []string{"read", "write"},
    }

    token, err := auth.CreateIdentity(claims)
    if err != nil {
        panic(err)
    }

    fmt.Println("Token:", token)

    // 使用同一个认证器验证 Token
    verifiedClaims, err := auth.AuthenticateToken(token)
    if err != nil {
        panic(err)
    }

    subject, _ := verifiedClaims.GetSubject()
    fmt.Println("Verified Subject:", subject)
}
```

### 4. 在 Kratos 中间件中使用

```go
package main

import (
    "os"

    "github.com/go-kratos/kratos/v2"
    "github.com/go-kratos/kratos/v2/transport/http"

    authnEngine "github.com/tx7do/kratos-authn/engine/jwt"
    authnMiddleware "github.com/tx7do/kratos-authn/middleware"
)

func main() {
    // 读取公钥
    publicKeyPEM, err := os.ReadFile("ed25519_public.pem")
    if err != nil {
        panic(err)
    }

    // 创建 EdDSA 认证器
    authenticator, err := authnEngine.NewAuthenticator(
        authnEngine.WithSigningMethod("EdDSA"),
        authnEngine.WithEd25519PublicKey(publicKeyPEM),
    )
    if err != nil {
        panic(err)
    }

    // 创建 HTTP 服务器并应用认证中间件
    httpSrv := http.NewServer(
        http.Address(":8000"),
        http.Middleware(
            authnMiddleware.Server(
                authnMiddleware.WithAuthenticator(authenticator),
            ),
        ),
    )

    app := kratos.New(
        kratos.Name("my-service"),
        kratos.Server(httpSrv),
    )

    if err := app.Run(); err != nil {
        panic(err)
    }
}
```

## API 对比

与现有的 RSA 支持保持一致的 API 设计：

| 功能 | RSA | Ed25519 |
|------|-----|---------|
| 设置签名算法 | `WithSigningMethod("RS256")` | `WithSigningMethod("EdDSA")` |
| 使用私钥 | `WithRSAPrivateKey(pem)` | `WithEd25519PrivateKey(pem)` |
| 使用公钥 | `WithRSAPublicKey(pem)` | `WithEd25519PublicKey(pem)` |
| 使用密钥对 | `WithRSAKeyPair(pem)` | `WithEd25519KeyPair(pem)` |

## 性能对比

| 操作 | RSA-2048 | Ed25519 | 提升 |
|------|----------|---------|------|
| 签名 | ~1ms | ~50μs | **20x** |
| 验证 | ~100μs | ~100μs | 相当 |
| 私钥大小 | 256 bytes | 32 bytes | **8x** |
| 公钥大小 | 256 bytes | 32 bytes | **8x** |
| 签名大小 | 256 bytes | 64 bytes | **4x** |

## 最佳实践

1. **生产环境密钥管理**
   - 使用密钥管理服务（KMS）存储私钥
   - 定期轮换密钥
   - 使用环境变量或配置中心注入密钥

2. **微服务架构**
   - 认证服务使用 `WithEd25519PrivateKey` 签名
   - 其他服务使用 `WithEd25519PublicKey` 验证
   - 通过配置中心分发公钥

3. **性能优化**
   - 复用 Authenticator 实例，避免重复创建
   - 对于高并发场景，EdDSA 比 RSA 性能更优

4. **安全建议**
   - 使用 HTTPS 传输 Token
   - 设置合理的过期时间
   - 结合其他安全机制（如 CSRF 保护）

## 错误处理

常见错误及解决方法：

```go
// 错误：密钥格式不正确
err := errors.New("failed to parse PEM block containing the private key")
// 解决：确保使用正确的 PEM 格式，检查密钥文件

// 错误：签名方法不匹配
err := engine.ErrUnsupportedSigningMethod
// 解决：确保签名和验证使用相同的算法

// 错误：Token 已过期
err := engine.ErrTokenExpired
// 解决：检查 Token 的 exp claim，或重新生成 Token
```

## 迁移指南

### 从 HS256 迁移到 EdDSA

```go
// 之前（对称加密）
auth, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("HS256"),
    jwt.WithKey([]byte("secret-key")),
)

// 之后（非对称加密）
privateKeyPEM, _ := os.ReadFile("ed25519_private.pem")
auth, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("EdDSA"),
    jwt.WithEd25519PrivateKey(privateKeyPEM),
)
```

### 从 RS256 迁移到 EdDSA

```go
// 之前（RSA）
privateKeyPEM, _ := os.ReadFile("rsa_private.pem")
auth, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("RS256"),
    jwt.WithRSAPrivateKey(privateKeyPEM),
)

// 之后（Ed25519）
privateKeyPEM, _ := os.ReadFile("ed25519_private.pem")
auth, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("EdDSA"),
    jwt.WithEd25519PrivateKey(privateKeyPEM),
)
```

## 参考资料

- [RFC 8037 - CFRG Elliptic Curve Signatures in JOSE](https://datatracker.ietf.org/doc/html/rfc8037)
- [RFC 8032 - Edwards-Curve Digital Signature Algorithm (EdDSA)](https://datatracker.ietf.org/doc/html/rfc8032)
- [golang-jwt/jwt Documentation](https://pkg.go.dev/github.com/golang-jwt/jwt/v5)

## 常见问题

**Q: EdDSA 与 ECDSA 有什么区别？**
A: EdDSA 使用 Edwards 曲线（如 Ed25519），而 ECDSA 使用 NIST 曲线（如 P-256）。EdDSA 设计更现代，性能更好，且抗侧信道攻击。

**Q: 可以在生产环境使用 EdDSA 吗？**
A: 可以。EdDSA 已被广泛应用于生产环境（如 GitHub、Signal），并且是 IETF 标准的一部分。

**Q: Ed25519 密钥可以与 RSA 密钥互换使用吗？**
A: 不可以。它们是完全不同的加密算法，需要使用对应的 API。

**Q: 如何在不停机的情况下迁移到 EdDSA？**
A: 实施双 Token 验证策略：同时支持旧的 RSA 和新的 EdDSA token，逐步迁移用户。
