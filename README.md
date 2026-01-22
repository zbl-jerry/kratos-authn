# kratos-authn

对认证的一个封装，并提供Kratos的中间件。

## 支持引擎

- [Pre-shared Key (PSK)](https://en.wikipedia.org/wiki/Pre-shared_key)
- [OpenID Connect (OIDC)](https://openid.net/connect/)
- [JSON Web Token (JWT)](https://jwt.io/)

## JWT 支持的签名算法

### 对称签名算法
- **HS256** (HMAC-SHA256) - 默认算法
- **HS384** (HMAC-SHA384)
- **HS512** (HMAC-SHA512)

### 非对称签名算法

#### RSA
- **RS256** (RSA-SHA256)
- **RS384** (RSA-SHA384)
- **RS512** (RSA-SHA512)
- **PS256** (RSA-PSS-SHA256)
- **PS384** (RSA-PSS-SHA384)
- **PS512** (RSA-PSS-SHA512)

#### ECDSA
- **ES256** (ECDSA-P256-SHA256)
- **ES384** (ECDSA-P384-SHA384)
- **ES512** (ECDSA-P521-SHA512)

#### EdDSA (推荐)
- **EdDSA** (Ed25519) - 高性能、小体积、高安全性

## 快速开始

### 基本用法 (HS256)

```go
import (
    "github.com/tx7do/kratos-authn/engine"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

// 创建认证器
auth, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("HS256"),
    jwt.WithKey([]byte("your-secret-key")),
)

// 生成 Token
claims := engine.AuthClaims{
    engine.ClaimFieldSubject: "user123",
    engine.ClaimFieldScope:   []string{"admin"},
}
token, _ := auth.CreateIdentity(claims)

// 验证 Token
verifiedClaims, _ := auth.AuthenticateToken(token)
```

### RSA 非对称加密 (RS256)

```go
import (
    "os"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

// 使用私钥签名
privateKeyPEM, _ := os.ReadFile("rsa_private.pem")
authSigner, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("RS256"),
    jwt.WithRSAPrivateKey(privateKeyPEM),
)

// 使用公钥验证
publicKeyPEM, _ := os.ReadFile("rsa_public.pem")
authVerifier, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("RS256"),
    jwt.WithRSAPublicKey(publicKeyPEM),
)
```

### EdDSA (Ed25519) - 推荐

```go
import (
    "os"
    "github.com/tx7do/kratos-authn/engine/jwt"
)

// 使用私钥签名
privateKeyPEM, _ := os.ReadFile("ed25519_private.pem")
authSigner, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("EdDSA"),
    jwt.WithEd25519PrivateKey(privateKeyPEM),
)

// 使用公钥验证
publicKeyPEM, _ := os.ReadFile("ed25519_public.pem")
authVerifier, _ := jwt.NewAuthenticator(
    jwt.WithSigningMethod("EdDSA"),
    jwt.WithEd25519PublicKey(publicKeyPEM),
)
```

生成 Ed25519 密钥对：
```bash
openssl genpkey -algorithm ED25519 -out ed25519_private.pem
openssl pkey -in ed25519_private.pem -pubout -out ed25519_public.pem
```

## 文档

- [EdDSA (Ed25519) 详细使用指南](engine/jwt/ED25519_USAGE.md)

## 依赖

- [go-kratos/kratos/v2](https://github.com/go-kratos/kratos) - Kratos 微服务框架
- [golang-jwt/jwt/v5](https://github.com/golang-jwt/jwt) - JWT 实现库
