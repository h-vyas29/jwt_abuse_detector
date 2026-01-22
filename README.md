# 🔐 JWT Abuse Detector

JWT Abuse Detector is a security-focused FastAPI application that analyzes JSON Web Tokens (JWTs) to detect common misconfigurations and abuse patterns that can lead to authentication and authorization vulnerabilities.

> ⚠️ This tool does **not verify JWT signatures**.  
> It inspects the **structure, headers, and claims** of a JWT to evaluate its **security posture**, similar to how a security scanner or audit tool works.

---

## 📌 Why JWT Security Matters

JSON Web Tokens (JWTs) are widely used for stateless authentication in modern web applications.  
While JWTs are convenient, **misconfigured JWT validation is a common cause of security breaches**.

Common real-world problems include:
- Accepting unsigned tokens (`alg = none`)
- Tokens with no expiry
- Excessively long-lived tokens
- Missing issuer or audience validation
- Weak or improperly used signing algorithms

JWT Abuse Detector helps developers and security engineers **identify these risks early**.

---

## 🧠 What Is a JWT?

A **JSON Web Token (JWT)** is a compact, URL-safe token used to securely transmit claims between parties.

A JWT consists of **three parts**, separated by dots (`.`):

```
HEADER.PAYLOAD.SIGNATURE
```

---

## 🧩 Components of a JWT

### 1️⃣ Header
Describes how the token is signed.

```json
{
  "alg": "HS256",
  "typ": "JWT"
}
```

### 2️⃣ Payload (Claims)
Contains statements about the user and token.

```json
{
  "sub": "123",
  "exp": 1700000000,
  "iss": "auth-service",
  "aud": "user-api"
}
```

### 3️⃣ Signature
Ensures integrity and authenticity of the token.

---

## 🛠️ How a JWT Is Created

1. Create header and payload JSON
2. Base64URL encode both
3. Sign the encoded data using a secret or private key
4. Concatenate all three parts

---

## 🚨 Common JWT Abuse Patterns

| Issue | Risk |
|----|----|
| `alg = none` | Signature bypass |
| Missing `exp` | Token never expires |
| Long expiry | Long-term access if stolen |
| Missing `aud` | Token reusable across services |
| Missing `iss` | No trusted authority |

---

## 🎯 What This Project Does

- Decodes JWT header and payload
- Applies security heuristics
- Detects unsafe JWT configurations
- Assigns overall risk
- Explains why a token is dangerous

---

## 🔍 Detected Issues

| Issue | Severity |
|----|----|
| ALG_NONE | CRITICAL |
| NO_EXPIRY | CRITICAL |
| LONG_EXPIRY | HIGH |
| NO_AUDIENCE | MEDIUM |
| NO_ISSUER | MEDIUM |
| WEAK_ALG | MEDIUM |

---

## 🔌 API Usage

### POST `/analyze`

```json
{
  "token": "eyJhbGciOiJIUzI1NiJ9..."
}
```

Response:
```json
{
  "overall_risk": "HIGH",
  "issues": []
}
```

---

## 🏗️ Architecture

```
Client → FastAPI → JWT Decoder → Rule Engine → Report
```

---

## 🛠️ Tech Stack

- FastAPI
- Python
- Pydantic
- python-jose
- Uvicorn

---

## ▶️ Run Locally

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

---

## 🧪 Sample Unsafe Token

```
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ.
```
