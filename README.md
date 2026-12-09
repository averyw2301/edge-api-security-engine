# Edge API Security Policy Engine

A Java-based security policy engine that protects simulated backend services through rate limiting, authentication, object-level authorization, and positive schema validation.

Developed as part of my CSC 138 Computer Networks coursework at Sacramento State.

## Features

- Per-IP token-bucket rate limiting
- Token-based authentication
- Broken Object Level Authorization (BOLA) protection
- Administrator and resource-owner authorization
- Positive request schema validation
- Request decision logging and summary statistics

## Architecture

Incoming Request → Rate Limiting → Authorization → Schema Validation → Security Decision

Requests are rejected immediately when a security stage fails.

| Status | Meaning |
|---|---|
| 200 | Request accepted |
| 400 | Invalid request schema |
| 401 | Authentication failed |
| 403 | Forbidden access or unknown route |
| 429 | Rate limit exceeded |

## My Contribution

I implemented the security policy logic in `EdgePolicy.java`, including token-bucket calculations, authorization checks, schema validation, and the request evaluation pipeline.

The provided `Main.java` handles trace-file parsing, request representation, decision logging, and statistics.

## Build and Run

Requirements: Java JDK.

Compile:

```bash
javac Main.java EdgePolicy.java
```

Run:

```bash
java Main sample-trace.txt
```

The trace file must contain bucket configuration, registered tokens, and simulated requests.

## Engineering Tradeoffs

- Token buckets accommodate short traffic bursts while controlling sustained request rates.
- IP-based rate limiting may affect legitimate users sharing an IP address.
- Allowlist-based schema validation rejects unexpected input rather than attempting to identify every possible malicious pattern.
- Early rejection avoids unnecessary processing of invalid requests.

## Future Improvements

- Thread-safe token-bucket storage
- Distributed rate limiting
- Expiration of inactive buckets
- Expanded security audit logging

## Technologies

Java, HashMap, API Security, Access Control, Input Validation, Computer Networking.

## Testing and Verification

The security engine was compiled and executed using `sample-trace.txt`. All six requests produced the expected security decisions.

```text
ALLOW req=0 ip=192.0.2.1 user=alice method=GET path=/users/alice status=200
DENY req=1 ip=192.0.2.1 method=GET path=/users/bob status=403 reason=BOLA_FORBIDDEN
DENY req=2 ip=192.0.2.1 method=GET path=/users/alice status=401 reason=UNAUTHENTICATED
ALLOW req=3 ip=192.0.2.1 user=alice method=POST path=/orders/alice status=200
DENY req=4 ip=192.0.2.1 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=5 ip=192.0.2.1 method=GET path=/users/alice status=429 reason=RATE_LIMIT
STATS total=6 allowed=2 denied=4 rate_limited=1 auth_denied=2 schema_denied=1
```

These results demonstrate that the engine accepts valid requests while rejecting unauthorized resource access, invalid authentication tokens, malformed request bodies, and requests exceeding the configured rate limit.
