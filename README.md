# Surreality Auth Go

Go authentication middleware for Surreality AI services.

## Features

- JWT token validation using Supabase
- Account-based access control
- HTTP middleware support
- Account ID extraction from JWT tokens

## Installation

```bash
go get github.com/SurrealityAI/surreality-auth-go
```

## Usage

```go
package main

import (
    "net/http"
    "github.com/SurrealityAI/surreality-auth-go/auth"
)

func main() {
    authMiddleware := auth.NewAuthMiddleware()

    mux := http.NewServeMux()
    mux.HandleFunc("/protected", protectedHandler)

    // Wrap with auth middleware
    http.ListenAndServe(":8080", authMiddleware.Middleware(mux))
}

func protectedHandler(w http.ResponseWriter, r *http.Request) {
    accountID := r.Context().Value("account_id").(string)
    w.Write([]byte("Hello " + accountID))
}
```

## Environment Variables

Required environment variables:

- `SUPABASE_JWT_SECRET`: JWT secret for token validation

## License

MIT License