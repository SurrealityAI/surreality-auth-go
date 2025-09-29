package auth

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v4"
)

// AuthMiddleware provides JWT authentication for HTTP requests
type AuthMiddleware struct {
	jwtSecret []byte
}

// NewAuthMiddleware creates a new authentication middleware instance
func NewAuthMiddleware() *AuthMiddleware {
	jwtSecret := os.Getenv("SUPABASE_JWT_SECRET")
	if jwtSecret == "" {
		panic("SUPABASE_JWT_SECRET environment variable is required")
	}

	return &AuthMiddleware{
		jwtSecret: []byte(jwtSecret),
	}
}

// Middleware wraps HTTP handlers with JWT authentication
func (am *AuthMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract Bearer token from Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "Authorization header required", http.StatusUnauthorized)
			return
		}

		tokenString := extractBearerToken(authHeader)
		if tokenString == "" {
			http.Error(w, "Bearer token required", http.StatusUnauthorized)
			return
		}

		// Parse and validate JWT token
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			// Ensure the signing method is HMAC
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return am.jwtSecret, nil
		})

		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid token: %v", err), http.StatusUnauthorized)
			return
		}

		// Extract claims and account_id
		if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
			// Check audience
			if aud, ok := claims["aud"]; ok && aud != "authenticated" {
				http.Error(w, "Invalid token audience", http.StatusUnauthorized)
				return
			}

			// Extract account_id (try both 'sub' and 'account_id' fields)
			var accountID string
			if sub, ok := claims["sub"].(string); ok && sub != "" {
				accountID = sub
			} else if accID, ok := claims["account_id"].(string); ok && accID != "" {
				accountID = accID
			} else {
				http.Error(w, "Token missing account_id", http.StatusUnauthorized)
				return
			}

			// Validate UUID format
			if !isValidUUID(accountID) {
				http.Error(w, "Invalid account_id format", http.StatusUnauthorized)
				return
			}

			// Add account_id to request context
			ctx := context.WithValue(r.Context(), "account_id", accountID)
			r = r.WithContext(ctx)

			// Continue to next handler
			next.ServeHTTP(w, r)
		} else {
			http.Error(w, "Invalid token claims", http.StatusUnauthorized)
			return
		}
	})
}

// GetAccountID extracts account_id from request context
func GetAccountID(r *http.Request) (string, error) {
	accountID, ok := r.Context().Value("account_id").(string)
	if !ok {
		return "", fmt.Errorf("account_id not found in request context")
	}
	return accountID, nil
}

// extractBearerToken extracts the token from "Bearer <token>" format
func extractBearerToken(authHeader string) string {
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return ""
	}
	return parts[1]
}

// isValidUUID validates UUID format (basic check)
func isValidUUID(uuid string) bool {
	if len(uuid) != 36 {
		return false
	}
	// Basic format check: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	if uuid[8] != '-' || uuid[13] != '-' || uuid[18] != '-' || uuid[23] != '-' {
		return false
	}
	return true
}