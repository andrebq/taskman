package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	GrantTypeClientCredentials = "client_credentials"

	defaultLeeway            = 30 * time.Second
	defaultMaxIdentityExpiry = 2 * time.Minute
	defaultMaxIdentityAge    = 3 * time.Minute
	defaultAccessTokenTTL    = 15 * time.Minute
	maxFormSize              = 64 << 10
)

type ReplayGuard interface {
	MarkUsed(ctx context.Context, clientKey ed25519.PublicKey, tokenID string, ttl time.Duration) error
}

type TokenRequest struct {
	Scopes    []string
	Audiences []string
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

type Server struct {
	Audience string
	Keys     KeyLookup
	Signers  SignerLookup
	Replay   ReplayGuard

	AccessTokenIssuer   string
	AccessTokenAudience string
	VerificationKeys    VerificationKeyLookup

	Leeway            time.Duration
	MaxIdentityExpiry time.Duration
	MaxIdentityAge    time.Duration
	AccessTokenTTL    time.Duration
	Now               func() time.Time
	Logger            *slog.Logger
}

// Exchange the Identity token that should be present in the Authorization header
// for an Access Token.
//
// Use Middleware function to protect other handlers from requests missing this
// Access Token.
//
// Tokens sent to the Exchange check if the Private key used to sign them,
// is associated with a Public Key that the server knows.
func (s *Server) Exchange(w http.ResponseWriter, r *http.Request) {
	resp, err := s.exchange(w, r)
	if err != nil {
		oe := toError(err)
		if oe.Code == codeServerError && s.Logger != nil {
			s.Logger.ErrorContext(r.Context(), "auth: token request failed", "error", err)
		}
		writeError(w, oe)
		return
	}
	writeTokenResponse(w, resp)
}

// Middlewere protects `next` endpoint by first checking if a valid Access token
// is present in the Authorization header (Bearer <token>)
//
// This token must have been issued by this server as part of a OAuth exchange
// see the Exchange method for more information
func (s *Server) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := bearerToken(r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, newError(codeInvalidToken, http.StatusUnauthorized, "access token is required", nil))
			return
		}
		claims, err := s.verifyAccessToken(r.Context(), token)
		if err != nil {
			writeError(w, newError(codeInvalidToken, http.StatusUnauthorized, "access token is not valid", err))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessClaimsKey{}, claims)))
	})
}

type accessClaimsKey struct{}

// AccessClaimsFromContext returns the claims of the access token that
// Middleware verified.
func AccessClaimsFromContext(ctx context.Context) (*AccessClaims, bool) {
	c, ok := ctx.Value(accessClaimsKey{}).(*AccessClaims)
	return c, ok
}

// exchange checks the token request in r, and issues an access token.
func (s *Server) exchange(w http.ResponseWriter, r *http.Request) (*TokenResponse, error) {
	if s.Audience == "" || s.Keys == nil || s.Signers == nil {
		return nil, internalError(errors.New("auth: server needs Audience, Keys and Signers"))
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return nil, newError(codeInvalidRequest, http.StatusMethodNotAllowed, "method must be POST", nil)
	}
	identityToken, err := bearerToken(r)
	if err != nil {
		return nil, err
	}
	req, err := parseTokenRequest(w, r)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	now := s.now()

	// identityKey runs after the claims are decoded and before the signature
	// is verified. lookupErr keeps its error, so that the OAuth code that
	// KeyLookup chose is not lost in the parser error.
	var (
		filter    ClaimsFilter
		clientKey ed25519.PublicKey
		lookupErr *serverError
	)
	// Identity tokens are always Ed25519: the client public key is the
	// client identity.
	identityKey := func(t *jwt.Token) (jwt.SigningMethod, any, error) {
		if headerString(t, "typ") == typAccessToken {
			lookupErr = invalidClient("an access token is not an identity token", nil)
			return nil, nil, lookupErr
		}
		unverified := t.Claims.(*IdentityClaims)
		key, err := publicKeyFromIssuer(unverified.Issuer)
		if err != nil {
			lookupErr = invalidClient("issuer is not a valid client key", err)
			return nil, nil, lookupErr
		}
		f, err := s.Keys.LookupKey(ctx, key, unverified)
		switch {
		case err != nil:
			lookupErr = toError(err)
		case f == nil:
			lookupErr = internalError(errors.New("auth: KeyLookup returned a nil ClaimsFilter"))
		}
		if lookupErr != nil {
			return nil, nil, lookupErr
		}
		filter, clientKey = f, key
		return jwt.SigningMethodEdDSA, key, nil
	}
	identity := &IdentityClaims{}
	err = verifyToken(identityToken, identity, identityKey)
	if lookupErr != nil {
		return nil, lookupErr
	}
	if err != nil {
		return nil, invalidClient("invalid identity token: "+err.Error(), err)
	}
	// The client signed the token, so the token is used now, even if its
	// claims are not valid.
	if err := s.markUsed(ctx, clientKey, identity, now); err != nil {
		return nil, toError(err)
	}
	if err := validateClaims(identity,
		jwt.WithAudience(s.Audience),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(positiveOrDefault(s.Leeway, defaultLeeway)),
		jwt.WithTimeFunc(func() time.Time { return now }),
	); err != nil {
		return nil, invalidClient("invalid identity token: "+err.Error(), err)
	}
	if err := s.checkIdentity(identity, now); err != nil {
		return nil, invalidClient(err.Error(), err)
	}

	claims, err := filter.CheckPermission(ctx, &PermissionRequest{
		Now:       now,
		Identity:  identity,
		Scopes:    req.Scopes,
		Audiences: req.Audiences,
	})
	if err != nil {
		return nil, toError(err)
	}
	if err := s.completeAccessClaims(claims, identity, now); err != nil {
		return nil, internalError(err)
	}

	signer, err := s.Signers.LookupSigner(ctx, claims)
	if err != nil {
		return nil, internalError(err)
	}
	accessToken, err := signer.Sign(claims)
	if err != nil {
		return nil, internalError(err)
	}
	return &TokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   claims.ExpiresAt.Unix() - now.Unix(),
		Scope:       claims.Scope,
	}, nil
}

func (s *Server) checkIdentity(c *IdentityClaims, now time.Time) error {
	maxExpiry := positiveOrDefault(s.MaxIdentityExpiry, defaultMaxIdentityExpiry)
	maxAge := positiveOrDefault(s.MaxIdentityAge, defaultMaxIdentityAge)
	switch {
	case c.Subject == "":
		return errors.New("identity token has no sub")
	case c.IssuedAt == nil:
		return errors.New("identity token has no iat")
	case !c.ExpiresAt.After(c.IssuedAt.Time):
		return errors.New("identity token exp is not after iat")
	case c.ExpiresAt.Sub(now) > maxExpiry:
		return fmt.Errorf("identity token must expire within %s", maxExpiry)
	case now.Sub(c.IssuedAt.Time) > maxAge:
		return fmt.Errorf("identity token must be issued within the last %s", maxAge)
	}
	return nil
}

func (s *Server) markUsed(ctx context.Context, clientKey ed25519.PublicKey, identity *IdentityClaims, now time.Time) error {
	if s.Replay == nil {
		return nil
	}
	if identity.ID == "" {
		return invalidClient("identity token has no jti", nil)
	}
	if identity.ExpiresAt == nil || identity.IssuedAt == nil {
		return nil
	}
	// The server accepts the token until exp plus the leeway, and until iat
	// plus the maximum age, whichever comes first. The record must live
	// until then, and no longer.
	leeway := positiveOrDefault(s.Leeway, defaultLeeway)
	maxExpiry := positiveOrDefault(s.MaxIdentityExpiry, defaultMaxIdentityExpiry)
	maxAge := positiveOrDefault(s.MaxIdentityAge, defaultMaxIdentityAge)
	acceptedUntil := identity.ExpiresAt.Add(leeway)
	if t := identity.IssuedAt.Add(maxAge); t.Before(acceptedUntil) {
		acceptedUntil = t
	}
	ttl := min(acceptedUntil.Sub(now), maxExpiry+leeway)
	if ttl <= 0 {
		return nil
	}
	return s.Replay.MarkUsed(ctx, clientKey, identity.ID, ttl)
}

// completeAccessClaims sets the claims that the server controls.
func (s *Server) completeAccessClaims(c *AccessClaims, identity *IdentityClaims, now time.Time) error {
	if c == nil {
		return errors.New("auth: ClaimsFilter returned nil claims")
	}
	if c.Subject == "" || len(c.Audience) == 0 {
		return errors.New("auth: ClaimsFilter must set sub and aud")
	}
	if c.ExpiresAt == nil {
		c.ExpiresAt = jwt.NewNumericDate(now.Add(positiveOrDefault(s.AccessTokenTTL, defaultAccessTokenTTL)))
	}
	if !c.ExpiresAt.After(now) {
		return errors.New("auth: ClaimsFilter set exp in the past")
	}
	jti, err := randomID()
	if err != nil {
		return err
	}
	c.IssuedAt = jwt.NewNumericDate(now)
	c.NotBefore = jwt.NewNumericDate(now)
	c.ID = jti
	c.ClientID = identity.Issuer
	return nil
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// positiveOrDefault returns value if it is positive, and fallback otherwise.
func positiveOrDefault[T time.Duration](value, fallback T) T {
	if value > 0 {
		return value
	}
	return fallback
}

func bearerToken(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", invalidClient("Authorization header is required", nil)
	}
	if len(values) > 1 {
		return "", invalidRequest("more than one Authorization header")
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", invalidClient("Authorization scheme must be Bearer", nil)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", invalidClient("bearer token is empty", nil)
	}
	return token, nil
}

func parseTokenRequest(w http.ResponseWriter, r *http.Request) (*TokenRequest, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, invalidRequest("Content-Type must be application/x-www-form-urlencoded")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	if err := r.ParseForm(); err != nil {
		return nil, invalidRequest("bad form body")
	}
	form := r.PostForm
	for _, k := range []string{"grant_type", "scope"} {
		if len(form[k]) > 1 {
			return nil, invalidRequest(k + " is repeated")
		}
	}
	for _, k := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		if form.Has(k) {
			return nil, invalidRequest("use only the bearer identity token to authenticate")
		}
	}
	switch gt := form.Get("grant_type"); gt {
	case GrantTypeClientCredentials:
	case "":
		return nil, invalidRequest("grant_type is required")
	default:
		return nil, newError(codeUnsupportedGrantType, http.StatusBadRequest, "grant_type must be "+GrantTypeClientCredentials, nil)
	}
	scopes, err := ParseScope(form.Get("scope"))
	if err != nil {
		return nil, invalidScope("bad scope value", err)
	}
	var auds []string
	for _, a := range form["audience"] {
		if a == "" {
			return nil, invalidRequest("audience is empty")
		}
		auds = append(auds, a)
	}
	return &TokenRequest{Scopes: scopes, Audiences: auds}, nil
}

func writeTokenResponse(w http.ResponseWriter, resp *TokenResponse) {
	writeJSON(w, http.StatusOK, resp)
}

func writeError(w http.ResponseWriter, err *serverError) {
	status := err.Status
	if status == 0 {
		status = http.StatusBadRequest
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer error=%q", err.Code))
	}
	writeJSON(w, status, err)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return b64.EncodeToString(b[:]), nil
}
