package auth

import (
	"errors"
	"net/http"
)

// OAuth 2.0 error codes (RFC 6749, section 5.2).
const (
	codeInvalidRequest       = "invalid_request"
	codeInvalidClient        = "invalid_client"
	codeInvalidGrant         = "invalid_grant"
	codeUnauthorizedClient   = "unauthorized_client"
	codeUnsupportedGrantType = "unsupported_grant_type"
	codeInvalidScope         = "invalid_scope"
	codeServerError          = "server_error"
	codeInvalidToken         = "invalid_token"
)

var (
	ErrUnknownClient  = errors.New("auth: unknown client")
	ErrInvalidScope   = errors.New("auth: invalid scope")
	ErrInvalidRequest = errors.New("auth: invalid request")
	ErrAccessDenied   = errors.New("auth: access denied")
	ErrReplayed       = errors.New("auth: identity token already used")
)

type serverError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	Status      int    `json:"-"`

	cause error
}

func (e *serverError) Error() string {
	if e.Description == "" {
		return "auth: " + e.Code
	}
	return "auth: " + e.Code + ": " + e.Description
}

func (e *serverError) Unwrap() error { return e.cause }

func newError(code string, status int, desc string, cause error) *serverError {
	return &serverError{Code: code, Description: desc, Status: status, cause: cause}
}

func invalidRequest(desc string) *serverError {
	return newError(codeInvalidRequest, http.StatusBadRequest, desc, nil)
}

func invalidClient(desc string, cause error) *serverError {
	return newError(codeInvalidClient, http.StatusUnauthorized, desc, cause)
}

func invalidScope(desc string, cause error) *serverError {
	return newError(codeInvalidScope, http.StatusBadRequest, desc, cause)
}

func internalError(cause error) *serverError {
	return newError(codeServerError, http.StatusInternalServerError, "", cause)
}

func toError(err error) *serverError {
	var oe *serverError
	switch {
	case errors.As(err, &oe):
		return oe
	case errors.Is(err, ErrUnknownClient):
		return invalidClient("unknown client", err)
	case errors.Is(err, ErrReplayed):
		return invalidClient("identity token already used", err)
	case errors.Is(err, ErrInvalidScope):
		return invalidScope("requested scope is not allowed", err)
	case errors.Is(err, ErrInvalidRequest):
		return newError(codeInvalidRequest, http.StatusBadRequest, "request is not valid for this client", err)
	case errors.Is(err, ErrAccessDenied):
		return newError(codeUnauthorizedClient, http.StatusBadRequest, "client is not allowed to obtain this token", err)
	default:
		return internalError(err)
	}
}
