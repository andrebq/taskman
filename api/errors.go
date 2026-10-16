package api

import (
	"encoding/json"
	"errors"
	"net/http"
)

const (
	codeInvalidRequest = "invalid_request"
	codeForbidden      = "forbidden"
	codeNotFound       = "not_found"
	codeInvalidOutput  = "invalid_output"
	codeConflict       = "conflict"
	codeServerError    = "server_error"
)

// apiError is the JSON body of every error response.
type apiError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func newError(code, desc string) *apiError {
	return &apiError{Code: code, Description: desc}
}

// writeError maps err to a status code and writes it. The response does not
// include the text of err, because err can contain internal details.
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrForbidden):
		writeJSON(w, http.StatusForbidden, newError(codeForbidden, "client is not allowed to access this task"))
	case errors.Is(err, ErrNotFound):
		writeJSON(w, http.StatusNotFound, newError(codeNotFound, "task does not exist"))
	case errors.Is(err, ErrInvalidOutput):
		writeJSON(w, http.StatusUnprocessableEntity, newError(codeInvalidOutput, "output is not valid for this task"))
	case errors.Is(err, ErrConflict):
		writeJSON(w, http.StatusConflict, newError(codeConflict, "output conflicts with the task state"))
	default:
		h.logger().ErrorContext(r.Context(), "api: request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusInternalServerError, newError(codeServerError, ""))
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
