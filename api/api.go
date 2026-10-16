// Package api exposes the HTTP API that task runners (clients) use to fetch
// their tasks and to upload the output of those tasks.
//
// The package only translates HTTP requests into calls to TaskLister and
// OutputWriter. Storage and business rules (including authorization) belong
// to the implementations of those interfaces.
//
// Handlers expect auth.Server.Middleware to wrap them. The client identity
// comes from the ClientID of the access token claims.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner"
)

// Errors that TaskLister and OutputWriter return to select the HTTP status.
// Wrap them to add detail. Any other error is a server error.
var (
	// ErrForbidden means the client is not allowed to do the operation.
	ErrForbidden = errors.New("api: forbidden")
	// ErrNotFound means the task does not exist. Implementations can also
	// return it instead of ErrForbidden, to hide tasks of other clients.
	ErrNotFound = errors.New("api: not found")
	// ErrInvalidOutput means the output is not valid for the task, for
	// example a line index that is out of order or a task that is done.
	ErrInvalidOutput = errors.New("api: invalid output")
	// ErrConflict means the output conflicts with the current task state.
	ErrConflict = errors.New("api: conflict")
)

const defaultMaxOutputSize = 4 << 20

// TaskLister returns the tasks that a client must run.
type TaskLister interface {
	ListTasks(ctx context.Context, clientID string) ([]runner.TaskDef, error)
}

// OutputWriter stores the output that a client uploads for a task.
//
// The API checks that out.TaskID is equal to the task ID in the URL. The
// implementation checks that clientID is allowed to write output for the task.
type OutputWriter interface {
	WriteOutput(ctx context.Context, clientID string, out *runner.TaskOutput) error
}

type TaskListerFunc func(ctx context.Context, clientID string) ([]runner.TaskDef, error)

func (f TaskListerFunc) ListTasks(ctx context.Context, clientID string) ([]runner.TaskDef, error) {
	return f(ctx, clientID)
}

type OutputWriterFunc func(ctx context.Context, clientID string, out *runner.TaskOutput) error

func (f OutputWriterFunc) WriteOutput(ctx context.Context, clientID string, out *runner.TaskOutput) error {
	return f(ctx, clientID, out)
}

// TaskList is the response body of ListTasks.
type TaskList struct {
	Tasks []runner.TaskDef `json:"tasks"`
}

type Handler struct {
	Tasks   TaskLister
	Outputs OutputWriter

	// MaxOutputSize is the maximum size, in bytes, of an output request
	// body. The default is 4 MiB.
	MaxOutputSize int64
	// Logger receives the cause of server errors. The client gets only a
	// generic error. The default is slog.Default().
	Logger *slog.Logger
}

func (h *Handler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}

// Register adds the API routes to mux:
//
//	GET  /tasks             ListTasks
//	POST /tasks/{id}/output UploadOutput
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /tasks", h.ListTasks)
	mux.HandleFunc("POST /tasks/{id}/output", h.UploadOutput)
}

// ListTasks writes the tasks of the client as a TaskList.
func (h *Handler) ListTasks(w http.ResponseWriter, r *http.Request) {
	clientID, ok := h.clientID(w, r)
	if !ok {
		return
	}
	tasks, err := h.Tasks.ListTasks(r.Context(), clientID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if tasks == nil {
		tasks = []runner.TaskDef{}
	}
	writeJSON(w, http.StatusOK, &TaskList{Tasks: tasks})
}

// UploadOutput reads a runner.TaskOutput from the request body and gives it
// to the OutputWriter. An empty TaskID in the body takes the ID from the URL.
func (h *Handler) UploadOutput(w http.ResponseWriter, r *http.Request) {
	clientID, ok := h.clientID(w, r)
	if !ok {
		return
	}
	taskID := r.PathValue("id")
	if taskID == "" {
		writeJSON(w, http.StatusBadRequest, newError(codeInvalidRequest, "task id is required"))
		return
	}
	limit := h.MaxOutputSize
	if limit <= 0 {
		limit = defaultMaxOutputSize
	}
	out := &runner.TaskOutput{}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(out); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, newError(codeInvalidRequest, "request body is too large"))
			return
		}
		writeJSON(w, http.StatusBadRequest, newError(codeInvalidRequest, "request body is not a valid task output"))
		return
	}
	if dec.More() {
		writeJSON(w, http.StatusBadRequest, newError(codeInvalidRequest, "request body has more than one value"))
		return
	}
	if out.TaskID == "" {
		out.TaskID = taskID
	}
	if out.TaskID != taskID {
		writeJSON(w, http.StatusBadRequest, newError(codeInvalidRequest, "task id in body is not equal to task id in url"))
		return
	}
	if err := h.Outputs.WriteOutput(r.Context(), clientID, out); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clientID returns the ClientID of the access token. Middleware rejects
// requests without a valid token, so a missing ClientID means that the
// handler is not behind Middleware, or that the issuer did not set it.
// Both are configuration errors, so the response is a server error.
func (h *Handler) clientID(w http.ResponseWriter, r *http.Request) (string, bool) {
	claims, ok := auth.AccessClaimsFromContext(r.Context())
	if !ok {
		h.writeError(w, r, errors.New("api: no access claims in context, handler is not behind auth middleware"))
		return "", false
	}
	if claims.ClientID == "" {
		h.writeError(w, r, errors.New("api: access token has no client id"))
		return "", false
	}
	return claims.ClientID, true
}
