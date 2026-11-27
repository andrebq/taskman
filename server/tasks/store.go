package tasks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/andrebq/taskman/api"
	"github.com/andrebq/taskman/internal/sqldb"
	"github.com/andrebq/taskman/runner"
)

var (
	_ api.TaskLister   = (*Store)(nil)
	_ api.OutputWriter = (*Store)(nil)
)

var (
	// ErrTaskExists means that AddTask got a task ID that is in use.
	ErrTaskExists = errors.New("tasks: task exists")
	// ErrTaskNotFound means that GetTask got a task ID that is not in use.
	ErrTaskNotFound = errors.New("tasks: task not found")
)

// Task is a stored task with the output that the agent uploaded for it.
type Task struct {
	// ClientID is the client ID of the agent that runs the task.
	ClientID string
	Def      runner.TaskDef
	// Open is true until the agent uploads the output with done set.
	Open bool
	// Outputs has the uploads in the order that the server received them.
	// Each upload has only the lines that were new.
	Outputs []runner.TaskOutput
}

const schema = `
CREATE TABLE IF NOT EXISTS tasks (
	client_id   TEXT    NOT NULL CHECK (client_id <> ''),
	task_id     TEXT    NOT NULL PRIMARY KEY CHECK (task_id <> ''),
	open        INTEGER NOT NULL DEFAULT 1 CHECK (open IN (0, 1)),
	document    TEXT    NOT NULL CHECK (json_valid(document)),
	stdout_next INTEGER NOT NULL DEFAULT 0 CHECK (stdout_next >= 0),
	stderr_next INTEGER NOT NULL DEFAULT 0 CHECK (stderr_next >= 0)
);
CREATE INDEX IF NOT EXISTS tasks_open_by_client ON tasks (client_id) WHERE open = 1;

CREATE TABLE IF NOT EXISTS task_output (
	task_id  TEXT    NOT NULL REFERENCES tasks (task_id) ON DELETE CASCADE,
	seq      INTEGER PRIMARY KEY AUTOINCREMENT,
	document TEXT    NOT NULL CHECK (json_valid(document))
);
CREATE INDEX IF NOT EXISTS task_output_by_task ON task_output (task_id, seq);
`

// Store keeps tasks and task output in a sqlite database.
type Store struct {
	db *sql.DB
}

// Open opens the database at path with sqldb.Open, and creates the tables
// if they do not exist.
func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sqldb.Open(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("tasks: %w", err)
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("tasks: create schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// AddTask adds an open task for the client. task.ID is the task_id, and
// the rest of task is the document. It returns ErrTaskExists if a task with
// the same ID exists, for this client or for another client.
func (s *Store) AddTask(ctx context.Context, clientID string, task *runner.TaskDef) error {
	if clientID == "" {
		return errors.New("tasks: client id is empty")
	}
	if task.ID == "" {
		return errors.New("tasks: task id is empty")
	}
	doc := *task
	doc.ID = "" // the task_id column has the ID
	data, err := json.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("tasks: add: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO tasks (client_id, task_id, document) VALUES (?, ?, ?) ON CONFLICT (task_id) DO NOTHING`,
		clientID, task.ID, data)
	if err != nil {
		return fmt.Errorf("tasks: add: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("tasks: add: %w", err)
	} else if n == 0 {
		return fmt.Errorf("%w: %q", ErrTaskExists, task.ID)
	}
	return nil
}

// GetTask returns the task with its output. It returns ErrTaskNotFound if
// the task does not exist. It is for operators: it does not check the client.
func (s *Store) GetTask(ctx context.Context, taskID string) (*Task, error) {
	// One read transaction, so that the task state and the output agree.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("tasks: get: %w", err)
	}
	defer tx.Rollback()

	task := &Task{}
	var doc []byte
	err = tx.QueryRowContext(ctx,
		`SELECT client_id, open, document FROM tasks WHERE task_id = ?`, taskID,
	).Scan(&task.ClientID, &task.Open, &doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %q", ErrTaskNotFound, taskID)
	}
	if err != nil {
		return nil, fmt.Errorf("tasks: get: %w", err)
	}
	if err := json.Unmarshal(doc, &task.Def); err != nil {
		return nil, fmt.Errorf("tasks: task %q has a bad document: %w", taskID, err)
	}
	task.Def.ID = taskID

	rows, err := tx.QueryContext(ctx,
		`SELECT document FROM task_output WHERE task_id = ? ORDER BY seq`, taskID)
	if err != nil {
		return nil, fmt.Errorf("tasks: get: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var out runner.TaskOutput
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("tasks: get: %w", err)
		}
		if err := json.Unmarshal(doc, &out); err != nil {
			return nil, fmt.Errorf("tasks: task %q has a bad output document: %w", taskID, err)
		}
		task.Outputs = append(task.Outputs, out)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tasks: get: %w", err)
	}
	return task, nil
}

// ListTasks implements api.TaskLister. It returns the open tasks of the
// client, in the order that they were inserted.
func (s *Store) ListTasks(ctx context.Context, clientID string) ([]runner.TaskDef, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT task_id, document FROM tasks WHERE client_id = ? AND open = 1 ORDER BY rowid`,
		clientID)
	if err != nil {
		return nil, fmt.Errorf("tasks: list: %w", err)
	}
	defer rows.Close()
	var out []runner.TaskDef
	for rows.Next() {
		var (
			id  string
			doc []byte
			def runner.TaskDef
		)
		if err := rows.Scan(&id, &doc); err != nil {
			return nil, fmt.Errorf("tasks: list: %w", err)
		}
		if err := json.Unmarshal(doc, &def); err != nil {
			return nil, fmt.Errorf("tasks: task %q has a bad document: %w", id, err)
		}
		def.ID = id
		out = append(out, def)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tasks: list: %w", err)
	}
	return out, nil
}

// WriteOutput implements api.OutputWriter.
//
// It returns api.ErrNotFound if the task does not exist or belongs to
// another client, api.ErrInvalidOutput if the output is not valid, and
// api.ErrConflict if the task is closed and the output has new data. Lines
// that the server already stored are dropped, so a repeated upload is not
// an error.
func (s *Store) WriteOutput(ctx context.Context, clientID string, out *runner.TaskOutput) error {
	if err := validate(out); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("tasks: write output: %w", err)
	}
	defer tx.Rollback()

	var (
		owner                  string
		open                   bool
		stdoutNext, stderrNext int
	)
	err = tx.QueryRowContext(ctx,
		`SELECT client_id, open, stdout_next, stderr_next FROM tasks WHERE task_id = ?`,
		out.TaskID,
	).Scan(&owner, &open, &stdoutNext, &stderrNext)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: task %q", api.ErrNotFound, out.TaskID)
	}
	if err != nil {
		return fmt.Errorf("tasks: write output: %w", err)
	}
	if owner != clientID {
		// Do not tell the client that the task of another client exists.
		return fmt.Errorf("%w: task %q", api.ErrNotFound, out.TaskID)
	}

	stdout, stdoutNext := newLines(out.Stdout, stdoutNext)
	stderr, stderrNext := newLines(out.Stderr, stderrNext)
	hasLines := len(stdout) > 0 || len(stderr) > 0
	switch {
	case !open && out.Done && !hasLines:
		// The agent sent the final upload again, because it did not
		// get the response to the first one.
		return nil
	case !open:
		return fmt.Errorf("%w: task %q is closed", api.ErrConflict, out.TaskID)
	case !out.Done && !hasLines:
		return nil
	}

	doc, err := json.Marshal(&runner.TaskOutput{
		TaskID:   out.TaskID,
		Stdout:   stdout,
		Stderr:   stderr,
		ExitCode: out.ExitCode,
		Done:     out.Done,
		Error:    out.Error,
	})
	if err != nil {
		return fmt.Errorf("tasks: write output: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO task_output (task_id, document) VALUES (?, ?)`, out.TaskID, doc,
	); err != nil {
		return fmt.Errorf("tasks: write output: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE tasks SET stdout_next = ?, stderr_next = ?, open = ? WHERE task_id = ?`,
		stdoutNext, stderrNext, !out.Done, out.TaskID,
	); err != nil {
		return fmt.Errorf("tasks: write output: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("tasks: write output: %w", err)
	}
	return nil
}

// validate checks the parts of out that do not depend on the stored task.
func validate(out *runner.TaskOutput) error {
	if out == nil || out.TaskID == "" {
		return fmt.Errorf("%w: no task id", api.ErrInvalidOutput)
	}
	if !out.Done && (out.ExitCode != 0 || out.Error != "") {
		return fmt.Errorf("%w: exit code or error without done", api.ErrInvalidOutput)
	}
	for name, lines := range map[string][]runner.Line{"stdout": out.Stdout, "stderr": out.Stderr} {
		for i, l := range lines {
			if l.Idx < 0 {
				return fmt.Errorf("%w: %s line index %d is negative", api.ErrInvalidOutput, name, l.Idx)
			}
			if i > 0 && l.Idx <= lines[i-1].Idx {
				return fmt.Errorf("%w: %s line indexes are not in increasing order", api.ErrInvalidOutput, name)
			}
		}
	}
	return nil
}

// newLines returns the lines with an index of at least next, and the next
// index after them. lines must be in increasing index order.
func newLines(lines []runner.Line, next int) ([]runner.Line, int) {
	i := 0
	for i < len(lines) && lines[i].Idx < next {
		i++
	}
	fresh := lines[i:]
	if len(fresh) > 0 {
		next = fresh[len(fresh)-1].Idx + 1
	}
	if fresh == nil {
		fresh = []runner.Line{}
	}
	return fresh, next
}
