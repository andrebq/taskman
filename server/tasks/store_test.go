package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/andrebq/taskman/api"
	"github.com/andrebq/taskman/runner"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "tasks.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// addTask inserts a task with SQL, as an operator does.
func addTask(t *testing.T, s *Store, clientID, taskID, doc string) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO tasks (client_id, task_id, document) VALUES (?, ?, ?)`, clientID, taskID, doc); err != nil {
		t.Fatal(err)
	}
}

type outputRow struct {
	seq int64
	out runner.TaskOutput
}

func outputs(t *testing.T, s *Store, taskID string) []outputRow {
	t.Helper()
	rows, err := s.db.Query(`SELECT seq, document FROM task_output WHERE task_id = ? ORDER BY seq`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []outputRow
	for rows.Next() {
		var (
			r   outputRow
			doc []byte
		)
		if err := rows.Scan(&r.seq, &doc); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(doc, &r.out); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func lines(idx ...int) []runner.Line {
	out := make([]runner.Line, len(idx))
	for i, n := range idx {
		out[i] = runner.Line{Idx: n, Content: "line"}
	}
	return out
}

func idxs(ls []runner.Line) []int {
	out := make([]int, len(ls))
	for i, l := range ls {
		out[i] = l.Idx
	}
	return out
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestListTasks(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	addTask(t, s, "client-a", "t2", `{"driver":"shell","arguments":["echo","2"]}`)
	addTask(t, s, "client-a", "t1", `{"id":"ignored","driver":"shell","env":{"A":"1"}}`)
	addTask(t, s, "client-b", "t3", `{"driver":"shell"}`)
	if _, err := s.db.Exec(`INSERT INTO tasks (client_id, task_id, open, document) VALUES ('client-a', 't4', 0, '{}')`); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListTasks(ctx, "client-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "t2" || got[1].ID != "t1" {
		t.Fatalf("got %+v, want open tasks t2, t1 in insert order", got)
	}
	if got[0].Driver != "shell" || len(got[0].Arguments) != 2 || got[1].Env["A"] != "1" {
		t.Fatalf("documents not decoded: %+v", got)
	}
	if got, err := s.ListTasks(ctx, "nobody"); err != nil || len(got) != 0 {
		t.Fatalf("unknown client: got %v, %v", got, err)
	}
}

func TestSchemaRejectsBadRows(t *testing.T) {
	s := openTestStore(t)
	bad := []string{
		`INSERT INTO tasks (client_id, task_id, document) VALUES ('c', 't', 'not json')`,
		`INSERT INTO tasks (client_id, task_id, document) VALUES ('', 't', '{}')`,
		`INSERT INTO tasks (client_id, task_id, document) VALUES ('c', '', '{}')`,
		`INSERT INTO task_output (task_id, document) VALUES ('missing', '{}')`,
	}
	for _, q := range bad {
		if _, err := s.db.Exec(q); err == nil {
			t.Errorf("%s: want error", q)
		}
	}
}

func TestWriteOutputNotFound(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	addTask(t, s, "client-a", "t1", `{}`)
	for _, tc := range []struct{ client, task string }{{"client-a", "missing"}, {"client-b", "t1"}} {
		err := s.WriteOutput(ctx, tc.client, &runner.TaskOutput{TaskID: tc.task, Stdout: lines(0)})
		if !errors.Is(err, api.ErrNotFound) {
			t.Errorf("client %s task %s: got %v, want ErrNotFound", tc.client, tc.task, err)
		}
	}
}

func TestWriteOutputInvalid(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	addTask(t, s, "c", "t1", `{}`)
	bad := map[string]*runner.TaskOutput{
		"nil":                nil,
		"no task id":         {Stdout: lines(0)},
		"negative index":     {TaskID: "t1", Stdout: lines(-1)},
		"stdout not sorted":  {TaskID: "t1", Stdout: lines(1, 0)},
		"stderr repeated":    {TaskID: "t1", Stderr: lines(2, 2)},
		"exit without done":  {TaskID: "t1", ExitCode: 1},
		"error without done": {TaskID: "t1", Error: "boom"},
	}
	for name, out := range bad {
		if err := s.WriteOutput(ctx, "c", out); !errors.Is(err, api.ErrInvalidOutput) {
			t.Errorf("%s: got %v, want ErrInvalidOutput", name, err)
		}
	}
	if got := outputs(t, s, "t1"); len(got) != 0 {
		t.Fatalf("invalid output was stored: %+v", got)
	}
}

func TestWriteOutputFlow(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	addTask(t, s, "c", "t1", `{}`)
	write := func(out *runner.TaskOutput) error {
		t.Helper()
		out.TaskID = "t1"
		return s.WriteOutput(ctx, "c", out)
	}

	if err := write(&runner.TaskOutput{Stdout: lines(0, 1), Stderr: lines(0)}); err != nil {
		t.Fatal(err)
	}
	// The same batch again stores nothing.
	if err := write(&runner.TaskOutput{Stdout: lines(0, 1), Stderr: lines(0)}); err != nil {
		t.Fatal(err)
	}
	// A batch that overlaps the stored lines stores only the new lines.
	// A gap (index 4) is allowed.
	if err := write(&runner.TaskOutput{Stdout: lines(1, 2, 4)}); err != nil {
		t.Fatal(err)
	}
	// An empty batch stores nothing.
	if err := write(&runner.TaskOutput{}); err != nil {
		t.Fatal(err)
	}
	if err := write(&runner.TaskOutput{Stderr: lines(1), Done: true, ExitCode: 3, Error: "exit status 3"}); err != nil {
		t.Fatal(err)
	}

	rows := outputs(t, s, "t1")
	if len(rows) != 3 {
		t.Fatalf("got %d output rows, want 3: %+v", len(rows), rows)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].seq <= rows[i-1].seq {
			t.Fatalf("seq is not increasing: %+v", rows)
		}
	}
	checks := []struct{ stdout, stderr []int }{{[]int{0, 1}, []int{0}}, {[]int{2, 4}, []int{}}, {[]int{}, []int{1}}}
	for i, c := range checks {
		if !equalInts(idxs(rows[i].out.Stdout), c.stdout) || !equalInts(idxs(rows[i].out.Stderr), c.stderr) {
			t.Errorf("row %d: got stdout %v stderr %v, want %v %v", i, idxs(rows[i].out.Stdout), idxs(rows[i].out.Stderr), c.stdout, c.stderr)
		}
	}
	last := rows[2].out
	if !last.Done || last.ExitCode != 3 || last.Error != "exit status 3" || last.TaskID != "t1" {
		t.Fatalf("final row: got %+v", last)
	}

	// The task is closed.
	if got, _ := s.ListTasks(ctx, "c"); len(got) != 0 {
		t.Fatalf("closed task is listed: %+v", got)
	}
	// The final upload again is not an error, and stores nothing.
	if err := write(&runner.TaskOutput{Stderr: lines(1), Done: true, ExitCode: 3, Error: "exit status 3"}); err != nil {
		t.Fatalf("repeated final upload: %v", err)
	}
	// New data after done is a conflict.
	if err := write(&runner.TaskOutput{Stdout: lines(5)}); !errors.Is(err, api.ErrConflict) {
		t.Fatalf("lines after done: got %v, want ErrConflict", err)
	}
	if err := write(&runner.TaskOutput{}); !errors.Is(err, api.ErrConflict) {
		t.Fatalf("empty upload after done: got %v, want ErrConflict", err)
	}
	if got := outputs(t, s, "t1"); len(got) != 3 {
		t.Fatalf("got %d output rows after done, want 3", len(got))
	}
}

func TestWriteOutputConcurrentRetries(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	addTask(t, s, "c", "t1", `{}`)
	var (
		wg   sync.WaitGroup
		errs atomic.Int32
	)
	for range 16 {
		wg.Go(func() {
			if err := s.WriteOutput(ctx, "c", &runner.TaskOutput{TaskID: "t1", Stdout: lines(0, 1, 2)}); err != nil {
				t.Error(err)
				errs.Add(1)
			}
		})
	}
	wg.Wait()
	if errs.Load() > 0 {
		return
	}
	if got := outputs(t, s, "t1"); len(got) != 1 {
		t.Fatalf("got %d output rows, want 1", len(got))
	}
}

func TestDeleteTaskDeletesOutput(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	addTask(t, s, "c", "t1", `{}`)
	if err := s.WriteOutput(ctx, "c", &runner.TaskOutput{TaskID: "t1", Stdout: lines(0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM tasks WHERE task_id = 't1'`); err != nil {
		t.Fatal(err)
	}
	if got := outputs(t, s, "t1"); len(got) != 0 {
		t.Fatalf("output of deleted task: %+v", got)
	}
}

func TestAddTask(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	task := &runner.TaskDef{ID: "t1", Driver: "raw_exec", Arguments: []string{"echo", "hi"}, Env: map[string]string{"A": "1"}}
	if err := s.AddTask(ctx, "c1", task); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTask(ctx, "c2", &runner.TaskDef{ID: "t1", Driver: "raw_exec"}); !errors.Is(err, ErrTaskExists) {
		t.Fatalf("same id for another client: got %v, want ErrTaskExists", err)
	}
	if err := s.AddTask(ctx, "c1", &runner.TaskDef{Driver: "raw_exec"}); err == nil {
		t.Fatal("empty task id: got nil error")
	}
	if err := s.AddTask(ctx, "", &runner.TaskDef{ID: "t2", Driver: "raw_exec"}); err == nil {
		t.Fatal("empty client id: got nil error")
	}

	got, err := s.ListTasks(ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "t1" || got[0].Arguments[1] != "hi" || got[0].Env["A"] != "1" {
		t.Fatalf("ListTasks: got %+v", got)
	}
	var doc map[string]any
	if err := s.db.QueryRow(`SELECT document FROM tasks WHERE task_id = 't1'`).Scan(jsonScanner{&doc}); err != nil {
		t.Fatal(err)
	}
	if doc["id"] != "" {
		t.Fatalf("document keeps the id: %v", doc["id"])
	}
}

// jsonScanner decodes a JSON column into v.
type jsonScanner struct{ v any }

func (s jsonScanner) Scan(src any) error {
	switch b := src.(type) {
	case []byte:
		return json.Unmarshal(b, s.v)
	case string:
		return json.Unmarshal([]byte(b), s.v)
	}
	return errors.New("jsonScanner: not text")
}

func TestGetTask(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	if _, err := s.GetTask(ctx, "t1"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("task that does not exist: got %v, want ErrTaskNotFound", err)
	}
	def := &runner.TaskDef{ID: "t1", Driver: "raw_exec", Arguments: []string{"echo", "hi"}}
	if err := s.AddTask(ctx, "client-a", def); err != nil {
		t.Fatal(err)
	}
	task, err := s.GetTask(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if !task.Open || task.ClientID != "client-a" || task.Def.ID != "t1" || task.Def.Driver != "raw_exec" || len(task.Outputs) != 0 {
		t.Fatalf("new task: got %+v", task)
	}

	if err := s.WriteOutput(ctx, "client-a", &runner.TaskOutput{TaskID: "t1", Stdout: lines(0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteOutput(ctx, "client-a", &runner.TaskOutput{TaskID: "t1", Stderr: lines(0), Done: true, ExitCode: 3, Error: "failed"}); err != nil {
		t.Fatal(err)
	}
	task, err = s.GetTask(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if task.Open || len(task.Outputs) != 2 {
		t.Fatalf("done task: got %+v", task)
	}
	if first := task.Outputs[0]; len(first.Stdout) != 1 || first.Done {
		t.Fatalf("first output: got %+v", first)
	}
	if last := task.Outputs[1]; !last.Done || last.ExitCode != 3 || last.Error != "failed" || len(last.Stderr) != 1 {
		t.Fatalf("last output: got %+v", last)
	}
}
