// Package tasks stores the tasks of the taskman server and the output that
// the agents upload. Store implements api.TaskLister and api.OutputWriter.
//
// The data is in two sqlite tables. Open creates them if they do not exist.
// They can be in the same database file as the server/auth tables.
//
//	tasks (client_id, task_id, open, document, stdout_next, stderr_next)
//	task_output (task_id, seq, document)
//
// To add a task, call Store.AddTask, or insert a row in tasks:
//
//	INSERT INTO tasks (client_id, task_id, document)
//	VALUES ('urn:taskman:ed25519:<key>', 'task-1',
//	        '{"driver":"shell","arguments":["echo","hello"]}');
//
// client_id is the ClientID claim of the access token: the prefix
// "urn:taskman:ed25519:" and the unpadded base64url encoding of the client
// Ed25519 public key. task_id is unique over all clients. document is a
// runner.TaskDef as JSON. The task_id column replaces the "id" field of the
// document. open defaults to 1, and the next line indexes default to 0.
//
// Each upload that has new data adds one row to task_output. seq is one
// global sequence, so the rows of a task in seq order are the output in the
// order that the server received it. document is a runner.TaskOutput as
// JSON, with only the lines that are new. The upload with done set closes
// the task (open = 0), and the agent stops getting it from ListTasks.
//
// stdout_next and stderr_next are the next line index that the server
// expects for each stream. The agent sends a batch again if an upload fails,
// so the server can get lines that it already stored. It drops the lines
// with an index below the next index, and stores only the new lines. Gaps
// are allowed, because the agent drops lines when its queue is full.
package tasks
