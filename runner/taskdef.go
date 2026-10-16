package runner

type (
	TaskDef struct {
		ID        string   `json:"id"`
		Driver    string   `json:"driver"`
		Arguments []string `json:"arguments"`
		Input     string   `json:"input"`
		// Env has extra environment variables for the task. The agent
		// can remove variables, and can replace their values with its
		// own values.
		Env map[string]string `json:"env,omitempty"`
	}

	TaskOutput struct {
		TaskID   string `json:"id"`
		Stdout   []Line `json:"partialStdout"`
		Stderr   []Line `json:"partialStderr"`
		ExitCode int    `json:"exitCode,omitempty"`
		Done     bool   `json:"done"`
		Error    string `json:"error"`
	}

	Line struct {
		Idx     int    `json:"i"`
		Content string `json:"c"`
	}
)
