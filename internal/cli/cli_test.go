package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIOrderIndependentFlagsAndMultiOutput(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "slow.log")
	htmlPath := filepath.Join(tmp, "out.html")
	mdPath := filepath.Join(tmp, "out.md")
	jsonPath := filepath.Join(tmp, "out.json")
	promptPath := filepath.Join(tmp, "prompt.md")

	sample := `{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"app.events","command":{"find":"events","filter":{"kind":"click"}},"planSummary":"COLLSCAN","docsExamined":5000,"nreturned":5,"durationMillis":420,"cpuNanos":200000000,"storage":{"data":{"bytesRead":2097152}}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	// Positional file comes BEFORE flags on purpose.
	code := Run([]string{
		"analyze", logPath,
		"--format", "json",
		"-o", htmlPath,
		"--out", mdPath,
		"-o", jsonPath,
		"--export-prompt", promptPath,
	}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, stderr.String())
	}

	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid JSON stdout, got error: %v", err)
	}
	for _, p := range []string{htmlPath, mdPath, jsonPath, promptPath} {
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty output file %s (err=%v)", p, err)
		}
	}
}

func TestCLIStdinGzipAndPromptStdout(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"db.c","command":{"find":"c","filter":{"a":1}},"planSummary":"COLLSCAN","docsExamined":3000,"durationMillis":250,"cpuNanos":150000000}}` + "\n"))
	_ = zw.Close()

	outHTML := filepath.Join(t.TempDir(), "combo.html")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"analyze", "-", "-o", outHTML, "--export-prompt", "-"}, &gz, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 for gzip stdin + prompt stdout, got %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Principal MongoDB DBA Diagnostic Prompt") {
		t.Fatalf("unexpected prompt output: %s", stdout.String())
	}
	if info, err := os.Stat(outHTML); err != nil || info.Size() == 0 {
		t.Fatalf("expected -o html file alongside --export-prompt - (err=%v)", err)
	}
}

func TestCLISingleDashExportPromptAndOverwriteGuard(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "sample.log")
	promptOut := filepath.Join(tmp, "out-prompt.md")
	sample := `{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"db.c","command":{"find":"c","filter":{"a":1}},"planSummary":"COLLSCAN","docsExamined":3000,"durationMillis":250}}` + "\n"
	if err := os.WriteFile(logPath, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	// Single-dash -export-prompt with file argument after positional logPath.
	if code := Run([]string{"analyze", logPath, "-export-prompt", promptOut}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("single-dash -export-prompt <file> failed (%d): %s", code, stderr.String())
	}
	if info, err := os.Stat(promptOut); err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty promptOut file (err=%v)", err)
	}

	// Single-dash -export-prompt - (must NOT hang waiting on stdin!).
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"analyze", logPath, "-export-prompt", "-"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("single-dash -export-prompt - failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Principal MongoDB DBA Diagnostic Prompt") {
		t.Fatalf("expected prompt output on stdout, got: %s", stdout.String())
	}

	// Output overwriting input file must return usage error (exit 2) without touching the file.
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"analyze", logPath, "-export-prompt", logPath}, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 when overwriting input file, got %d (%s)", code, stderr.String())
	}
}

func TestCLIDemoDiffAndExitCodes(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"demo"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("demo failed with %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "MONGO-COLLSCAN-001") {
		t.Fatalf("expected demo output to trigger MONGO-COLLSCAN-001")
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"demo", "diff", "--no-color"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("demo diff failed with %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Top Improved Query Shapes") {
		t.Fatalf("expected demo diff output to include improved shapes")
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"unknowncmd"}, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"analyze", "does-not-exist.log"}, nil, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for missing file, got %d", code)
	}
}
