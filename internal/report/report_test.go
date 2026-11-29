package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cloudbillrescue/mongodigest/internal/digest"
)

func TestZeroLeakRedactionAcrossAllOutputs(t *testing.T) {
	canaries := []string{
		"SECRET_USER_EMAIL@example.com",
		"SECRET_TXN_999888",
		"SECRET_TOKEN_XYZ",
		"SECRET_PHONE_13800138000",
	}

	raw := strings.Join([]string{
		`{"t":{"$date":"2026-11-15T10:00:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"pii.accounts","command":{"find":"accounts","filter":{"email":"SECRET_USER_EMAIL@example.com","phone":"SECRET_PHONE_13800138000","txn":{"$in":["SECRET_TXN_999888","SECRET_TOKEN_XYZ"]}},"sort":{"createdAt":-1}},"planSummary":"COLLSCAN","docsExamined":50000,"nreturned":2,"durationMillis":1200,"cpuNanos":800000000,"storage":{"data":{"bytesRead":8388608}}}}`,
		`{"t":{"$date":"2026-11-15T10:05:00Z"},"msg":"Slow query","attr":{"type":"command","ns":"pii.accounts","command":{"aggregate":"accounts","pipeline":[{"$match":{"token":"SECRET_TOKEN_XYZ"}},{"$sort":{"createdAt":-1}}]},"planSummary":"COLLSCAN","docsExamined":40000,"nreturned":1,"durationMillis":900,"cpuNanos":600000000}}`,
	}, "\n")

	a, err := digest.AnalyzeReader(strings.NewReader(raw), "pii.log", digest.AnalyzeOptions{})
	if err != nil {
		t.Fatalf("AnalyzeReader error: %v", err)
	}

	var termBuf, jsonBuf, mdBuf, htmlBuf, promptBuf bytes.Buffer
	if err := WriteAnalysisTerminal(&termBuf, a, false); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&jsonBuf, a); err != nil {
		t.Fatal(err)
	}
	if err := WriteAnalysisMarkdown(&mdBuf, a); err != nil {
		t.Fatal(err)
	}
	if err := WriteAnalysisHTML(&htmlBuf, a); err != nil {
		t.Fatal(err)
	}
	if err := WriteAnalysisPrompt(&promptBuf, a); err != nil {
		t.Fatal(err)
	}

	outputs := map[string]string{
		"terminal": termBuf.String(),
		"json":     jsonBuf.String(),
		"markdown": mdBuf.String(),
		"html":     htmlBuf.String(),
		"prompt":   promptBuf.String(),
	}

	for name, out := range outputs {
		for _, secret := range canaries {
			if strings.Contains(out, secret) {
				t.Fatalf("redaction leak in %s: found %q", name, secret)
			}
		}
	}

	// Terminal must stay completely ad-free / URL-free.
	if strings.Contains(outputs["terminal"], "http://") || strings.Contains(outputs["terminal"], "https://") {
		t.Fatalf("terminal output must not contain URLs or ads")
	}
	// HTML must be offline self-contained (no external script/link tags) and include subtle CloudBillRescue footer.
	if strings.Contains(outputs["html"], "<script") || strings.Contains(outputs["html"], "https://fonts.") {
		t.Fatalf("html output must be strictly offline self-contained")
	}
	if !strings.Contains(outputs["html"], "https://cloudbillrescue.com/database-performance-rescue/") {
		t.Fatalf("html output missing subtle CloudBillRescue footer")
	}
	if !strings.Contains(outputs["markdown"], "https://cloudbillrescue.com/database-performance-rescue/") {
		t.Fatalf("markdown output missing subtle CloudBillRescue footer")
	}
}

func TestHeadlineInsightSkipsTrivialCollscan(t *testing.T) {
	a := &digest.Analysis{
		TotalCount:     27429,
		TotalDurMs:     3040600,
		TotalDocs:      10000,
		TotalReadBytes: 3860 * 1024 * 1024,
		CollscanCount:  3,
		CollscanDocs:   303,
		CollscanDurMs:  500,
	}
	if h := HeadlineInsight(a); h != "" {
		t.Fatalf("expected empty HeadlineInsight for trivial 303-doc COLLSCAN, got %q", h)
	}
}
