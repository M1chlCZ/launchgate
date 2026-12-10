package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRunDispatchesAuditCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LAUNCH_ORIGIN", "https://example.test")
	t.Setenv("LAUNCH_STATE_DIR", dir)
	if err := appendAudit(dir, AuditEntry{
		Time: time.Now().UTC(), Result: resultAdmit, Reason: auditReasonOK, Invitation: "aaa",
	}); err != nil {
		t.Fatal(err)
	}
	if err := appendAudit(dir, AuditEntry{
		Time: time.Now().UTC(), Result: resultRefuse, Reason: auditReasonInvalidInvitation,
	}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"audit"}, &out); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSuffix(out.String(), "\n"), "\n") + 1; lines != 2 {
		t.Fatalf("audit output: %q", out.String())
	}
	out.Reset()
	if err := run([]string{"audit", "-result", "refuse"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `"result":"admit"`) || !strings.Contains(out.String(), `"result":"refuse"`) {
		t.Fatalf("filtered output: %q", out.String())
	}
	out.Reset()
	if err := run([]string{"audit", "-limit", "1"}, &out); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSuffix(out.String(), "\n"), "\n") + 1; lines != 1 {
		t.Fatalf("limited output: %q", out.String())
	}
	if err := run(nil, &out); err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("command list: %v", err)
	}
}
