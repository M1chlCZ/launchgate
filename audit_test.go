package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func auditFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	entries := []AuditEntry{
		{
			Time: base, Result: resultAdmit, Reason: auditReasonOK, Invitation: "aaa",
			IP: "203.0.113.9", UserAgent: "first/1.0",
		},
		{
			Time: base.Add(time.Minute), Result: resultRefuse, Reason: auditReasonInvalidInvitation,
			IP: "198.51.100.4", UserAgent: "second/1.0",
		},
		{
			Time: base.Add(2 * time.Minute), Result: resultRefuse, Reason: auditReasonCodeRejected,
			Invitation: "aaa", IP: "203.0.113.9", UserAgent: "third/1.0",
		},
	}
	for _, entry := range entries {
		if err := appendAudit(dir, entry); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func auditUserAgents(t *testing.T, dir string, args ...string) []string {
	t.Helper()
	var out bytes.Buffer
	if err := auditCommand(dir, args, &out); err != nil {
		t.Fatalf("audit %v: %v", args, err)
	}
	agents := []string{}
	for line := range strings.SplitSeq(out.String(), "\n") {
		if line == "" {
			continue
		}
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("output line %q: %v", line, err)
		}
		agents = append(agents, entry.UserAgent)
	}
	return agents
}

func sameAgents(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range want {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func TestAppendAuditWritesOwnerOnlyJSONLines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stamp := time.Date(2026, 11, 3, 9, 15, 0, 0, time.UTC)
	first := AuditEntry{
		Time: stamp, Result: resultAdmit, Reason: auditReasonOK, Invitation: "aaa",
		IP: "203.0.113.9", UserAgent: "ua/1.0",
	}
	second := AuditEntry{
		Time: stamp.Add(time.Minute), Result: resultRefuse, Reason: auditReasonInvalidInvitation,
		IP: "198.51.100.4", UserAgent: "ua/2.0",
	}
	if err := appendAudit(dir, first); err != nil {
		t.Fatal(err)
	}
	if err := appendAudit(dir, second); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, auditFileName))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != auditFileMode {
		t.Fatalf("mode = %o", mode)
	}
	raw, err := os.ReadFile(filepath.Join(dir, auditFileName))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("append-only log lost lines: %q", raw)
	}
	fields := map[string]json.RawMessage{}
	if err = json.Unmarshal([]byte(lines[0]), &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 6 {
		t.Fatalf("entry keys: %s", lines[0])
	}
	for _, key := range []string{"time", "result", "reason", "invitation", "ip", "userAgent"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("entry missing %q: %s", key, lines[0])
		}
	}
	entries, err := readAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || !entries[0].Time.Equal(first.Time) || entries[0].Result != resultAdmit ||
		entries[0].Reason != auditReasonOK || entries[0].Invitation != "aaa" || entries[0].IP != "203.0.113.9" ||
		entries[0].UserAgent != "ua/1.0" || entries[1].Result != resultRefuse || entries[1].UserAgent != "ua/2.0" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAppendAuditDoesNotTakeTheStoreLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	done := make(chan error, 1)
	go func() {
		done <- appendAudit(dir, AuditEntry{Time: time.Now().UTC(), Result: resultAdmit, Reason: auditReasonOK})
	}()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("appendAudit waited for the store lock")
	}
}

func TestAuditCommandFiltersEntries(t *testing.T) {
	t.Parallel()
	dir := auditFixture(t)
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"all", nil, []string{"first/1.0", "second/1.0", "third/1.0"}},
		{"result admit", []string{"-result", "admit"}, []string{"first/1.0"}},
		{"result refuse", []string{"-result", "refuse"}, []string{"second/1.0", "third/1.0"}},
		{"since", []string{"-since", "2026-11-03T09:01:30Z"}, []string{"third/1.0"}},
		{"since inclusive", []string{"-since", "2026-11-03T09:01:00Z"}, []string{"second/1.0", "third/1.0"}},
		{"since with offset", []string{"-since", "2026-11-03T10:01:30+01:00"}, []string{"third/1.0"}},
		{"limit", []string{"-limit", "1"}, []string{"third/1.0"}},
		{"limit two", []string{"-limit", "2"}, []string{"second/1.0", "third/1.0"}},
		{"limit beyond size", []string{"-limit", "99"}, []string{"first/1.0", "second/1.0", "third/1.0"}},
		{"result and limit", []string{"-result", "refuse", "-limit", "1"}, []string{"third/1.0"}},
		{"result and since", []string{"-result", "admit", "-since", "2026-11-03T09:01:00Z"}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := auditUserAgents(t, dir, tc.args...); !sameAgents(got, tc.want) {
				t.Fatalf("agents = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAuditCommandRejectsInvalidFilters(t *testing.T) {
	t.Parallel()
	dir := auditFixture(t)
	for _, args := range [][]string{
		{"-result", "maybe"},
		{"-since", "yesterday"},
		{"-since", "2026-11-03"},
		{"-limit", "-1"},
		{"-bogus"},
		{"unexpected"},
	} {
		var out bytes.Buffer
		if err := auditCommand(dir, args, &out); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestAuditCommandWithoutLogPrintsNothing(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := auditCommand(t.TempDir(), nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("output = %q", out.String())
	}
}

func TestAuditCommandRejectsInvalidLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, auditFileName), []byte("{not json\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := auditCommand(dir, nil, &out); err == nil {
		t.Fatal("invalid log accepted")
	}
}

func TestAuditWriteFailureKeepsAccessResponse(t *testing.T) {
	t.Parallel()
	prepare := func(t *testing.T, block func(dir string)) (http.Handler, string) {
		t.Helper()
		g, dir, _ := fixture(t)
		_, token, err := issueInvitation(dir, "audited", time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		block(dir)
		return g, token
	}
	t.Run("directory in the way", func(t *testing.T) {
		g, token := prepare(t, func(dir string) {
			if err := os.Mkdir(filepath.Join(dir, auditFileName), 0700); err != nil {
				t.Fatal(err)
			}
		})
		if w := accessRequest(g, "launchgate-test/1.0", token); w.Code != 204 {
			t.Fatalf("admission: %d %s", w.Code, w.Body.String())
		}
		if w := accessRequest(g, "launchgate-test/1.0", "not-a-real-token"); w.Code != 403 {
			t.Fatalf("refusal: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("read-only file", func(t *testing.T) {
		g, token := prepare(t, func(dir string) {
			path := filepath.Join(dir, auditFileName)
			if err := os.WriteFile(path, nil, 0400); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0400); err != nil {
				t.Fatal(err)
			}
		})
		if w := accessRequest(g, "launchgate-test/1.0", token); w.Code != 204 {
			t.Fatalf("admission: %d %s", w.Code, w.Body.String())
		}
		if w := accessRequest(g, "launchgate-test/1.0", "not-a-real-token"); w.Code != 403 {
			t.Fatalf("refusal: %d %s", w.Code, w.Body.String())
		}
	})
}
