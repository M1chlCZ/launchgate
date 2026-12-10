package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	auditFileName                = "events.jsonl"
	auditFileMode                = 0o600
	maxAuditLineBytes            = 64 << 10
	maxUserAgentBytes            = 512
	auditReasonOK                = "ok"
	auditReasonInvalidInvitation = "invalid-invitation"
	auditReasonExhausted         = "exhausted"
	auditReasonCodeRejected      = "code-rejected"
)

// AuditEntry is one line of the local audit log. The log is append-only and is
// never rotated by the gate.
type AuditEntry struct {
	Time       time.Time `json:"time"`
	Result     string    `json:"result"`
	Reason     string    `json:"reason"`
	Invitation string    `json:"invitation"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"userAgent"`
}

// appendAudit appends one entry to events.jsonl in dir. It never takes the
// invitation store lock, so an access decision is already committed when this
// runs.
func appendAudit(dir string, entry AuditEntry) error {
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, auditFileName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, auditFileMode)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Chmod(auditFileMode)
	if _, err = f.Write(append(line, '\n')); err != nil {
		return err
	}
	return nil
}

// forEachAuditEntry calls fn for every entry in the log, oldest first. A
// missing log is not an error.
func forEachAuditEntry(dir string, fn func(AuditEntry) error) error {
	f, err := os.Open(filepath.Join(dir, auditFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxAuditLineBytes)
	for number := 1; scanner.Scan(); number++ {
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		var entry AuditEntry
		if err = json.Unmarshal(raw, &entry); err != nil {
			return fmt.Errorf("audit log line %d is not a valid entry", number)
		}
		if err = fn(entry); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// readAudit returns every entry of the log, oldest first.
func readAudit(dir string) ([]AuditEntry, error) {
	entries := []AuditEntry{}
	err := forEachAuditEntry(dir, func(entry AuditEntry) error {
		entries = append(entries, entry)
		return nil
	})
	return entries, err
}

// truncateUserAgent keeps a stored or forwarded user agent within its limit.
func truncateUserAgent(userAgent string) string {
	if len(userAgent) > maxUserAgentBytes {
		return userAgent[:maxUserAgentBytes]
	}
	return userAgent
}

// recordAudit appends one access decision to the local audit log. A failure is
// logged and never changes the HTTP response.
func (g *gateway) recordAudit(result, reason, invitationID string, now time.Time, r *http.Request) {
	entry := AuditEntry{
		Time:       now.UTC(),
		Result:     result,
		Reason:     reason,
		Invitation: invitationID,
		IP:         g.clientIP(r),
		UserAgent:  truncateUserAgent(r.UserAgent()),
	}
	if err := appendAudit(g.config.StateDir, entry); err != nil {
		log.Printf("launchgate: audit append failed: %v", err)
	}
}

func auditCommand(dir string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	limit := flags.Int("limit", 0, "print at most N most recent entries, 0 for all")
	result := flags.String("result", "", "only entries with this result: admit or refuse")
	since := flags.String("since", "", "only entries at or after this RFC 3339 time")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errors.New("usage: audit [-limit N] [-result admit|refuse] [-since RFC3339]")
	}
	if *limit < 0 {
		return errors.New("limit must not be negative")
	}
	if *result != "" && *result != resultAdmit && *result != resultRefuse {
		return errors.New("result must be admit or refuse")
	}
	var from time.Time
	if *since != "" {
		parsed, err := time.Parse(time.RFC3339, *since)
		if err != nil {
			return errors.New("since must be an RFC 3339 timestamp")
		}
		from = parsed
	}
	matched := []AuditEntry{}
	err := forEachAuditEntry(dir, func(entry AuditEntry) error {
		if *result != "" && entry.Result != *result {
			return nil
		}
		if !from.IsZero() && entry.Time.Before(from) {
			return nil
		}
		matched = appendRecent(matched, entry, *limit)
		return nil
	})
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	for _, entry := range matched {
		if err = encoder.Encode(entry); err != nil {
			return err
		}
	}
	return nil
}

// appendRecent keeps the most recent entries, oldest first. A limit of zero or
// less keeps everything.
func appendRecent(entries []AuditEntry, entry AuditEntry, limit int) []AuditEntry {
	if limit <= 0 || len(entries) < limit {
		return append(entries, entry)
	}
	copy(entries, entries[1:])
	entries[len(entries)-1] = entry
	return entries
}
