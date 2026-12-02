package audit

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type captureExecer struct {
	query string
	args  []any
}

func (c *captureExecer) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	c.query = query
	c.args = args
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func TestRecordWritesAuditPayloadColumnAndPreservesNull(t *testing.T) {
	execer := &captureExecer{}
	if err := Record(context.Background(), execer, Event{Action: "auth.login"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(execer.query, "payload") || strings.Contains(execer.query, "metadata") {
		t.Fatalf("audit insert targets unexpected column: %s", execer.query)
	}
	if execer.args[7] != nil {
		t.Fatalf("nil audit payload = %#v, want nil", execer.args[7])
	}
}

func TestRecordMarshalsAuditPayload(t *testing.T) {
	execer := &captureExecer{}
	event := Event{Action: "auth.login", Payload: map[string]string{"method": "password"}}
	if err := Record(context.Background(), execer, event); err != nil {
		t.Fatal(err)
	}
	if got, ok := execer.args[7].(string); !ok || got != `{"method":"password"}` {
		t.Fatalf("audit payload = %#v, want JSON object", execer.args[7])
	}
}
