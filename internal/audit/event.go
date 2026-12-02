package audit

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

type Execer interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

type Event struct {
	ActorID    *string
	ChamaID    *string
	Action     string
	Resource   string
	ResourceID *string
	RequestID  string
	Payload    any
	Success    bool
	IPAddress  string
	UserAgent  string
}

func Record(ctx context.Context, q Execer, event Event) error {
	var payload any
	if event.Payload != nil {
		raw, err := json.Marshal(event.Payload)
		if err != nil {
			return err
		}
		payload = string(raw)
	}
	var actorID, chamaID, resourceID any
	if event.ActorID != nil {
		actorID = *event.ActorID
	}
	if event.ChamaID != nil {
		chamaID = *event.ChamaID
	}
	if event.ResourceID != nil {
		resourceID = *event.ResourceID
	}
	_, err := q.Exec(ctx, `INSERT INTO audit_events
		(id, chama_id, actor_user_id, action, resource_type, resource_id, request_id,
		 payload, success, ip_address, user_agent, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::json, $9, $10, $11, now())`,
		uuid.NewString(), chamaID, actorID, event.Action, event.Resource, resourceID,
		event.RequestID, payload, event.Success, event.IPAddress, event.UserAgent)
	return err
}
