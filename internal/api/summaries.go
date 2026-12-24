package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// What lists add to each resource with ?summary=true, and GET /overview:
// read for the console's tables, with one query a page. Any role reads them,
// as it reads what they summarize.

func (s *Server) userSummaries(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]any, error) {
	rows, err := s.st.Queries().UserSummaries(ctx, ids)
	out := make(map[uuid.UUID]any, len(rows))
	for _, r := range rows {
		groups := make([]apigen.NamedRef, len(r.GroupIds))
		for i, id := range r.GroupIds {
			groups[i] = apigen.NamedRef{Id: id, Name: r.GroupNames[i]}
		}
		out[r.ID] = apigen.UserSummary{Groups: groups, LastSignInTime: known(r.LastSignIn)}
	}
	return out, err
}

func (s *Server) groupSummaries(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]any, error) {
	rows, err := s.st.Queries().GroupSummaries(ctx, ids)
	out := make(map[uuid.UUID]any, len(rows))
	for _, r := range rows {
		out[r.ID] = apigen.GroupSummary{Members: int(r.Members), AccessPolicies: int(r.Policies), Links: int(r.Links), Roles: rolesOut(r.Roles)}
	}
	return out, err
}

func (s *Server) policySummaries(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]any, error) {
	rows, err := s.st.Queries().AccessPolicySummaries(ctx, ids)
	out := make(map[uuid.UUID]any, len(rows))
	for _, r := range rows {
		out[r.ID] = apigen.AccessPolicySummary{Applications: int(r.Applications)}
	}
	return out, err
}

func (s *Server) serviceAccountSummaries(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]any, error) {
	rows, err := s.st.Queries().ServiceAccountSummaries(ctx, ids)
	out := make(map[uuid.UUID]any, len(rows))
	for _, r := range rows {
		out[r.ID] = apigen.ServiceAccountSummary{Roles: rolesOut(r.Roles), Keys: int(r.Keys), LastUseTime: known(r.LastUse)}
	}
	return out, err
}

// known is t, or nil for the epoch, which the summary queries give for none.
func known(t time.Time) *time.Time {
	if t.Unix() <= 0 {
		return nil
	}
	return &t
}

func rolesOut(roles []string) []apigen.Role {
	out := make([]apigen.Role, len(roles))
	for i, r := range roles {
		out[i] = apigen.Role(r)
	}
	return out
}

// GetOverview is GET /overview.
func (s *Server) GetOverview(w http.ResponseWriter, r *http.Request) {
	o, err := s.st.Queries().Overview(r.Context(), directory.ConsoleID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, overviewOut(o))
}

func overviewOut(o db.OverviewRow) apigen.Overview {
	out := apigen.Overview{
		Groups: int(o.Groups), Applications: int(o.Applications), Links: int(o.Links), ServiceAccounts: int(o.ServiceAccounts),
	}
	out.People.Active, out.People.Invited, out.People.Disabled = int(o.PeopleActive), int(o.PeopleInvited), int(o.PeopleDisabled)
	return out
}
