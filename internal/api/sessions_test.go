package api_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// refreshToken gives a grant a refresh token expiring at expiry, used or not.
func (e *env) refreshToken(grant uuid.UUID, expiry time.Time, used bool) {
	e.t.Helper()
	hash := make([]byte, 32)
	_, _ = rand.Read(hash)
	id := uuid.Must(uuid.NewV7())
	ctx := context.Background()
	q := e.st.Queries()
	if err := q.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
		ID: id, TokenHash: hash, GrantID: grant, AuthorizationID: grant, CreateTime: time.Now(), Expiry: expiry,
	}); err != nil {
		e.t.Fatal(err)
	}
	if used {
		if _, err := q.UseRefreshToken(ctx, db.UseRefreshTokenParams{ID: id, UsedTime: time.Now()}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Pool().Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func sessionIDs(items []client.Session) []uuid.UUID {
	out := make([]uuid.UUID, len(items))
	for i, s := range items {
		out[i] = s.Id
	}
	return out
}

func appIDs(items []client.ConnectedApplication) []uuid.UUID {
	out := make([]uuid.UUID, len(items))
	for i, a := range items {
		out[i] = a.ApplicationId
	}
	return out
}

func TestIntegrationSessions(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	people, peopleID := e.account("people", directory.RoleUserManager)
	auditor, _ := e.account("auditor", directory.RoleAuditor)
	ada := e.person("ada", true)
	grace := e.person("grace", true)
	s1, s2 := e.session(ada), e.session(ada)
	expired, revoked := e.session(ada), e.session(ada)
	e.exec(`UPDATE sessions SET idle_expiry = now() - interval '1 minute' WHERE id = $1`, expired)
	e.exec(`UPDATE sessions SET revoked_time = now() WHERE id = $1`, revoked)
	e.exec(`UPDATE sessions SET idle_expiry = now() + interval '10 minutes', user_agent = 'Firefox', source_addr = '192.0.2.7' WHERE id = $1`, s1)
	graces := e.session(grace)

	// Only live sessions are listed, oldest first, a page at a time.
	list, _ := auditor.ListUserSessionsWithResponse(ctx, ada, nil)
	status(t, list, list.Body, http.StatusOK, "")
	if got := sessionIDs(list.JSON200.Items); !slices.Equal(got, []uuid.UUID{s1, s2}) {
		t.Fatalf("sessions %v, want %v", got, []uuid.UUID{s1, s2})
	}
	first := list.JSON200.Items[0]
	if first.UserId != ada || first.UserAgent != "Firefox" || first.SourceAddress != "192.0.2.7" || first.Assurance != client.Passkey ||
		first.ExpireTime.After(time.Now().Add(11*time.Minute)) || first.ExpireTime.Before(time.Now().Add(9*time.Minute)) {
		t.Errorf("session: %s", list.Body)
	}
	var paged []uuid.UUID
	params := &client.ListUserSessionsParams{PageSize: ptr(1)}
	for range 4 {
		p, _ := auditor.ListUserSessionsWithResponse(ctx, ada, params)
		status(t, p, p.Body, http.StatusOK, "")
		paged = append(paged, sessionIDs(p.JSON200.Items)...)
		if p.JSON200.NextPageToken == nil {
			break
		}
		params.PageToken = p.JSON200.NextPageToken
	}
	if !slices.Equal(paged, []uuid.UUID{s1, s2}) {
		t.Errorf("paged sessions %v", paged)
	}
	missing, _ := auditor.ListUserSessionsWithResponse(ctx, uuid.New(), nil)
	status(t, missing, missing.Body, http.StatusNotFound, "not-found")

	// Connected applications, one entry each, from live grants:
	// session-bound ones while their session lives, offline ones while a
	// refresh token does. Another application whose grants have all ended
	// is not listed.
	app, other, third := e.app(), e.namedApp("other"), e.namedApp("third")
	g1, g2 := e.grant(ada, app, &s1), e.grant(ada, app, &s2)
	offline := e.grant(ada, app, nil)
	e.refreshToken(offline, time.Now().Add(time.Hour), false)
	e.grant(ada, other, nil) // no refresh token
	usedUp := e.grant(ada, other, nil)
	e.refreshToken(usedUp, time.Now().Add(time.Hour), true)
	stale := e.grant(ada, other, nil)
	e.refreshToken(stale, time.Now().Add(-time.Minute), false)
	e.grant(ada, other, &expired)
	e.grant(ada, other, &revoked)
	gone := e.grant(ada, other, &s1)
	e.exec(`UPDATE grants SET revoked_time = now() WHERE id = $1`, gone)
	gracesGrant := e.grant(grace, app, &graces)
	e.grant(grace, third, &graces)
	// Last used: the latest authorization or refresh on any of its grants.
	lastUse := time.Now().Add(-time.Minute).Truncate(time.Microsecond)
	e.exec(`UPDATE refresh_tokens SET create_time = $1 WHERE grant_id = $2`, lastUse.Add(time.Second), offline)
	e.exec(`UPDATE grants SET create_time = $1 WHERE user_id = $2`, lastUse.Add(-time.Hour), ada)
	e.exec(`UPDATE grant_authorizations SET create_time = $1
		WHERE grant_id IN (SELECT id FROM grants WHERE user_id = $2)`, lastUse, ada)

	apps, _ := auditor.ListUserConnectedApplicationsWithResponse(ctx, ada, nil)
	status(t, apps, apps.Body, http.StatusOK, "")
	if got := appIDs(apps.JSON200.Items); !slices.Equal(got, []uuid.UUID{app}) {
		t.Fatalf("connected applications %v, want %v (not %v)", got, []uuid.UUID{app}, other)
	}
	if a := apps.JSON200.Items[0]; a.Name != "app" || a.DisplayName != "app" || a.Grants != 3 ||
		!slices.Equal(a.Scopes, []string{"openid"}) || !a.CreateTime.Equal(lastUse.Add(-time.Hour)) ||
		!a.LastUseTime.Equal(lastUse.Add(time.Second)) {
		t.Errorf("connected application: %s", apps.Body)
	}
	var paged2 []uuid.UUID
	appParams := &client.ListUserConnectedApplicationsParams{PageSize: ptr(1)}
	for range 3 {
		p, _ := auditor.ListUserConnectedApplicationsWithResponse(ctx, grace, appParams)
		status(t, p, p.Body, http.StatusOK, "")
		paged2 = append(paged2, appIDs(p.JSON200.Items)...)
		if p.JSON200.NextPageToken == nil {
			break
		}
		appParams.PageToken = p.JSON200.NextPageToken
	}
	if !slices.Equal(paged2, []uuid.UUID{app, third}) {
		t.Errorf("paged connected applications %v", paged2)
	}
	missingApps, _ := auditor.ListUserConnectedApplicationsWithResponse(ctx, uuid.New(), nil)
	status(t, missingApps, missingApps.Body, http.StatusNotFound, "not-found")

	// Revoking a session ends it and the grants its sign-in made, not
	// offline grants, nor other sessions'.
	ro, _ := auditor.RevokeUserSessionWithResponse(ctx, ada, s1)
	status(t, ro, ro.Body, http.StatusForbidden, "forbidden")
	wrong, _ := people.RevokeUserSessionWithResponse(ctx, grace, s1)
	status(t, wrong, wrong.Body, http.StatusNotFound, "not-found")
	rev, _ := people.RevokeUserSessionWithResponse(ctx, ada, s1)
	status(t, rev, rev.Body, http.StatusNoContent, "")
	if n := e.count(`SELECT count(*) FROM sessions WHERE id = $1 AND revoked_time IS NOT NULL`, s1); n != 1 {
		t.Error("the session stands")
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND revoked_time IS NOT NULL`, g1); n != 1 {
		t.Error("the session's grant stands")
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = ANY($1) AND revoked_time IS NULL`, []uuid.UUID{g2, offline, gracesGrant}); n != 3 {
		t.Errorf("%d of 3 other grants stand", n)
	}
	// Recorded as the administrator, not as the person signing out.
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'session.end' AND actor_type = 'service_account' AND actor_id = $1
		AND target_id = $2 AND details->>'session_id' = $3 AND details->>'reason' = 'revoked by an administrator'
		AND details->>'grants_revoked' = '1' AND NOT details ? 'logout'`,
		peopleID, ada.String(), s1.String()); n != 1 {
		t.Errorf("%d session.end events as the administrator", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND actor_type = 'service_account' AND actor_id = $1
		AND target_id = $2 AND details->>'reason' = 'revoked by an administrator' AND details->>'session_id' = $3`,
		peopleID, g1.String(), s1.String()); n != 1 {
		t.Errorf("%d grant.revoke events for the session's grant as the administrator", n)
	}
	list, _ = auditor.ListUserSessionsWithResponse(ctx, ada, nil)
	if got := sessionIDs(list.JSON200.Items); !slices.Equal(got, []uuid.UUID{s2}) {
		t.Errorf("after revoking: %v", got)
	}
	// Revoking an ended session changes nothing; an unknown one is not found.
	for _, id := range []uuid.UUID{s1, expired} {
		again, _ := people.RevokeUserSessionWithResponse(ctx, ada, id)
		status(t, again, again.Body, http.StatusNoContent, "")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'session.end'`); n != 1 {
		t.Errorf("%d session.end events after revoking ended sessions", n)
	}
	unknown, _ := people.RevokeUserSessionWithResponse(ctx, ada, uuid.New())
	status(t, unknown, unknown.Body, http.StatusNotFound, "not-found")

	// Concurrent revocations of one session record it once; all succeed.
	raced := e.session(ada)
	e.grant(ada, app, &raced)
	codes := make(chan int, 4)
	for range 4 {
		go func() {
			res, err := people.RevokeUserSessionWithResponse(ctx, ada, raced)
			if err != nil {
				codes <- 0
				return
			}
			codes <- res.StatusCode()
		}()
	}
	for range 4 {
		if code := <-codes; code != http.StatusNoContent {
			t.Errorf("concurrent revoke: %d", code)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'session.end' AND details->>'session_id' = $1`, raced.String()); n != 1 {
		t.Errorf("%d session.end events for concurrent revocations", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND details->>'session_id' = $1`, raced.String()); n != 1 {
		t.Errorf("%d grant.revoke events for concurrent revocations", n)
	}

	// Disconnecting an application revokes every grant the person holds for
	// it, session-bound and offline, each audited once; someone else's stay.
	// One they hold no grant for is not found, and so is it once disconnected.
	ro2, _ := auditor.DisconnectUserApplicationWithResponse(ctx, ada, app)
	status(t, ro2, ro2.Body, http.StatusForbidden, "forbidden")
	notConnected, _ := people.DisconnectUserApplicationWithResponse(ctx, ada, third)
	status(t, notConnected, notConnected.Body, http.StatusNotFound, "not-found")
	disc, _ := people.DisconnectUserApplicationWithResponse(ctx, ada, app)
	status(t, disc, disc.Body, http.StatusNoContent, "")
	again, _ := people.DisconnectUserApplicationWithResponse(ctx, ada, app)
	status(t, again, again.Body, http.StatusNotFound, "not-found")
	if n := e.count(`SELECT count(*) FROM grants WHERE user_id = $1 AND application_id = $2 AND revoked_time IS NULL`, ada, app); n != 0 {
		t.Errorf("%d of the application's grants stand", n)
	}
	for _, g := range []uuid.UUID{g2, offline} {
		if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND actor_id = $1 AND target_id = $2
			AND details->>'reason' = 'revoked by an administrator' AND details->>'application_id' = $3`,
			peopleID, g.String(), app.String()); n != 1 {
			t.Errorf("%d grant.revoke events for %s", n, g)
		}
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND revoked_time IS NULL`, gracesGrant); n != 1 {
		t.Error("someone else's grant was revoked")
	}
	apps, _ = auditor.ListUserConnectedApplicationsWithResponse(ctx, ada, nil)
	if got := appIDs(apps.JSON200.Items); len(got) != 0 {
		t.Errorf("after disconnecting: %v", got)
	}
	unknownApp, _ := people.DisconnectUserApplicationWithResponse(ctx, ada, uuid.New())
	status(t, unknownApp, unknownApp.Body, http.StatusNotFound, "not-found")

}

func TestIntegrationSessionEscalation(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	people, peopleID := e.account("people", directory.RoleUserManager)
	boss, bossID := e.account("boss", directory.RoleAdmin)
	app := e.app()

	plain := e.person("plain", true)
	holder := e.person("holder", true)
	e.bind(directory.MemberUser, holder, directory.RoleAuditor)
	root := e.person("root", true)
	e.bind(directory.MemberUser, root, directory.RoleOwner)
	// Each person has a session with a grant, and an offline grant left
	// after it ends.
	session := func(user uuid.UUID) uuid.UUID {
		s := e.session(user)
		e.grant(user, app, &s)
		e.grant(user, app, nil)
		return s
	}
	type caller = *client.ClientWithResponses
	endSession := func(c caller, user, s uuid.UUID) int {
		res, _ := c.RevokeUserSessionWithResponse(ctx, user, s)
		return res.StatusCode()
	}
	disconnect := func(c caller, user uuid.UUID) int {
		res, _ := c.DisconnectUserApplicationWithResponse(ctx, user, app)
		return res.StatusCode()
	}
	check := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %d, want %d", what, got, want)
		}
	}

	ps := session(plain)
	check("user-manager ends a plain person's session", endSession(people, plain, ps), http.StatusNoContent)
	check("user-manager disconnects a plain person's application", disconnect(people, plain), http.StatusNoContent)

	hs := session(holder)
	check("user-manager ends a role holder's session", endSession(people, holder, hs), http.StatusForbidden)
	check("user-manager disconnects a role holder's application", disconnect(people, holder), http.StatusForbidden)
	rs := session(root)
	check("admin ends an owner's session", endSession(boss, root, rs), http.StatusForbidden)
	check("admin disconnects an owner's application", disconnect(boss, root), http.StatusForbidden)
	if n := e.count(`SELECT count(*) FROM sessions WHERE id = ANY($1) AND revoked_time IS NULL`, []uuid.UUID{hs, rs}); n != 2 {
		t.Error("a refused request ended a session")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'api.request' AND result = 'denied' AND actor_id = $1`, peopleID); n != 2 {
		t.Errorf("%d user-manager refusals audited, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'api.request' AND result = 'denied' AND actor_id = $1`, bossID); n != 2 {
		t.Errorf("%d admin refusals audited, want 2", n)
	}

	check("admin ends a role holder's session", endSession(boss, holder, hs), http.StatusNoContent)
	check("admin disconnects a role holder's application", disconnect(boss, holder), http.StatusNoContent)

}

// event records an audit event at a time of the test's choosing.
func (e *env) event(at time.Time, actorType string, actorID *uuid.UUID, action, targetType, targetID, result string) uuid.UUID {
	e.t.Helper()
	id := uuid.Must(uuid.NewV7())
	e.exec(`INSERT INTO audit_events (id, time, actor_type, actor_id, action, target_type, target_id, result, source_addr, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, '198.51.100.1', '{"b": [1, 2], "a": "x"}')`,
		id, at, actorType, actorID, action, targetType, targetID, result)
	return id
}

func eventIDs(items []client.AuditEvent) []uuid.UUID {
	out := make([]uuid.UUID, len(items))
	for i, ev := range items {
		out[i] = ev.Id
	}
	return out
}

func TestIntegrationAuditLog(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	auditor, auditorID := e.account("auditor", directory.RoleAuditor)
	boss, _ := e.account("boss", directory.RoleAdmin)
	people, peopleID := e.account("people", directory.RoleUserManager)
	apps, appsID := e.account("apps", directory.RoleAppManager)

	// Only auditor, admin and owner read the log; refusals are audited.
	for _, c := range []*client.ClientWithResponses{people, apps} {
		res, _ := c.ListAuditEventsWithResponse(ctx, nil)
		status(t, res, res.Body, http.StatusForbidden, "forbidden")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'api.request' AND result = 'denied' AND actor_id = ANY($1) AND target_id = 'GET /api/v1/audit-events'`,
		[]uuid.UUID{peopleID, appsID}); n != 2 {
		t.Errorf("%d refusals audited, want 2", n)
	}
	for _, c := range []*client.ClientWithResponses{auditor, boss} {
		res, _ := c.ListAuditEventsWithResponse(ctx, nil)
		status(t, res, res.Body, http.StatusOK, "")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE actor_id = $1`, auditorID); n != 0 {
		t.Errorf("reading the log recorded %d events", n)
	}

	// Synthetic events in 2001, apart from everything setup recorded.
	t0 := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	actor := uuid.New()
	e0 := e.event(at(0), "user", &actor, "test.a", "widget", "w1", "success")
	e1 := e.event(at(1), "anonymous", nil, "test.ab", "widget", "w2", "failure")
	e2 := e.event(at(2), "service_account", &actor, "test.a", "gadget", "w1", "denied")
	e3a := e.event(at(3), "system", nil, "test.b", "widget", "w1", "success")
	e3b := e.event(at(3), "system", nil, "test.b", "widget", "w1", "success") // same time: id breaks the tie
	e4 := e.event(at(4), "user", &actor, "test.a", "widget", "w3", "failure")
	all := []uuid.UUID{e4, e3b, e3a, e2, e1, e0}

	year := client.ListAuditEventsParams{Since: ptr(t0), Until: ptr(t0.AddDate(1, 0, 0))}
	list := func(p client.ListAuditEventsParams) []uuid.UUID {
		t.Helper()
		res, _ := auditor.ListAuditEventsWithResponse(ctx, &p)
		status(t, res, res.Body, http.StatusOK, "")
		return eventIDs(res.JSON200.Items)
	}
	with := func(f func(*client.ListAuditEventsParams)) client.ListAuditEventsParams {
		p := year
		f(&p)
		return p
	}
	cases := []struct {
		name string
		p    client.ListAuditEventsParams
		want []uuid.UUID
	}{
		{"newest first", year, all},
		{"actor_type", with(func(p *client.ListAuditEventsParams) { p.ActorType = ptr(client.ActorUser) }), []uuid.UUID{e4, e0}},
		{"actor_id", with(func(p *client.ListAuditEventsParams) { p.ActorId = &actor }), []uuid.UUID{e4, e2, e0}},
		{"target_type", with(func(p *client.ListAuditEventsParams) { p.TargetType = ptr("gadget") }), []uuid.UUID{e2}},
		{"target_id", with(func(p *client.ListAuditEventsParams) { p.TargetId = ptr("w1") }), []uuid.UUID{e3b, e3a, e2, e0}},
		{"target", with(func(p *client.ListAuditEventsParams) { p.TargetType, p.TargetId = ptr("widget"), ptr("w1") }), []uuid.UUID{e3b, e3a, e0}},
		{"action is exact", with(func(p *client.ListAuditEventsParams) { p.Action = ptr("test.a") }), []uuid.UUID{e4, e2, e0}},
		{"result", with(func(p *client.ListAuditEventsParams) { p.Result = ptr(client.AuditFailure) }), []uuid.UUID{e4, e1}},
		{"since is inclusive, until is not", client.ListAuditEventsParams{Since: ptr(at(1)), Until: ptr(at(3))}, []uuid.UUID{e2, e1}},
		{"until alone", client.ListAuditEventsParams{Until: ptr(at(1))}, []uuid.UUID{e0}},
	}
	for _, tc := range cases {
		if got := list(tc.p); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := list(client.ListAuditEventsParams{Since: ptr(at(4))}); len(got) < 2 || got[len(got)-1] != e4 || slices.Contains(got, e3b) {
		t.Errorf("since alone: %v", got)
	}

	// Fields, with the details as stored.
	res, _ := auditor.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{TargetType: ptr("gadget")})
	ev := res.JSON200.Items[0]
	var details map[string]any
	if err := json.Unmarshal(ev.Details, &details); err != nil || details["a"] != "x" || len(details["b"].([]any)) != 2 ||
		!ev.Time.Equal(at(2)) || ev.Action != "test.a" || ev.Result != client.AuditDenied ||
		ev.Actor.Type != client.ActorServiceAccount || *ev.Actor.Id != actor ||
		ev.Target.Type != "gadget" || ev.Target.Id != "w1" || ev.SourceAddress != "198.51.100.1" {
		t.Errorf("event: %s", res.Body)
	}

	// Categories; and names, as things are called now.
	for name, tc := range map[client.AuditCategory][]uuid.UUID{
		client.CategoryRefusals: {e4, e2, e1}, client.CategorySignIns: {}, client.CategoryChanges: {}, client.CategoryPostQuantumGaps: {},
	} {
		if got := list(with(func(p *client.ListAuditEventsParams) { p.Category = &name })); !slices.Equal(got, tc) {
			t.Errorf("category %s: %v, want %v", name, got, tc)
		}
	}
	unknown := client.AuditCategory("everything")
	if res, _ := auditor.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{Category: &unknown}); res.StatusCode() != http.StatusBadRequest {
		t.Errorf("unknown category: %d", res.StatusCode())
	}
	g1 := e.event(at(6), "service_account", &peopleID, "group.create", "group", appsID.String(), "success")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE audit_events SET details = jsonb_build_object('algorithm', 'RS256', 'member_id', $2::text) WHERE id = $1`, g1, auditorID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []client.AuditCategory{client.CategoryChanges, client.CategoryPostQuantumGaps} {
		p := with(func(p *client.ListAuditEventsParams) { p.Category = &c })
		res, _ := auditor.ListAuditEventsWithResponse(ctx, &p)
		if len(res.JSON200.Items) != 1 {
			t.Fatalf("category %s: %s", c, res.Body)
		}
		got := res.JSON200.Items[0]
		want := map[string]string{peopleID.String(): "people", appsID.String(): "apps", auditorID.String(): "auditor"}
		if got.Id != g1 || !got.PostQuantumGap || !maps.Equal(got.Names, want) {
			t.Errorf("category %s: %+v, want names %v", c, got, want)
		}
	}
	if _, err := e.st.Pool().Exec(ctx, `DELETE FROM audit_events WHERE id = $1`, g1); err != nil {
		t.Fatal(err)
	}

	// Paging is stable while new events are recorded: they are newer than
	// any page already read.
	var paged []uuid.UUID
	p := with(func(p *client.ListAuditEventsParams) { p.PageSize = ptr(2) })
	for i := range 5 {
		res, _ := auditor.ListAuditEventsWithResponse(ctx, &p)
		status(t, res, res.Body, http.StatusOK, "")
		paged = append(paged, eventIDs(res.JSON200.Items)...)
		if i == 0 {
			e.event(at(5), "system", nil, "test.late", "widget", "w1", "success")
			e.event(at(3), "system", nil, "test.late", "widget", "w1", "success") // a tie, but a newer id
		}
		if res.JSON200.NextPageToken == nil {
			break
		}
		p.PageToken = res.JSON200.NextPageToken
	}
	if !slices.Equal(paged, all) {
		t.Errorf("paged %v, want %v", paged, all)
	}

	bad, _ := auditor.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{PageToken: ptr("nope")})
	status(t, bad, bad.Body, http.StatusBadRequest, "bad-request")
	badType, _ := auditor.ListAuditEventsWithResponse(ctx, &client.ListAuditEventsParams{ActorType: ptr(client.ActorType("robot"))})
	status(t, badType, badType.Body, http.StatusBadRequest, "bad-request")

}
