package directory

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// Policy limits.
const (
	maxRules         = 50
	maxRuleSubjects  = 100
	maxHardwareTypes = 50
	minMaxAge        = time.Minute
	maxMaxAge        = 30 * 24 * time.Hour
)

// AccessPolicy decides who may use the applications it is attached to.
type AccessPolicy struct {
	ID         uuid.UUID
	Version    int64
	CreateTime time.Time
	UpdateTime time.Time
	AccessPolicySpec
}

// AccessPolicySpec is what a caller sets on a policy.
type AccessPolicySpec struct {
	Name            string
	Description     string
	Labels          map[string]string
	HardwareAAGUIDs []uuid.UUID
	Rules           []access.Rule
	// RequirePostQuantum: applications using the policy get tokens only if
	// they sign with ML-DSA-65.
	RequirePostQuantum bool
}

// Policy is the form the access package evaluates.
func (p AccessPolicy) Policy() *access.Policy {
	return &access.Policy{Rules: p.Rules, HardwareAAGUIDs: p.HardwareAAGUIDs, RequirePostQuantum: p.RequirePostQuantum}
}

func (s AccessPolicySpec) check() ([]byte, error) {
	if err := ValidName(s.Name); err != nil {
		return nil, err
	}
	if err := checkDescription(s.Description); err != nil {
		return nil, err
	}
	if len(s.HardwareAAGUIDs) > maxHardwareTypes {
		return nil, invalid("hardware_aaguids", "at most %d", maxHardwareTypes)
	}
	if len(s.Rules) > maxRules {
		return nil, invalid("rules", "at most %d", maxRules)
	}
	for i, r := range s.Rules {
		field := "rules[" + strconv.Itoa(i) + "]"
		subjects := len(r.Groups) + len(r.ServiceAccounts)
		switch {
		case r.Effect != access.Allow && r.Effect != access.Deny:
			return nil, invalid(field, "effect: want allow or deny")
		case r.Everyone && subjects > 0:
			return nil, invalid(field, "everyone already includes every group and service account")
		case !r.Everyone && subjects == 0:
			return nil, invalid(field, "name groups or service accounts, or everyone")
		case subjects > maxRuleSubjects:
			return nil, invalid(field, "at most %d groups and service accounts", maxRuleSubjects)
		case hasDuplicates(r.Groups) || hasDuplicates(r.ServiceAccounts):
			return nil, invalid(field, "a subject is listed twice")
		case r.Effect == access.Deny && (r.Assurance != "" || r.MaxAge != 0):
			return nil, invalid(field, "a deny rule has no requirements")
		case r.Assurance != "" && !r.Assurance.Valid():
			return nil, invalid(field, "assurance: want mfa, passkey or hardware")
		case r.Assurance == access.Hardware && len(s.HardwareAAGUIDs) == 0:
			return nil, invalid(field, "hardware assurance needs hardware_aaguids, the authenticator models that count")
		case r.MaxAge != 0 && (r.MaxAge < minMaxAge || r.MaxAge > maxMaxAge || r.MaxAge%time.Second != 0):
			return nil, invalid(field, "max_age: whole seconds between %s and %s", minMaxAge, maxMaxAge)
		}
	}
	return labelsJSON(s.Labels)
}

func hasDuplicates(ids []uuid.UUID) bool {
	s := slices.Clone(ids)
	slices.SortFunc(s, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return len(slices.Compact(s)) != len(ids)
}

func writeRules(ctx context.Context, q *db.Queries, policyID uuid.UUID, rules []access.Rule) error {
	if err := q.DeleteAccessPolicyRules(ctx, policyID); err != nil {
		return err
	}
	for i, r := range rules {
		ruleID := newID()
		var assurance *string
		if r.Assurance != "" {
			a := string(r.Assurance)
			assurance = &a
		}
		var maxAge *int32
		if r.MaxAge != 0 {
			s := int32(r.MaxAge / time.Second) //nolint:gosec // bounded by check
			maxAge = &s
		}
		if err := q.CreateAccessPolicyRule(ctx, db.CreateAccessPolicyRuleParams{
			ID: ruleID, PolicyID: policyID, Position: int32(i), Effect: r.Effect, //nolint:gosec // at most maxRules
			Everyone: r.Everyone, Assurance: assurance, MaxAgeSeconds: maxAge,
		}); err != nil {
			return err
		}
		for _, g := range r.Groups {
			if err := q.CreateAccessPolicyRuleSubject(ctx, db.CreateAccessPolicyRuleSubjectParams{RuleID: ruleID, GroupID: &g}); err != nil {
				return err
			}
		}
		for _, sa := range r.ServiceAccounts {
			if err := q.CreateAccessPolicyRuleSubject(ctx, db.CreateAccessPolicyRuleSubjectParams{RuleID: ruleID, ServiceAccountID: &sa}); err != nil {
				return err
			}
		}
	}
	return nil
}

func readPolicy(ctx context.Context, q *db.Queries, p db.AccessPolicy) (AccessPolicy, error) {
	rules, err := q.ListAccessPolicyRules(ctx, p.ID)
	if err != nil {
		return AccessPolicy{}, err
	}
	subjects, err := q.ListAccessPolicyRuleSubjects(ctx, p.ID)
	if err != nil {
		return AccessPolicy{}, err
	}
	out := AccessPolicy{
		ID: p.ID, Version: p.Version, CreateTime: p.CreateTime, UpdateTime: p.UpdateTime,
		AccessPolicySpec: AccessPolicySpec{
			Name: p.Name, Description: p.Description, Labels: parseLabels(p.Labels),
			HardwareAAGUIDs: p.HardwareAaguids, Rules: make([]access.Rule, len(rules)), RequirePostQuantum: p.RequirePostQuantum,
		},
	}
	index := map[uuid.UUID]int{}
	for i, r := range rules {
		index[r.ID] = i
		rule := access.Rule{Effect: r.Effect, Everyone: r.Everyone}
		if r.Assurance != nil {
			rule.Assurance = access.Assurance(*r.Assurance)
		}
		if r.MaxAgeSeconds != nil {
			rule.MaxAge = time.Duration(*r.MaxAgeSeconds) * time.Second
		}
		out.Rules[i] = rule
	}
	for _, s := range subjects {
		r := &out.Rules[index[s.RuleID]]
		if s.GroupID != nil {
			r.Groups = append(r.Groups, *s.GroupID)
		}
		if s.ServiceAccountID != nil {
			r.ServiceAccounts = append(r.ServiceAccounts, *s.ServiceAccountID)
		}
	}
	for i := range out.Rules {
		sortIDs(out.Rules[i].Groups)
		sortIDs(out.Rules[i].ServiceAccounts)
	}
	return out, nil
}

func sortIDs(ids []uuid.UUID) {
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
}

func policyDetails(p AccessPolicySpec) map[string]any {
	return map[string]any{"name": p.Name, "rules": len(p.Rules), "require_post_quantum": p.RequirePostQuantum}
}

// CreateAccessPolicy makes a policy.
func (d *Directory) CreateAccessPolicy(ctx context.Context, actor audit.Actor, spec AccessPolicySpec) (AccessPolicy, error) {
	labels, err := spec.check()
	if err != nil {
		return AccessPolicy{}, err
	}
	var out AccessPolicy
	err = d.tx(ctx, func(q *db.Queries) error {
		p, err := q.CreateAccessPolicy(ctx, db.CreateAccessPolicyParams{
			ID: newID(), Name: spec.Name, Description: spec.Description, Labels: labels, HardwareAaguids: nonNilIDs(spec.HardwareAAGUIDs),
			RequirePostQuantum: spec.RequirePostQuantum,
		})
		if err != nil {
			return err
		}
		if err := writeRules(ctx, q, p.ID, spec.Rules); err != nil {
			return err
		}
		if out, err = readPolicy(ctx, q, p); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("access_policy.create", "access_policy", p.ID.String(), policyDetails(spec)))
	})
	return out, err
}

func nonNilIDs(ids []uuid.UUID) []uuid.UUID {
	if ids == nil {
		return []uuid.UUID{}
	}
	return ids
}

// GetAccessPolicy reads a policy with its rules.
func (d *Directory) GetAccessPolicy(ctx context.Context, id uuid.UUID) (AccessPolicy, error) {
	q := d.st.Queries()
	p, err := q.GetAccessPolicy(ctx, id)
	if err != nil {
		return AccessPolicy{}, mapErr(err)
	}
	out, err := readPolicy(ctx, q, p)
	return out, mapErr(err)
}

// GetAccessPolicyByName reads a policy by name.
func (d *Directory) GetAccessPolicyByName(ctx context.Context, name string) (AccessPolicy, error) {
	q := d.st.Queries()
	p, err := q.GetAccessPolicyByName(ctx, name)
	if err != nil {
		return AccessPolicy{}, mapErr(err)
	}
	out, err := readPolicy(ctx, q, p)
	return out, mapErr(err)
}

// ListAccessPolicies lists policies in creation order.
func (d *Directory) ListAccessPolicies(ctx context.Context, p Page) ([]AccessPolicy, error) {
	q := d.st.Queries()
	rows, err := q.ListAccessPolicies(ctx, db.ListAccessPoliciesParams{After: p.After, Lim: p.limit(), Q: p.Q})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]AccessPolicy, len(rows))
	for i, r := range rows {
		if out[i], err = readPolicy(ctx, q, r); err != nil {
			return nil, mapErr(err)
		}
	}
	return out, nil
}

// UpdateAccessPolicy replaces a policy, rules included, if it is still at
// version. It applies to the next decision for every application using it.
func (d *Directory) UpdateAccessPolicy(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec AccessPolicySpec) (AccessPolicy, error) {
	if id == ConsolePolicyID {
		return AccessPolicy{}, ErrReserved
	}
	labels, err := spec.check()
	if err != nil {
		return AccessPolicy{}, err
	}
	var out AccessPolicy
	err = d.tx(ctx, func(q *db.Queries) error {
		p, err := q.UpdateAccessPolicy(ctx, db.UpdateAccessPolicyParams{
			ID: id, Version: version, Name: spec.Name, Description: spec.Description, Labels: labels,
			HardwareAaguids: nonNilIDs(spec.HardwareAAGUIDs), RequirePostQuantum: spec.RequirePostQuantum,
		})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetAccessPolicy(ctx, id); return err })
			}
			return err
		}
		if err := writeRules(ctx, q, id, spec.Rules); err != nil {
			return err
		}
		if out, err = readPolicy(ctx, q, p); err != nil {
			return err
		}
		return d.rec.Record(ctx, q, actor.Event("access_policy.update", "access_policy", id.String(), policyDetails(spec)))
	})
	return out, err
}

// DeleteAccessPolicy deletes a policy if it is still at version. One an
// application uses cannot be deleted (ErrInUse).
func (d *Directory) DeleteAccessPolicy(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	if id == ConsolePolicyID {
		return ErrReserved
	}
	return d.tx(ctx, func(q *db.Queries) error {
		n, err := q.DeleteAccessPolicy(ctx, db.DeleteAccessPolicyParams{ID: id, Version: version})
		if err != nil {
			return err
		}
		if n == 0 {
			return changed(ctx, func(ctx context.Context) error { _, err := q.GetAccessPolicy(ctx, id); return err })
		}
		return d.rec.Record(ctx, q, actor.Event("access_policy.delete", "access_policy", id.String(), nil))
	})
}
