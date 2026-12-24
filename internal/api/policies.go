package api

import (
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/api/apigen"
	"github.com/chroniton-labs/katra/internal/directory"
)

func policyFields(p directory.AccessPolicySpec) apigen.AccessPolicyFields {
	rules := make([]apigen.Rule, len(p.Rules))
	for i, r := range p.Rules {
		out := apigen.Rule{
			Effect: apigen.RuleEffect(r.Effect), Everyone: ptr(r.Everyone),
			Groups: idList(r.Groups), ServiceAccounts: idList(r.ServiceAccounts),
		}
		if r.Assurance != "" {
			out.Assurance = ptr(apigen.Assurance(r.Assurance))
		}
		if r.MaxAge > 0 {
			out.MaxAge = secondsOut(r.MaxAge)
		}
		rules[i] = out
	}
	return apigen.AccessPolicyFields{
		Name: p.Name, Description: &p.Description, Labels: labelsOut(p.Labels),
		HardwareAaguids: idList(p.HardwareAAGUIDs), Rules: &rules, RequirePostQuantum: &p.RequirePostQuantum,
	}
}

func policySpec(f apigen.AccessPolicyFields) (directory.AccessPolicySpec, error) {
	out := directory.AccessPolicySpec{
		Name: f.Name, Description: deref(f.Description), Labels: deref(f.Labels), HardwareAAGUIDs: ids(f.HardwareAaguids),
		RequirePostQuantum: deref(f.RequirePostQuantum),
	}
	for _, r := range deref(f.Rules) {
		if r.MaxAge != nil && *r.MaxAge < 0 {
			return out, problemInvalid("rules.max_age", "seconds, not negative")
		}
		out.Rules = append(out.Rules, access.Rule{
			Effect: string(r.Effect), Everyone: deref(r.Everyone),
			Groups: ids(r.Groups), ServiceAccounts: ids(r.ServiceAccounts),
			Assurance: access.Assurance(deref(r.Assurance)), MaxAge: time.Duration(deref(r.MaxAge)) * time.Second,
		})
	}
	return out, nil
}

func (s *Server) policyResource() *resource[apigen.AccessPolicyFields, directory.AccessPolicySpec, directory.AccessPolicy] {
	return &resource[apigen.AccessPolicyFields, directory.AccessPolicySpec, directory.AccessPolicy]{
		path:       "/access-policies/",
		writers:    appWriters,
		get:        s.dir.GetAccessPolicy,
		byName:     s.dir.GetAccessPolicyByName,
		list:       s.dir.ListAccessPolicies,
		create:     s.dir.CreateAccessPolicy,
		update:     s.dir.UpdateAccessPolicy,
		delete:     s.dir.DeleteAccessPolicy,
		id:         func(p directory.AccessPolicy) uuid.UUID { return p.ID },
		version:    func(p directory.AccessPolicy) int64 { return p.Version },
		spec:       func(p directory.AccessPolicy) directory.AccessPolicySpec { return p.AccessPolicySpec },
		toFields:   policyFields,
		fromFields: policySpec,
		summarize:  s.policySummaries,
		render: func(p directory.AccessPolicy) any {
			return compose[apigen.AccessPolicy](policyFields(p.AccessPolicySpec),
				apigen.Metadata{Id: p.ID, Etag: etag(p.Version), CreateTime: p.CreateTime, UpdateTime: p.UpdateTime})
		},
	}
}

// ListAccessPolicies is GET /access-policies.
func (s *Server) ListAccessPolicies(w http.ResponseWriter, r *http.Request, p apigen.ListAccessPoliciesParams) {
	s.policies.doList(s, w, r, p.PageSize, p.PageToken, p.Name, p.Q, p.Summary)
}

// CreateAccessPolicy is POST /access-policies.
func (s *Server) CreateAccessPolicy(w http.ResponseWriter, r *http.Request) {
	s.policies.doCreate(s, w, r)
}

// GetAccessPolicy is GET /access-policies/{id}.
func (s *Server) GetAccessPolicy(w http.ResponseWriter, r *http.Request, id apigen.AccessPolicyID) {
	s.policies.doGet(s, w, r, id)
}

// ReplaceAccessPolicy is PUT /access-policies/{id}.
func (s *Server) ReplaceAccessPolicy(w http.ResponseWriter, r *http.Request, id apigen.AccessPolicyID, p apigen.ReplaceAccessPolicyParams) {
	s.policies.doReplace(s, w, r, id, p.IfMatch)
}

// PatchAccessPolicy is PATCH /access-policies/{id}.
func (s *Server) PatchAccessPolicy(w http.ResponseWriter, r *http.Request, id apigen.AccessPolicyID, p apigen.PatchAccessPolicyParams) {
	s.policies.doPatch(s, w, r, id, p.IfMatch)
}

// DeleteAccessPolicy is DELETE /access-policies/{id}.
func (s *Server) DeleteAccessPolicy(w http.ResponseWriter, r *http.Request, id apigen.AccessPolicyID, p apigen.DeleteAccessPolicyParams) {
	s.policies.doDelete(s, w, r, id, p.IfMatch)
}
