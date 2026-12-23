package directory

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// ServiceAccount is a machine principal. It authenticates with
// client_credentials using one of its client keys.
type ServiceAccount struct {
	ID          uuid.UUID
	Name        string
	Description string
	Labels      map[string]string
	Disabled    bool
	Version     int64
	CreateTime  time.Time
	UpdateTime  time.Time
}

// ServiceAccountSpec is what a caller sets on a service account.
type ServiceAccountSpec struct {
	Name        string
	Description string
	Labels      map[string]string
	Disabled    bool
}

func (s ServiceAccountSpec) check() ([]byte, error) {
	if err := ValidName(s.Name); err != nil {
		return nil, err
	}
	if err := checkDescription(s.Description); err != nil {
		return nil, err
	}
	return labelsJSON(s.Labels)
}

func serviceAccountFrom(s db.ServiceAccount) ServiceAccount {
	return ServiceAccount{
		ID: s.ID, Name: s.Name, Description: s.Description, Labels: parseLabels(s.Labels), Disabled: s.Disabled,
		Version: s.Version, CreateTime: s.CreateTime, UpdateTime: s.UpdateTime,
	}
}

// CreateServiceAccount makes a service account. It has no keys yet.
func (d *Directory) CreateServiceAccount(ctx context.Context, actor audit.Actor, spec ServiceAccountSpec) (ServiceAccount, error) {
	labels, err := spec.check()
	if err != nil {
		return ServiceAccount{}, err
	}
	var out ServiceAccount
	err = d.tx(ctx, func(q *db.Queries) error {
		s, err := q.CreateServiceAccount(ctx, db.CreateServiceAccountParams{ID: newID(), Name: spec.Name, Description: spec.Description, Labels: labels})
		if err != nil {
			return err
		}
		if spec.Disabled {
			if s, err = q.UpdateServiceAccount(ctx, db.UpdateServiceAccountParams{
				ID: s.ID, Version: s.Version, Name: s.Name, Description: s.Description, Labels: s.Labels, Disabled: true,
			}); err != nil {
				return err
			}
		}
		out = serviceAccountFrom(s)
		return d.rec.Record(ctx, q, actor.Event("service_account.create", "service_account", s.ID.String(), map[string]any{"name": spec.Name}))
	})
	return out, err
}

// GetServiceAccount reads a service account.
func (d *Directory) GetServiceAccount(ctx context.Context, id uuid.UUID) (ServiceAccount, error) {
	s, err := d.st.Queries().GetServiceAccount(ctx, id)
	return serviceAccountFrom(s), mapErr(err)
}

// GetServiceAccountByName reads a service account by name.
func (d *Directory) GetServiceAccountByName(ctx context.Context, name string) (ServiceAccount, error) {
	s, err := d.st.Queries().GetServiceAccountByName(ctx, name)
	return serviceAccountFrom(s), mapErr(err)
}

// ListServiceAccounts lists service accounts in creation order.
func (d *Directory) ListServiceAccounts(ctx context.Context, p Page) ([]ServiceAccount, error) {
	rows, err := d.st.Queries().ListServiceAccounts(ctx, db.ListServiceAccountsParams{After: p.After, Lim: p.limit(), Q: p.Q})
	out := make([]ServiceAccount, len(rows))
	for i, s := range rows {
		out[i] = serviceAccountFrom(s)
	}
	return out, mapErr(err)
}

// UpdateServiceAccount replaces a service account's settings if it is still
// at version.
func (d *Directory) UpdateServiceAccount(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64, spec ServiceAccountSpec) (ServiceAccount, error) {
	labels, err := spec.check()
	if err != nil {
		return ServiceAccount{}, err
	}
	var out ServiceAccount
	err = d.tx(ctx, func(q *db.Queries) error {
		s, err := q.UpdateServiceAccount(ctx, db.UpdateServiceAccountParams{
			ID: id, Version: version, Name: spec.Name, Description: spec.Description, Labels: labels, Disabled: spec.Disabled,
		})
		if err != nil {
			if errors.Is(mapErr(err), ErrNotFound) {
				return changed(ctx, func(ctx context.Context) error { _, err := q.GetServiceAccount(ctx, id); return err })
			}
			return err
		}
		out = serviceAccountFrom(s)
		return d.rec.Record(ctx, q, actor.Event("service_account.update", "service_account", id.String(),
			map[string]any{"name": spec.Name, "disabled": spec.Disabled}))
	})
	return out, err
}

// DeleteServiceAccount deletes a service account and its keys if it is still
// at version. One an access policy names cannot be deleted (ErrInUse).
func (d *Directory) DeleteServiceAccount(ctx context.Context, actor audit.Actor, id uuid.UUID, version int64) error {
	return d.tx(ctx, func(q *db.Queries) error {
		n, err := q.DeleteServiceAccount(ctx, db.DeleteServiceAccountParams{ID: id, Version: version})
		if err != nil {
			return err
		}
		if n == 0 {
			return changed(ctx, func(ctx context.Context) error { _, err := q.GetServiceAccount(ctx, id); return err })
		}
		return d.rec.Record(ctx, q, actor.Event("service_account.delete", "service_account", id.String(), nil))
	})
}
