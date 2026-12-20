// Applications (DESIGN.md sections 5 and 7): the list, filtered by exact
// name; a new application, its settings starting from its type's defaults;
// one application's connection details, settings, keys and deletion. The
// console itself is built in, shown read-only. Writes take the Applications
// manager, Administrator or Owner role.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import {
  type AppValues,
  type Application,
  appBody,
  appFormFields,
  appValuesOf,
  applicationTypes,
  type AuthMethod,
  type Consent,
  issuerURLs,
  isConfidential,
  isPostQuantum,
  type Lifetimes,
  newAppValues,
  type Scope,
  settingsLifetimes,
  scopeChoices,
  type SigningAlgorithm,
  signingAlgorithms,
  withType,
  type ApplicationType,
} from "./applications";
import {
  Badge,
  Checkbox,
  Choices,
  CopyValue,
  DeleteSection,
  FormOutcome,
  IconPicker,
  LabelsField,
  LinesField,
  NameFilter,
  PagedList,
  ReadOnlyNote,
  SelectField,
  SubjectList,
} from "./components";
import { all, type Loaded, must, problemOf, useEditor, useLoaded, usePaged, useUnsaved } from "./hooks";
import { keyKindFor } from "./keys";
import { ClientKeys } from "./Keys";
import { type AccessPolicy } from "./policies";
import { type FormErrors, formErrors, ifMatch, isBuiltIn, mergePatchJSON, writes } from "./resource";

const t = m.admin.applications;

function allPolicies(): Promise<AccessPolicy[]> {
  return all(async (page_token) =>
    must(await api.GET("/access-policies", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } })),
  );
}

const fieldOf = (f: string) => (appFormFields.has(f) ? f : undefined);

function BackToApplications() {
  return (
    <p className="back">
      <Link to="/admin/applications">{t.back}</Link>
    </p>
  );
}

export function Applications({ caller }: { caller: Caller }) {
  const [name, setName] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/applications", { params: { query: { ...(name ? { name } : {}), ...(page_token ? { page_token } : {}) } } })),
    [name],
  );
  return (
    <ConsolePage title={m.admin.sections.applications.title}>
      <p className="lead">{t.lead}</p>
      {writes(caller.roles).applications && (
        <p>
          <Link to="/admin/applications/new" className="button button-primary button-inline">
            {t.new}
          </Link>
        </p>
      )}
      <NameFilter label={t.filterLabel} value={name} onChange={setName} />
      <PagedList paged={paged} label={m.admin.sections.applications.title} empty={name ? t.noMatch(name) : t.none}>
        {(a) => (
          <li key={a.id} className="item">
            <div className="item-text">
              <strong>
                <Link to="/admin/applications/$applicationId" params={{ applicationId: a.id }}>
                  {a.display_name || a.name}
                </Link>
              </strong>
              <span className="muted">
                {a.name} · {t.types[a.type].label}
              </span>
            </div>
            <div className="item-actions">
              {isBuiltIn(a) && <Badge>{m.admin.builtIn}</Badge>}
              {a.disabled && <Badge tone="bad">{t.disabled}</Badge>}
            </div>
          </li>
        )}
      </PagedList>
    </ConsolePage>
  );
}

type SetValue = <K extends keyof AppValues>(k: K, x: AppValues[K]) => void;

/** Every writable field of an application, grouped as DESIGN.md section 7 has them. */
function ApplicationFieldset({ v, set, readOnly }: { v: AppValues; set: SetValue; readOnly: boolean }) {
  const policies = useLoaded(allPolicies, []);
  const policy = policies.data?.find((p) => p.id === v.access_policy_id);
  const device = v.type === "device";
  const confidential = isConfidential(v.type);
  const changeType = (type: ApplicationType) => {
    const n = withType(v, type);
    set("type", type);
    set("auth_method", n.auth_method);
    set("require_pkce", n.require_pkce);
  };
  const shownScopes: Scope[] = v.scopes.includes("katra-api") ? [...scopeChoices, "katra-api"] : [...scopeChoices];
  const toggleScope = (s: Scope, on: boolean) => set("scopes", on ? [...v.scopes.filter((x) => x !== s), s] : v.scopes.filter((x) => x !== s));
  return (
    <>
      <fieldset className="group">
        <legend>{t.basics}</legend>
        <div className="stack">
          {readOnly ? (
            <p>
              <strong>{t.typeLabel}:</strong> {t.types[v.type].label}
            </p>
          ) : (
            <Choices<ApplicationType>
              label={t.typeLabel}
              name="type"
              value={v.type}
              onChange={changeType}
              choices={applicationTypes.map((ty) => ({ value: ty, label: t.types[ty].label, description: t.types[ty].description }))}
            />
          )}
          <Field label={t.name} name="name" description={m.admin.nameHint} value={v.name} onChange={(x) => set("name", x)} isReadOnly={readOnly} isRequired autoComplete="off" />
          <Field
            label={t.displayName}
            name="display_name"
            description={t.displayNameHint}
            value={v.display_name}
            onChange={(x) => set("display_name", x)}
            isReadOnly={readOnly}
            autoComplete="off"
          />
          <Field label={t.description} name="description" value={v.description} onChange={(x) => set("description", x)} isReadOnly={readOnly} autoComplete="off" />
          <Checkbox name="enabled" isSelected={v.enabled} onChange={(x) => set("enabled", x)} isDisabled={readOnly}>
            {t.enabled}
          </Checkbox>
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>{t.signIn}</legend>
        <div className="stack">
          {device ? (
            <p className="muted">{t.deviceNoRedirects}</p>
          ) : (
            <>
              <LinesField
                label={t.redirectUris}
                name="redirect_uris"
                description={v.type === "native" ? t.redirectHintNative : t.redirectHint}
                value={v.redirect_uris}
                onChange={(x) => set("redirect_uris", x)}
                isReadOnly={readOnly}
                isRequired
              />
              <LinesField
                label={t.postLogoutUris}
                name="post_logout_redirect_uris"
                description={t.postLogoutHint}
                value={v.post_logout_redirect_uris}
                onChange={(x) => set("post_logout_redirect_uris", x)}
                isReadOnly={readOnly}
              />
            </>
          )}
          <div className="field">
            <Checkbox name="refresh_token" isSelected={v.refresh_tokens} onChange={(x) => set("refresh_tokens", x)} isDisabled={readOnly}>
              {t.refreshTokens}
            </Checkbox>
            <p className="muted">{t.refreshTokensHint}</p>
          </div>
          <div className="field" role="group" aria-labelledby="scopes-label">
            <p id="scopes-label" className="list-label">
              {t.scopes}
            </p>
            {shownScopes.map((s) => (
              <Checkbox key={s} name="scopes" isSelected={v.scopes.includes(s)} onChange={(x) => toggleScope(s, x)} isDisabled={readOnly}>
                {t.scopeLabels[s]}
              </Checkbox>
            ))}
          </div>
          {confidential ? (
            <>
              <Choices<AuthMethod>
                label={t.authMethod}
                name="token_endpoint_auth_method"
                value={v.auth_method}
                onChange={(x) => set("auth_method", x)}
                choices={(["client_secret_basic", "private_key_jwt"] as const).map((a) => ({
                  value: a,
                  label: t.authMethods[a].label,
                  description: t.authMethods[a].description,
                  isDisabled: readOnly,
                }))}
              />
              <div className="field">
                <Checkbox name="require_pkce" isSelected={v.require_pkce} onChange={(x) => set("require_pkce", x)} isDisabled={readOnly}>
                  {t.requirePkce}
                </Checkbox>
                <p className="muted">{t.requirePkceHelp}</p>
              </div>
            </>
          ) : (
            <p className="muted">{t.publicClient}</p>
          )}
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>{t.tokens}</legend>
        <div className="stack">
          <Choices<SigningAlgorithm>
            label={m.admin.algorithms.label}
            name="signing_algorithm"
            description={t.signingHint}
            value={v.signing_algorithm}
            onChange={(x) => set("signing_algorithm", x)}
            choices={signingAlgorithms.map((a) => ({
              value: a,
              label: m.admin.algorithms[a].label,
              description: m.admin.algorithms[a].description,
              isDisabled: readOnly,
            }))}
          />
          {policy?.require_post_quantum && !isPostQuantum(v.signing_algorithm) && <Alert tone="info">{t.pqRequired(policy.name)}</Alert>}
          <Field
            label={t.accessTokenLifetime}
            name="access_token_lifetime"
            description={t.accessTokenHint}
            value={v.access_token_minutes}
            onChange={(x) => set("access_token_minutes", x)}
            isReadOnly={readOnly}
            inputMode="numeric"
            isRequired
          />
          <Field
            label={t.idTokenLifetime}
            name="id_token_lifetime"
            description={t.idTokenHint}
            value={v.id_token_minutes}
            onChange={(x) => set("id_token_minutes", x)}
            isReadOnly={readOnly}
            inputMode="numeric"
            isRequired
          />
          <Field
            label={t.refreshTokenLifetime}
            name="refresh_token_lifetime"
            description={t.refreshTokenHint}
            value={v.refresh_token_hours}
            onChange={(x) => set("refresh_token_hours", x)}
            isReadOnly={readOnly}
            inputMode="numeric"
            isRequired
          />
          <Choices<Consent>
            label={t.consent}
            name="consent"
            value={v.consent}
            onChange={(x) => set("consent", x)}
            choices={(["implicit", "explicit"] as const).map((c) => ({
              value: c,
              label: t.consents[c].label,
              description: t.consents[c].description,
              isDisabled: readOnly,
            }))}
          />
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>{t.access}</legend>
        <div className="stack">
          <SelectField
            label={t.policy}
            name="access_policy_id"
            description={t.policyHint}
            value={v.access_policy_id}
            onChange={(x) => set("access_policy_id", x)}
            options={[{ value: "", label: t.policyNone }, ...(policies.data ?? []).map((p) => ({ value: p.id, label: p.name }))]}
            isDisabled={readOnly || !policies.data}
          />
          {policies.error && <p className="field-error">{policies.error}</p>}
          {policy && (
            <p>
              <Link to="/admin/policies/$policyId" params={{ policyId: policy.id }}>
                {t.openPolicy(policy.name)}
              </Link>
            </p>
          )}
          <SubjectList
            title={t.visibleGroups}
            label={t.addVisibleGroup}
            description={t.visibleGroupsHint}
            types={["group"]}
            value={v.visible_groups.map((id) => ({ type: "group", id }))}
            onChange={(x) => set("visible_groups", x.map((s) => s.id))}
            isReadOnly={readOnly}
          />
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>{t.launcher}</legend>
        <div className="stack">
          <p className="muted">{t.launcherHelp}</p>
          <Field
            label={t.launchUrl}
            name="launch_url"
            description={t.launchUrlHint}
            value={v.launch_url}
            onChange={(x) => set("launch_url", x)}
            isReadOnly={readOnly}
            type="url"
          />
          <Field
            label={t.initiateLoginUri}
            name="initiate_login_uri"
            description={t.initiateLoginUriHint}
            value={v.initiate_login_uri}
            onChange={(x) => set("initiate_login_uri", x)}
            isReadOnly={readOnly}
            type="url"
          />
          <Field label={m.admin.category} name="category" description={m.admin.categoryHint} value={v.category} onChange={(x) => set("category", x)} isReadOnly={readOnly} />
          <IconPicker value={v.icon_id} onChange={(x) => set("icon_id", x)} isReadOnly={readOnly} />
          <Checkbox name="show_in_launcher" isSelected={v.show_in_launcher} onChange={(x) => set("show_in_launcher", x)} isDisabled={readOnly}>
            {t.showInLauncher}
          </Checkbox>
        </div>
      </fieldset>

      <LabelsField value={v.labels} onChange={(x) => set("labels", x)} isDisabled={readOnly} />
    </>
  );
}

/** A new application: its token lifetimes start from the installation's settings. */
export function NewApplication() {
  const settings = useLoaded(async () => must(await api.GET("/settings")), []);
  if (!settings.data) {
    return (
      <ConsolePage title={t.new}>
        <BackToApplications />
        {settings.error ? <Alert>{settings.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  return <NewApplicationForm lifetimes={settingsLifetimes(settings.data)} />;
}

function NewApplicationForm({ lifetimes }: { lifetimes: Lifetimes }) {
  const navigate = useNavigate();
  const [v, setValues] = useState<AppValues>(() => newAppValues("web", lifetimes));
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  useUnsaved(JSON.stringify(v) !== JSON.stringify(newAppValues(v.type, lifetimes)));
  const set: SetValue = (k, x) => setValues((old) => ({ ...old, [k]: x }));

  const submit = async () => {
    const b = appBody(v);
    if ("errors" in b) {
      setErrors({ fields: b.errors, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setSaving(true);
    try {
      const a = must(await api.POST("/applications", { body: b.body }));
      setValues(newAppValues(v.type, lifetimes));
      void navigate({ to: "/admin/applications/$applicationId", params: { applicationId: a.id } });
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, fieldOf) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ConsolePage title={t.new}>
      <BackToApplications />
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <ApplicationFieldset v={v} set={set} readOnly={false} />
        <FormOutcome errors={errors} />
        <div className="row">
          <Button type="submit" className="button-inline" isPending={saving}>
            {t.create}
          </Button>
        </div>
      </Form>
    </ConsolePage>
  );
}

export function ApplicationPage({ caller, applicationId }: { caller: Caller; applicationId: string }) {
  const navigate = useNavigate();
  const app = useLoaded(
    async () => must(await api.GET("/applications/{application_id}", { params: { path: { application_id: applicationId } } })),
    [applicationId],
  );
  if (!app.data) {
    return (
      <ConsolePage title={m.admin.sections.applications.title}>
        <BackToApplications />
        {app.error ? <Alert>{app.missing ? t.missing : app.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const a = app.data;
  const builtIn = isBuiltIn(a);
  const w = writes(caller.roles);
  const canChange = w.applications && !builtIn;
  const keyKind = keyKindFor(a.token_endpoint_auth_method);
  const urls = issuerURLs(window.location.origin);
  return (
    <ConsolePage title={a.display_name || a.name}>
      <BackToApplications />
      <p className="lead person-summary">
        <span>{t.types[a.type].label}</span>
        <span className="muted">{a.name}</span>
        {builtIn && <Badge>{m.admin.builtIn}</Badge>}
        {a.disabled && <Badge tone="bad">{t.disabled}</Badge>}
      </p>
      {builtIn ? <ReadOnlyNote>{t.builtInNote}</ReadOnlyNote> : !w.applications && <ReadOnlyNote>{t.needsManager}</ReadOnlyNote>}
      <section aria-labelledby="connect">
        <h2 id="connect">{t.connect}</h2>
        <p className="muted">{t.connectHelp}</p>
        <dl className="facts">
          <CopyValue label={t.clientId} value={a.client_id} />
          <CopyValue label={t.issuer} value={urls.issuer} />
          <CopyValue label={t.discovery} value={urls.discovery} />
        </dl>
      </section>
      <ApplicationEditor key={a.id} app={app} canChange={canChange} />
      {keyKind ? (
        <ClientKeys
          key={keyKind}
          owner={{ type: "application", id: a.id }}
          kinds={[keyKind]}
          canChange={canChange}
          lead={keyKind === "secret" ? m.admin.keys.leadSecret : m.admin.keys.leadPublicKey}
        />
      ) : (
        <section aria-labelledby="keys">
          <h2 id="keys">{m.admin.keys.title}</h2>
          <p className="muted">{m.admin.keys.publicClient}</p>
        </section>
      )}
      {canChange && (
        <DeleteSection
          title={t.deleteTitle}
          help={t.deleteHelp}
          label={t.delete}
          confirmTitle={t.deleteConfirm(a.name)}
          body={t.deleteBody}
          typed={a.name}
          onDelete={async () => {
            must(await api.DELETE("/applications/{application_id}", { params: { path: { application_id: a.id }, header: ifMatch(a.etag) } }));
          }}
          onDeleted={() => void navigate({ to: "/admin/applications" })}
          reload={() => void app.reload()}
        />
      )}
    </ConsolePage>
  );
}

function ApplicationEditor({ app, canChange }: { app: Loaded<Application>; canChange: boolean }) {
  const a = app.data!;
  const editor = useEditor({
    record: a,
    valuesOf: appValuesOf,
    bodyOf: appBody,
    send: async (patch, etag) =>
      must(
        await api.PATCH("/applications/{application_id}", {
          params: { path: { application_id: a.id }, header: ifMatch(etag) },
          body: patch,
          headers: mergePatchJSON,
        }),
      ),
    reload: app.reload,
    onSaved: (r) => app.set(r),
    fieldOf,
  });
  return (
    <section aria-labelledby="settings">
      <h2 id="settings">{t.settings}</h2>
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={editor.errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void editor.save();
        }}
      >
        <ApplicationFieldset v={editor.values} set={editor.set} readOnly={!canChange} />
        <FormOutcome errors={editor.errors} notice={editor.notice} />
        {canChange && (
          <div className="row">
            <Button type="submit" className="button-inline" isPending={editor.saving}>
              {m.admin.save}
            </Button>
          </div>
        )}
      </Form>
    </section>
  );
}
