// One application's page (DESIGN.md sections 5 and 7): its state and actions
// in a header, then four tabs: Overview (how to connect, and its credentials),
// Settings, Access and Launcher. One editor covers the last three, so one save
// bar saves them all. The console itself is built in, shown read-only. Writes
// take the Applications manager, Administrator or Owner role.

import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { type Key, Form, Menu, MenuItem, MenuTrigger, Popover, Tab, TabList, TabPanel, Tabs } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { SelectField } from "../../ui/SelectField";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import {
  type AppValues,
  type Application,
  advancedChanges,
  appBody,
  appFormFields,
  appValuesOf,
  applicationTypes,
  type ApplicationType,
  type AuthMethod,
  type Consent,
  isAdvancedField,
  isConfidential,
  isPostQuantum,
  issuerURLs,
  type Lifetimes,
  newAppValues,
  type Scope,
  scopeChoices,
  settingsLifetimes,
  type SigningAlgorithm,
  signingAlgorithms,
  withScope,
  withType,
} from "./applications";
import { useLeave } from "../unsaved";
import { allPolicies } from "./allPolicies";
import { BackToApps } from "./Apps";
import { Badge, Checkbox, Choices, ConfirmDialog, CopyValue, FormOutcome, LabelsField, LinesField, OneTimeSecret, ReadOnlyNote, runDelete, SubjectList, SubjectName } from "./components";
import { forgetFirstSecret, peekFirstSecret } from "./firstSecret";
import { type Loaded, must, problemOf, useActions, useEditor, useLoaded } from "./hooks";
import { keyKindFor } from "./keys";
import { ClientKeys } from "./Keys";
import { type AccessPolicy, admitsPeople, rulesForPeople } from "./policies";
import { ifMatch, isBuiltIn, isStale, mergePatchJSON, writes } from "./resource";
import { IconThumb, TileIcon } from "./TileIcon";

const t = m.admin.applications;

type TabId = "overview" | "settings" | "access" | "launcher";

/** The tab a field sits on, so a save refused for it brings that tab forward. Other fields are on Settings. */
const tabOf: Record<string, TabId> = {
  access_policy_id: "access",
  launch_url: "launcher",
  initiate_login_uri: "launcher",
  category: "launcher",
};

const fieldOf = (f: string) => (appFormFields.has(f) ? f : undefined);

type SetValue = <K extends keyof AppValues>(k: K, x: AppValues[K]) => void;

export function ApplicationPage({ caller, applicationId }: { caller: Caller; applicationId: string }) {
  // The first secret the add flow made is shown here once: the page takes it, and it is gone from memory.
  const [firstSecret, setFirstSecret] = useState(() => peekFirstSecret(applicationId));
  useEffect(() => forgetFirstSecret(applicationId), [applicationId]);
  const app = useLoaded(
    async () => must(await api.GET("/applications/{application_id}", { params: { path: { application_id: applicationId } } })),
    [applicationId],
  );
  const settings = useLoaded(async () => must(await api.GET("/settings")), []);
  // Shown even when the page can't load: this is the only time it can be.
  const first =
    firstSecret &&
    ("secret" in firstSecret ? (
      <OneTimeSecret secret={firstSecret.secret} onDone={() => setFirstSecret(null)} />
    ) : (
      <Alert>{t.createdSecretFailed}</Alert>
    ));
  if (!app.data || !settings.data) {
    const error = app.error || settings.error;
    return (
      <ConsolePage title={m.admin.sections.apps.title}>
        <BackToApps page={m.admin.sections.apps.title} />
        {first}
        {error ? <Alert>{app.missing ? t.missing : error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const a = app.data;
  const builtIn = isBuiltIn(a);
  const w = writes(caller.roles);
  const canChange = w.applications && !builtIn;
  return (
    <ConsolePage title={a.display_name || a.name}>
      <BackToApps page={a.display_name || a.name} />
      {first}
      {builtIn ? <ReadOnlyNote>{t.builtInNote}</ReadOnlyNote> : !w.applications && <ReadOnlyNote>{t.needsManager}</ReadOnlyNote>}
      <ApplicationTabs
        key={a.id}
        app={app}
        lifetimes={settingsLifetimes(settings.data)}
        canChange={canChange}
        builtIn={builtIn}
        onSecret={() => setFirstSecret((f) => (f && "failed" in f ? null : f))}
      />
    </ConsolePage>
  );
}

function ApplicationTabs({
  app,
  lifetimes,
  canChange,
  builtIn,
  onSecret,
}: {
  app: Loaded<Application>;
  lifetimes: Lifetimes;
  canChange: boolean;
  builtIn: boolean;
  /** A secret was made on the page. */
  onSecret: () => void;
}) {
  const a = app.data!;
  const navigate = useNavigate();
  const leave = useLeave();
  const [tab, setTab] = useState<TabId>("overview");
  const [deleteOpen, setDeleteOpen] = useState(false);
  const policies = useLoaded(allPolicies, []);
  const actions = useActions();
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
  const v = editor.values;
  const policy = policies.data?.find((p) => p.id === v.access_policy_id);
  // A refused save names its fields: the tab holding the first of them opens. errors is a new object for each refusal.
  useEffect(() => {
    const first = Object.keys(editor.errors.fields)[0];
    if (first) setTab(tabOf[first] ?? "settings");
  }, [editor.errors]);
  // Saving takes the save bar, and the focused button in it, away: focus goes to the outcome that replaces it.
  const outcome = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (editor.notice && document.activeElement === document.body) outcome.current?.focus();
  }, [editor.notice]);
  const toggle = () =>
    void actions.run(
      "toggle",
      async () => {
        const r = must(
          await api.PATCH("/applications/{application_id}", {
            params: { path: { application_id: a.id }, header: ifMatch(a.etag) },
            body: { disabled: !a.disabled },
            headers: mergePatchJSON,
          }),
        );
        app.set(r);
        // What was typed meanwhile stays, and its save must not send the old state back.
        editor.set("enabled", !(r.disabled ?? false));
      },
      (e) => {
        if (!isStale(problemOf(e))) return undefined;
        void app.reload();
        return m.admin.changedReloaded;
      },
    );

  const pq = isPostQuantum(a.signing_algorithm);
  const savedPolicy = policies.data?.find((p) => p.id === a.access_policy_id);
  // The console's own redirect URIs are derived, not listed.
  const noRedirect = !builtIn && a.type !== "device" && (a.redirect_uris ?? []).length === 0;
  return (
    <>
      <div className="app-header">
        <div className="app-identity">
          <IconThumb label={a.display_name || a.name} iconUrl={a.icon_url} />
          <p className="lead person-summary">
            <span>{t.types[a.type].label}</span>
            <span className="muted">{a.name}</span>
            {builtIn && <Badge>{m.admin.builtIn}</Badge>}
            <Badge tone={a.disabled ? "bad" : "good"}>{a.disabled ? t.disabled : t.stateEnabled}</Badge>
            {(!a.access_policy_id || noRedirect || (savedPolicy && !admitsPeople(savedPolicy))) && <Badge tone="warn">{t.noOneSignsIn}</Badge>}
            {savedPolicy && <Badge>{savedPolicy.name}</Badge>}
            <Badge tone={pq ? "good" : "neutral"}>{pq ? m.admin.postQuantum : m.admin.classical}</Badge>
          </p>
        </div>
        {canChange && (
          <MenuTrigger>
            <Button variant="quiet" className="button-inline" aria-label={t.actions}>
              {t.actions}
            </Button>
            <Popover placement="bottom end" className="menu-popover">
              <Menu className="menu" aria-label={t.actions} onAction={(key: Key) => (key === "toggle" ? toggle() : setDeleteOpen(true))}>
                <MenuItem id="toggle" isDisabled={editor.dirty || actions.busy !== ""} className="menu-item">
                  {a.disabled ? t.enableApp : t.disableApp}
                </MenuItem>
                <MenuItem id="delete" className="menu-item">
                  {t.deleteApp}
                </MenuItem>
              </Menu>
            </Popover>
          </MenuTrigger>
        )}
      </div>
      {canChange && (
        <ConfirmDialog
          isOpen={deleteOpen}
          onOpenChange={setDeleteOpen}
          title={t.deleteConfirm(a.name)}
          body={<p>{t.deleteBody}</p>}
          confirmLabel={t.delete}
          typed={a.name}
          onConfirm={() =>
            void runDelete(actions, {
              onDelete: async () => {
                must(await api.DELETE("/applications/{application_id}", { params: { path: { application_id: a.id }, header: ifMatch(a.etag) } }));
              },
              reload: () => void app.reload(),
            }).then((ok) => {
              if (!ok) return;
              leave(() => void navigate({ to: "/admin/apps" }));
            })
          }
        />
      )}
      {actions.error && <Alert>{actions.error}</Alert>}
      {/* Every panel stays mounted: one holds a rotated secret, shown once, and the others what is being typed or uploaded. */}
      <Tabs selectedKey={tab} onSelectionChange={(key: Key) => setTab(String(key) as TabId)}>
        <TabList aria-label={t.tabsLabel} className="tab-list">
          <Tab id="overview" className="tab">
            {t.overview}
          </Tab>
          <Tab id="settings" className="tab">
            {t.settings}
          </Tab>
          <Tab id="access" className="tab">
            {t.access}
          </Tab>
          <Tab id="launcher" className="tab">
            {t.launcher}
          </Tab>
        </TabList>
        {/* Outside the form: the credentials have forms of their own, whose submits must not save the application. */}
        <TabPanel id="overview" shouldForceMount className="stack tab-panel">
          <OverviewPanel a={a} canChange={canChange} onSecret={onSecret} />
        </TabPanel>
        <Form
          className="admin-form"
          validationBehavior="aria"
          validationErrors={editor.errors.fields}
          onSubmit={(e) => {
            e.preventDefault();
            // Not while Enable or Disable is under way: both write the version the page was read at.
            if (!actions.busy) void editor.save();
          }}
        >
          <TabPanel id="settings" shouldForceMount className="stack tab-panel">
            <SettingsPanel
              v={v}
              set={editor.set}
              readOnly={!canChange}
              policy={policy}
              changes={advancedChanges(v, newAppValues(v.type, lifetimes))}
              errors={editor.errors}
            />
          </TabPanel>
          <TabPanel id="access" shouldForceMount className="stack tab-panel">
            <AccessPanel v={v} set={editor.set} readOnly={!canChange} policy={policy} policies={policies} />
          </TabPanel>
          <TabPanel id="launcher" shouldForceMount className="stack tab-panel">
            <LauncherPanel app={app} v={v} set={editor.set} readOnly={!canChange} canChange={canChange} />
          </TabPanel>
          {canChange && (
            <div ref={outcome} tabIndex={-1} className="save-area">
              <FormOutcome errors={editor.errors} notice={editor.notice} />
              {editor.dirty && (
                <div className="save-bar" role="region" aria-label={t.unsaved}>
                  <p>{t.unsaved}</p>
                  <Button type="submit" className="button-inline" isPending={editor.saving} isDisabled={actions.busy !== ""}>
                    {m.admin.save}
                  </Button>
                </div>
              )}
            </div>
          )}
        </Form>
      </Tabs>
    </>
  );
}

function OverviewPanel({ a, canChange, onSecret }: { a: Application; canChange: boolean; onSecret: () => void }) {
  const urls = issuerURLs(window.location.origin);
  const keyKind = keyKindFor(a.token_endpoint_auth_method);
  const pq = isPostQuantum(a.signing_algorithm);
  return (
    <>
      <section aria-labelledby="connect">
        <h2 id="connect">{t.connect}</h2>
        <p className="muted">{t.connectHelp}</p>
        <dl className="facts">
          <CopyValue label={t.clientId} value={a.client_id} />
          <CopyValue label={t.issuer} value={urls.issuer} />
          <CopyValue label={t.discovery} value={urls.discovery} />
        </dl>
        <details className="endpoints">
          <summary>{t.endpoints}</summary>
          <dl className="facts">
            <CopyValue label={t.authorization} value={urls.authorization} />
            <CopyValue label={t.token} value={urls.token} />
            <CopyValue label={t.userinfo} value={urls.userinfo} />
            <CopyValue label={t.jwks} value={urls.jwks} />
            <CopyValue label={t.endSession} value={urls.endSession} />
            <CopyValue label={t.deviceAuthorization} value={urls.deviceAuthorization} />
            <CopyValue label={t.revocation} value={urls.revocation} />
          </dl>
        </details>
        <p>
          <strong>{m.admin.algorithms.label}:</strong> {m.admin.algorithms[a.signing_algorithm ?? "RS256"].label}{" "}
          <Badge tone={pq ? "good" : "neutral"}>{pq ? m.admin.postQuantum : m.admin.classical}</Badge>
        </p>
        {pq && <p className="muted">{t.algorithmHint}</p>}
      </section>
      {keyKind ? (
        <ClientKeys
          key={keyKind}
          owner={{ type: "application", id: a.id }}
          kinds={[keyKind]}
          canChange={canChange}
          lead={keyKind === "secret" ? m.admin.keys.leadSecret : m.admin.keys.leadPublicKey}
          onSecret={onSecret}
        />
      ) : (
        <section aria-labelledby="keys">
          <h2 id="keys">{m.admin.keys.title}</h2>
          <p className="muted">{m.admin.keys.publicClient}</p>
        </section>
      )}
    </>
  );
}

function SettingsPanel({
  v,
  set,
  readOnly,
  policy,
  changes,
  errors,
}: {
  v: AppValues;
  set: SetValue;
  readOnly: boolean;
  policy: AccessPolicy | undefined;
  changes: number;
  errors: { fields: Record<string, string> };
}) {
  const device = v.type === "device";
  const confidential = isConfidential(v.type);
  const changeType = (type: ApplicationType) => {
    const n = withType(v, type);
    set("type", type);
    set("auth_method", n.auth_method);
    set("require_pkce", n.require_pkce);
  };
  const shownScopes: Scope[] = v.scopes.includes("katra-api") ? [...scopeChoices, "katra-api"] : [...scopeChoices];
  const toggleScope = (s: Scope, on: boolean) => set("scopes", withScope(v.scopes, s, on));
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
              cards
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
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>{t.signIn}</legend>
        <div className="stack">
          {device ? (
            <p className="muted">{t.deviceNoRedirects}</p>
          ) : (
            <>
              {!readOnly && !v.redirect_uris.trim() && <Alert tone="warning">{t.noRedirectHelp}</Alert>}
              <LinesField
                label={t.redirectUris}
                name="redirect_uris"
                description={v.type === "native" ? t.redirectHintNative : t.redirectHint}
                value={v.redirect_uris}
                onChange={(x) => set("redirect_uris", x)}
                isReadOnly={readOnly}
              />
            </>
          )}
        </div>
      </fieldset>

      <AdvancedSection changes={changes} errors={errors}>
        <div className="stack">
          <Field label={t.description} name="description" value={v.description} onChange={(x) => set("description", x)} isReadOnly={readOnly} autoComplete="off" />
          <LabelsField value={v.labels} onChange={(x) => set("labels", x)} isDisabled={readOnly} />
          {!device && (
            <LinesField
              label={t.postLogoutUris}
              name="post_logout_redirect_uris"
              description={t.postLogoutHint}
              value={v.post_logout_redirect_uris}
              onChange={(x) => set("post_logout_redirect_uris", x)}
              isReadOnly={readOnly}
            />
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
            {errors.fields.scopes && <p className="field-error">{errors.fields.scopes}</p>}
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
        </div>
      </AdvancedSection>
    </>
  );
}

/**
 * The Advanced disclosure. It opens itself on mount when settings differ from
 * the defaults, and states how many. A refused save that names one of its
 * fields opens it too.
 */
export function AdvancedSection({ changes, errors, children }: { changes: number; errors: { fields: Record<string, string> }; children: ReactNode }) {
  const ref = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (changes > 0 && ref.current) ref.current.open = true;
    // Once on mount only: after that the reader decides whether it is open.
  }, []);
  useEffect(() => {
    if (ref.current && Object.keys(errors.fields).some(isAdvancedField)) ref.current.open = true;
    // Once per refused save: errors is a new object for each one.
  }, [errors]);
  return (
    <details ref={ref}>
      <summary>{t.advanced(changes)}</summary>
      {children}
    </details>
  );
}

/** Who policy lets sign in: its rules for people, in words and in order, as it is saved. */
function PolicyPreview({ policy }: { policy: AccessPolicy }) {
  const p = m.admin.policies;
  const rules = rulesForPeople(policy);
  return (
    <div>
      <p id="policy-preview" className="list-label">
        {t.preview}
      </p>
      {!admitsPeople(policy) && <Alert tone="warning">{t.previewNoOne}</Alert>}
      {rules.length > 0 && (
        <ol className="items" aria-labelledby="policy-preview">
          {rules.map((r, i) => (
            <li key={i} className="item policy-preview-rule">
              <Badge tone={r.effect === "allow" ? "good" : "bad"}>{p.effects[r.effect].label}</Badge>
              <div className="item-text">
                {r.everyone ? (
                  <strong>{i === 0 ? t.previewEveryone : t.previewEveryoneElse}</strong>
                ) : (
                  (r.groups ?? []).map((id) => <SubjectName key={id} subject={{ type: "group", id }} plain />)
                )}
                {r.assurance && <span className="muted">{t.previewAssurance(p.assurances[r.assurance].label)}</span>}
                {r.max_age !== undefined && <span className="muted">{t.previewMaxAge(r.max_age / 60)}</span>}
              </div>
            </li>
          ))}
        </ol>
      )}
      {rules.length > 0 && !rules.some((r) => r.everyone) && <p className="muted">{t.previewRest}</p>}
    </div>
  );
}

function AccessPanel({
  v,
  set,
  readOnly,
  policy,
  policies,
}: {
  v: AppValues;
  set: SetValue;
  readOnly: boolean;
  policy: AccessPolicy | undefined;
  policies: Loaded<AccessPolicy[]>;
}) {
  return (
    <fieldset className="group">
      <legend>{t.access}</legend>
      <div className="stack">
        {!v.access_policy_id && <Alert tone="warning">{t.noOneSignsInHelp}</Alert>}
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
        {policy && <PolicyPreview policy={policy} />}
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
  );
}

function LauncherPanel({
  app,
  v,
  set,
  readOnly,
  canChange,
}: {
  app: Loaded<Application>;
  v: AppValues;
  set: SetValue;
  readOnly: boolean;
  canChange: boolean;
}) {
  const a = app.data!;
  return (
    <>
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
          <Checkbox name="show_in_launcher" isSelected={v.show_in_launcher} onChange={(x) => set("show_in_launcher", x)} isDisabled={readOnly}>
            {t.showInLauncher}
          </Checkbox>
        </div>
      </fieldset>
      <TileIcon
        record={a}
        canChange={canChange}
        upload={async (file, contentType, etag) =>
          must(
            await api.PUT("/applications/{application_id}/icon", {
              params: { path: { application_id: a.id }, header: ifMatch(etag) },
              // The image's bytes, sent as they are with their own type.
              body: file as unknown as string,
              bodySerializer: (b) => b,
              headers: { "Content-Type": contentType },
            }),
          )
        }
        choose={async (library, etag) =>
          must(await api.PUT("/applications/{application_id}/icon", { params: { path: { application_id: a.id }, header: ifMatch(etag) }, body: { library } }))
        }
        remove={async (etag) =>
          must(await api.DELETE("/applications/{application_id}/icon", { params: { path: { application_id: a.id }, header: ifMatch(etag) } }))
        }
        onChanged={(r) => app.set(r)}
        reload={app.reload}
      />
    </>
  );
}
