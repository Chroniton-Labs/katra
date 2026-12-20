// Settings (DESIGN.md sections 5 and 9): the installation-wide defaults the
// management API changes (token lifetimes for new applications, the
// password minimum), and, for reference, what Katra's configuration file
// sets. Any role reads them; changing them takes Administrator or Owner.

import { useId } from "react";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { FormOutcome, ReadOnlyNote } from "./components";
import { type Loaded, must, useEditor, useLoaded } from "./hooks";
import { ifMatch, mergePatchJSON, writes } from "./resource";
import { durationText, type Settings as SettingsResource, settingsBody, settingsFormFields, settingsValuesOf } from "./settings";

const t = m.admin.settings;

const fieldOf = (f: string) => (settingsFormFields.has(f) ? f : undefined);

export function Settings({ caller }: { caller: Caller }) {
  const settings = useLoaded(async () => must(await api.GET("/settings")), []);
  const canChange = writes(caller.roles).settings;
  return (
    <ConsolePage title={m.admin.sections.settings.title}>
      <p className="lead">{t.lead}</p>
      {!canChange && <ReadOnlyNote>{t.needsAdmin}</ReadOnlyNote>}
      {settings.data ? (
        <>
          <Editor settings={settings} canChange={canChange} />
          <Configuration s={settings.data} />
        </>
      ) : settings.error ? (
        <Alert>{settings.error}</Alert>
      ) : (
        <p role="status">{m.console.loading}</p>
      )}
    </ConsolePage>
  );
}

function Editor({ settings, canChange }: { settings: Loaded<SettingsResource>; canChange: boolean }) {
  const tokens = useId();
  const passwords = useId();
  const editor = useEditor({
    record: settings.data!,
    valuesOf: settingsValuesOf,
    bodyOf: settingsBody,
    send: async (patch, etag) => must(await api.PATCH("/settings", { params: { header: ifMatch(etag) }, body: patch, headers: mergePatchJSON })),
    reload: settings.reload,
    onSaved: (s) => settings.set(s),
    fieldOf,
  });
  const v = editor.values;
  const readOnly = !canChange;
  return (
    <Form
      className="stack admin-form"
      validationBehavior="aria"
      validationErrors={editor.errors.fields}
      onSubmit={(e) => {
        e.preventDefault();
        void editor.save();
      }}
    >
      <section aria-labelledby={tokens} className="stack">
        <h2 id={tokens}>{t.tokens}</h2>
        <p className="muted">{t.tokensHelp}</p>
        <Field
          label={t.accessToken}
          name="default_access_token_lifetime"
          description={t.accessTokenHint}
          value={v.access_token_minutes}
          onChange={(x) => editor.set("access_token_minutes", x)}
          isReadOnly={readOnly}
          inputMode="numeric"
          isRequired
        />
        <Field
          label={t.idToken}
          name="default_id_token_lifetime"
          description={t.idTokenHint}
          value={v.id_token_minutes}
          onChange={(x) => editor.set("id_token_minutes", x)}
          isReadOnly={readOnly}
          inputMode="numeric"
          isRequired
        />
        <Field
          label={t.refreshToken}
          name="default_refresh_token_lifetime"
          description={t.refreshTokenHint}
          value={v.refresh_token_hours}
          onChange={(x) => editor.set("refresh_token_hours", x)}
          isReadOnly={readOnly}
          inputMode="numeric"
          isRequired
        />
      </section>
      <section aria-labelledby={passwords} className="stack">
        <h2 id={passwords}>{t.passwords}</h2>
        <p className="muted">{t.passwordsHelp}</p>
        <Field
          label={t.passwordMin}
          name="password_min_length"
          description={t.passwordMinHint}
          value={v.password_min_length}
          onChange={(x) => editor.set("password_min_length", x)}
          isReadOnly={readOnly}
          inputMode="numeric"
          isRequired
        />
      </section>
      <FormOutcome errors={editor.errors} notice={editor.notice} />
      {canChange && (
        <div className="row">
          <Button type="submit" className="button-inline" isPending={editor.saving}>
            {m.admin.save}
          </Button>
        </div>
      )}
    </Form>
  );
}

function Configuration({ s }: { s: SettingsResource }) {
  const id = useId();
  const c = s.configuration;
  return (
    <section aria-labelledby={id}>
      <h2 id={id}>{t.configuration}</h2>
      <p className="muted">{t.configurationHelp}</p>
      <dl className="facts">
        <dt>{t.issuer}</dt>
        <dd>
          <code>{c.issuer}</code>
        </dd>
        <dt>{t.passkeyDomain}</dt>
        <dd>
          <code>{c.passkey_rp_id}</code>
          <span className="muted"> {t.passkeyDomainHint}</span>
        </dd>
        <dt>{t.sessionIdle}</dt>
        <dd>{durationText(c.session_idle_timeout)}</dd>
        <dt>{t.sessionAbsolute}</dt>
        <dd>{durationText(c.session_absolute_timeout)}</dd>
        <dt>{t.requirePostQuantum}</dt>
        <dd>{c.require_post_quantum ? t.yes : t.no}</dd>
      </dl>
    </section>
  );
}
