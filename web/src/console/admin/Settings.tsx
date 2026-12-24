// Settings (DESIGN.md sections 5 and 9): the installation-wide defaults the
// management API changes (token lifetimes for new applications, the
// password minimum), and, for reference, the endpoints, where Katra is
// post-quantum, and what its configuration file sets. Any role reads them; changing them takes Administrator or Owner.

import { type CSSProperties, type ReactNode, useId } from "react";
import { Link } from "@tanstack/react-router";
import { FileTrigger, Form } from "react-aria-components";
import { m } from "../../messages";
import { Brand } from "../../ui/Brand";
import type { Branding } from "../../ui/branding";
import { Alert, Button, Field } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Tabbed } from "../Tabbed";
import { issuerURLs } from "./applications";
import { Badge, CopyValue, FormOutcome, ReadOnlyNote } from "./components";
import { type Loaded, must, problemOf, useActions, useEditor, useLoaded } from "./hooks";
import { iconContentType, iconRefusal, iconTypes } from "./icons";
import { ifMatch, isStale, mergePatchJSON, writes } from "./resource";
import { durationText, type Settings as SettingsResource, settingsBody, settingsFormFields, type SettingsPart, settingsPart, settingsValuesOf } from "./settings";

const t = m.admin.settings;


export function Settings({ caller }: { caller: Caller }) {
  const settings = useLoaded(async () => must(await api.GET("/settings")), []);
  const canChange = writes(caller.roles).settings;
  return (
    <ConsolePage title={m.admin.sections.settings.title}>
      <p className="lead">{t.lead}</p>
      {!canChange && <ReadOnlyNote>{t.needsAdmin}</ReadOnlyNote>}
      {settings.data ? (
        <>
          <Tabbed
            label={t.parts}
            parts={[
              {
                id: "appearance",
                title: t.appearanceTab,
                keep: true,
                content: (
                  <>
                    <Editor part="appearance" settings={settings} canChange={canChange} />
                    <Images settings={settings} canChange={canChange} />
                  </>
                ),
              },
              { id: "sign-in", title: t.signInTab, keep: true, content: <Editor part="sign-in" settings={settings} canChange={canChange} /> },
              { id: "tokens", title: t.tokensTab, keep: true, content: <Editor part="tokens" settings={settings} canChange={canChange} /> },
              { id: "endpoints", title: t.endpointsTab, content: <Endpoints issuer={settings.data.configuration.issuer} /> },
              { id: "post-quantum", title: t.postQuantumTab, content: <PostQuantum /> },
              { id: "configuration", title: t.configurationTab, content: <Configuration s={settings.data} /> },
            ]}
          />
        </>
      ) : settings.error ? (
        <Alert>{settings.error}</Alert>
      ) : (
        <p role="status">{m.console.loading}</p>
      )}
    </ConsolePage>
  );
}

/** The settings of one tab: each saves only what it shows, as a merge patch holds only what changed. */
function Editor({ part, settings, canChange }: { part: SettingsPart; settings: Loaded<SettingsResource>; canChange: boolean }) {
  const tokens = useId();
  const passwords = useId();
  const looks = useId();
  const editor = useEditor({
    record: settings.data!,
    valuesOf: settingsValuesOf,
    bodyOf: settingsBody,
    send: async (patch, etag) => must(await api.PATCH("/settings", { params: { header: ifMatch(etag) }, body: patch, headers: mergePatchJSON })),
    reload: settings.reload,
    onSaved: (s) => settings.set(s),
    // A refusal about the other tab's field is told as a whole, not on a field nobody sees.
    fieldOf: (f) => (settingsFormFields.has(f) && settingsPart(f) === part ? f : undefined),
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
      {part === "appearance" && (
        <section aria-labelledby={looks} className="stack">
          <h2 id={looks}>{t.look.title}</h2>
          <p className="muted">{t.look.lead}</p>
          <Field
            label={t.look.name}
            name="installation_name"
            description={t.look.nameHint}
            value={v.installation_name}
            onChange={(x) => editor.set("installation_name", x)}
            isReadOnly={readOnly}
            maxLength={40}
          />
          <Field
            label={t.look.accent}
            name="accent_color"
            type="color"
            description={t.look.accentHint}
            value={v.accent_color}
            onChange={(x) => editor.set("accent_color", x)}
            isDisabled={readOnly}
          />
          <Field
            label={t.look.accentDark}
            name="accent_color_dark"
            type="color"
            value={v.accent_color_dark}
            onChange={(x) => editor.set("accent_color_dark", x)}
            isDisabled={readOnly}
          />
          <h3>{t.look.preview}</h3>
          <div className="look-previews">
            <Preview theme="light" accent={v.accent_color} text="#ffffff" name={v.installation_name} s={settings.data!} />
            <Preview theme="dark" accent={v.accent_color_dark} text="#0f1115" name={v.installation_name} s={settings.data!} />
          </div>
        </section>
      )}
      {part === "tokens" && (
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
      )}
      {part === "sign-in" && (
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
      )}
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

/** The sign-in page and a bit of the console, as they would look. */
function Preview({ theme, accent, text, name, s }: { theme: "light" | "dark"; accent: string; text: string; name: string; s: SettingsResource }) {
  const look: Branding = { name: name.trim() || "Katra", logo: s.logo_url, logo_dark: s.logo_dark_url };
  return (
    <figure className={`look theme-${theme}`} style={{ "--accent": accent, "--accent-text": text } as CSSProperties}>
      <figcaption>{t.look.previews[theme]}</figcaption>
      <div className="look-page" aria-hidden="true" style={s.background_url ? { backgroundImage: `url("${s.background_url}")` } : undefined}>
        <div className="look-card">
          <p className="brand">
            <Brand of={look} />
          </p>
          <strong>{m.signIn.title(look.name)}</strong>
          <span className="look-button">{m.signIn.withPasskey}</span>
          <span className="look-link">{m.signIn.other}</span>
        </div>
      </div>
      <div className="look-console" aria-hidden="true">
        <span>
          <Brand of={look} />
        </span>
        <span className="look-link">{m.admin.sections.people.title}</span>
        <span className="look-button">{m.admin.people.invite}</span>
      </div>
    </figure>
  );
}

const images = [
  { image: "logo", url: "logo_url" },
  { image: "logo-dark", url: "logo_dark_url" },
  { image: "background", url: "background_url" },
] as const;

function Images({ settings, canChange }: { settings: Loaded<SettingsResource>; canChange: boolean }) {
  const s = settings.data!;
  const actions = useActions();
  const change = (image: (typeof images)[number]["image"], file: File | undefined) =>
    void actions.run(
      image,
      async () => {
        const params = { path: { settings_image: image }, header: ifMatch(s.etag) };
        settings.set(
          must(
            file
              ? await api.PUT("/settings/images/{settings_image}", {
                  params,
                  // The image itself, not JSON.
                  body: file as unknown as string,
                  bodySerializer: (b: unknown) => b as BodyInit,
                  headers: { "Content-Type": iconContentType(file) },
                })
              : await api.DELETE("/settings/images/{settings_image}", { params }),
          ),
        );
        return file ? t.look.saved : t.look.removed;
      },
      (e) => {
        if (!isStale(problemOf(e))) return iconRefusal(problemOf(e));
        void settings.reload();
        return t.look.changed;
      },
    );
  return (
    <section aria-labelledby="look-images">
      <h2 id="look-images">{t.look.images}</h2>
      <p className="muted">{t.look.imagesHelp}</p>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <ul className="items" aria-labelledby="look-images">
        {images.map(({ image, url }) => {
          const { title, help } = t.look.image[image];
          return (
            <li key={image} className="item">
              <div className="item-text">
                <strong>{title}</strong>
                <span className="muted">{help}</span>
                {s[url] ? <img className={image === "logo-dark" ? "look-image look-image-dark" : "look-image"} src={s[url]} alt={title} /> : <span className="muted">{t.look.noImage}</span>}
              </div>
              {canChange && (
                <div className="row">
                  <FileTrigger acceptedFileTypes={iconTypes} onSelect={(files) => files?.[0] && change(image, files[0])}>
                    <Button variant="secondary" className="button-inline" aria-label={t.look.upload(title)} isPending={actions.busy === image} isDisabled={actions.busy !== ""}>
                      {t.look.choose}
                    </Button>
                  </FileTrigger>
                  {s[url] && (
                    <Button variant="quiet" className="button-inline" aria-label={t.look.remove(title)} isDisabled={actions.busy !== ""} onPress={() => change(image, undefined)}>
                      {t.look.removeShort}
                    </Button>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Endpoints({ issuer }: { issuer: string }) {
  const urls = issuerURLs(issuer);
  const a = m.admin.applications;
  return (
    <>
      <p className="muted">{t.endpointsLead}</p>
      <dl className="facts">
        <CopyValue label={a.issuer} value={urls.issuer} />
        <CopyValue label={a.discovery} value={urls.discovery} />
        <CopyValue label={a.jwks} value={urls.jwks} />
        <CopyValue label={a.authorization} value={urls.authorization} />
        <CopyValue label={a.token} value={urls.token} />
        <CopyValue label={a.userinfo} value={urls.userinfo} />
        <CopyValue label={a.endSession} value={urls.endSession} />
        <CopyValue label={a.deviceAuthorization} value={urls.deviceAuthorization} />
        <CopyValue label={a.revocation} value={urls.revocation} />
      </dl>
    </>
  );
}

/** One place that is, or isn't, post-quantum; undefined when Katra can't tell. */
function Posture({ title, good, children }: { title: string; good: boolean | undefined; children: ReactNode }) {
  return (
    <li className="item">
      <div className="item-text">
        <strong>{title}</strong>
        <div className="muted">{children}</div>
      </div>
      <Badge tone={good === undefined ? "neutral" : good ? "good" : "warn"}>{good === undefined ? t.pq.unknown : good ? t.pq.good : t.pq.gap}</Badge>
    </li>
  );
}

function PostQuantum() {
  const posture = useLoaded(async () => must(await api.GET("/post-quantum")), []);
  const p = posture.data;
  if (!p) return posture.error ? <Alert>{posture.error}</Alert> : <p role="status">{m.console.loading}</p>;
  const { tls, database: d, passkeys: k } = p;
  const classical = p.classical_applications;
  return (
    <>
      <p className="muted">{t.pq.lead}</p>
      <ul className="items" aria-label={t.pq.title}>
        <Posture title={t.pq.tls} good={tls.terminated ? tls.required : undefined}>
          {!tls.terminated ? t.pq.tlsProxy : tls.required ? t.pq.tlsRequired : t.pq.tlsOptional}
        </Posture>
        <Posture title={t.pq.database} good={d.post_quantum}>
          {d.key_exchange === "none" ? t.pq.databaseNone : t.pq.databaseIs(d.key_exchange)} {!d.required && t.pq.databaseOptional}
        </Posture>
        <Posture title={t.pq.apps} good={classical.length === 0}>
          {classical.length === 0 ? (
            t.pq.appsGood
          ) : (
            <>
              {t.pq.appsGap(classical.length)}
              <ul>
                {classical.map((a) => (
                  <li key={a.id}>
                    <Link to="/admin/applications/$applicationId" params={{ applicationId: a.id }}>
                      {a.name}
                    </Link>
                  </li>
                ))}
              </ul>
              {p.tokens_required && <p>{t.pq.appsRefused}</p>}
            </>
          )}
          <p>{p.signing.map((s) => t.pq.signing(s.algorithm, s.applications)).join(" · ")}</p>
        </Posture>
        <Posture title={t.pq.keys} good={p.classical_keys.length === 0}>
          {p.classical_keys.length === 0 ? (
            t.pq.keysGood
          ) : (
            <>
              {t.pq.keysGap}
              <ul>
                {p.classical_keys.map((k2) => (
                  <li key={`${k2.owner.id}:${k2.algorithm}`}>
                    {k2.owner_type === "application" ? (
                      <Link to="/admin/applications/$applicationId" params={{ applicationId: k2.owner.id }}>
                        {k2.owner.name}
                      </Link>
                    ) : (
                      <Link to="/admin/service-accounts/$serviceAccountId" params={{ serviceAccountId: k2.owner.id }}>
                        {k2.owner.name}
                      </Link>
                    )}{" "}
                    ({k2.algorithm})
                  </li>
                ))}
              </ul>
            </>
          )}
        </Posture>
        <Posture title={t.pq.certificates} good={false}>
          {t.pq.certificatesHelp}
        </Posture>
        <Posture title={t.pq.passkeys} good={k.classical > 0 ? false : k.post_quantum > 0 ? true : undefined}>
          {k.classical + k.post_quantum === 0 ? t.pq.passkeysNone : t.pq.passkeysAre(k.post_quantum, k.classical)} {t.pq.passkeysHelp}
          {k.classical_only.length > 0 && (
            <>
              <p>{t.pq.classicalOnly}</p>
              <ul>
                {k.classical_only.map((u) => (
                  <li key={u.id}>
                    <Link to="/admin/people/$userId" params={{ userId: u.id }} hash="methods">
                      {u.name}
                    </Link>
                  </li>
                ))}
              </ul>
            </>
          )}
        </Posture>
      </ul>
    </>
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
        <dt>{t.iconLibrary}</dt>
        <dd>
          {c.icon_library ? t.yes : t.no}
          <span className="muted"> {t.iconLibraryHint}</span>
        </dd>
      </dl>
    </section>
  );
}
