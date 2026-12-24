// A new application (DESIGN.md sections 5 and 7). The form asks for what
// the application is, its name, and who may sign in; everything else starts
// from the type's defaults and is changed on the application's page. A
// confidential application with a client secret is given its first secret
// here, and the application's page shows it once.

import { useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { SelectField } from "../../ui/SelectField";
import { api } from "../client";
import { ConsolePage } from "../Shell";
import {
  type AppValues,
  type ApplicationType,
  advancedChanges,
  appBody,
  applicationTypes,
  type Lifetimes,
  nameFromTitle,
  newAppValues,
  settingsLifetimes,
  startAs,
} from "./applications";
import { useLeave, useUnsaved } from "../unsaved";
import { BackToApps } from "./Apps";
import { Choices, FormOutcome, LabelsField, LinesField } from "./components";
import { problemOf, must, useLoaded } from "./hooks";
import { keyKindFor } from "./keys";
import { addKey } from "./Keys";
import { handOffFirstSecret, requestFirstSecret } from "./firstSecret";
import { allPolicies } from "./allPolicies";
import { AdvancedSection } from "./ApplicationPage";
import { type FormErrors, formErrors } from "./resource";

const t = m.admin.applications;

/** The fields this form has, to show their own refusals; any other is worded on the form. */
const fieldsHere: ReadonlySet<string> = new Set(["type", "display_name", "name", "redirect_uris", "access_policy_id", "description", "labels"]);

export function NewApplication() {
  const settings = useLoaded(async () => must(await api.GET("/settings")), []);
  if (!settings.data) {
    return (
      <ConsolePage title={t.new}>
        <BackToApps page={t.new} />
        {settings.error ? <Alert>{settings.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  return <NewApplicationForm lifetimes={settingsLifetimes(settings.data)} />;
}

function NewApplicationForm({ lifetimes }: { lifetimes: Lifetimes }) {
  const navigate = useNavigate();
  const leave = useLeave();
  const policies = useLoaded(allPolicies, []);
  const [v, setValues] = useState<AppValues>(() => newAppValues("web", lifetimes));
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  // Until the name is typed in, the field shows the name made from the display name; once typed, it stays as typed.
  const [nameEdited, setNameEdited] = useState(false);
  const name = nameEdited ? v.name : nameFromTitle(v.display_name.trim());
  const defaults = newAppValues(v.type, lifetimes);
  useUnsaved(JSON.stringify(v) !== JSON.stringify(defaults));
  const set = <K extends keyof AppValues>(k: K, x: AppValues[K]) => setValues((old) => ({ ...old, [k]: x }));

  const submit = async () => {
    const b = appBody({ ...v, name });
    if ("errors" in b) {
      setErrors({ fields: b.errors, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setSaving(true);
    try {
      const a = must(await api.POST("/applications", { body: b.body }));
      setValues(defaults);
      if (keyKindFor(v.auth_method) === "secret") {
        // A refused secret does not undo the application: the page reports it, and the person makes one there.
        handOffFirstSecret(a.id, await requestFirstSecret(() => addKey({ type: "application", id: a.id }, { kind: "secret" })));
      }
      leave(() => void navigate({ to: "/admin/applications/$applicationId", params: { applicationId: a.id } }));
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, (f) => (fieldsHere.has(f) ? f : undefined)) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ConsolePage title={t.new}>
      <BackToApps page={t.new} />
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Choices<ApplicationType>
          label={t.typeLabel}
          name="type"
          value={v.type}
          onChange={(ty) => setValues((old) => startAs(old, ty))}
          choices={applicationTypes.map((ty) => ({ value: ty, label: t.types[ty].label, description: t.types[ty].description }))}
          cards
        />
        <Field label={t.displayName} name="display_name" description={t.displayNameHint} value={v.display_name} onChange={(x) => set("display_name", x)} autoComplete="off" />
        <Field
          label={t.name}
          name="name"
          description={m.admin.nameHint}
          value={name}
          onChange={(x) => {
            setNameEdited(true);
            set("name", x);
          }}
          autoComplete="off"
        />
        {v.type !== "device" && (
          <LinesField
            label={t.redirectUris}
            name="redirect_uris"
            description={v.type === "native" ? t.redirectHintNative : t.redirectHint}
            value={v.redirect_uris}
            onChange={(x) => set("redirect_uris", x)}
          />
        )}
        <SelectField
          label={t.policy}
          name="access_policy_id"
          description={t.policyHint}
          value={v.access_policy_id}
          onChange={(x) => set("access_policy_id", x)}
          options={[{ value: "", label: t.policyNone }, ...(policies.data ?? []).map((p) => ({ value: p.id, label: p.name }))]}
          isDisabled={!policies.data}
        />
        {policies.error && <p className="field-error">{policies.error}</p>}
        <AdvancedSection changes={advancedChanges(v, defaults)} errors={errors}>
          <div className="stack">
            <Field label={t.description} name="description" value={v.description} onChange={(x) => set("description", x)} autoComplete="off" />
            <LabelsField value={v.labels} onChange={(x) => set("labels", x)} />
          </div>
        </AdvancedSection>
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
