// Links (DESIGN.md sections 5 and 11): launcher tiles for things that don't
// sign in through Katra. The list, filtered by exact name; a new link; one
// link's fields and deleting it. Writes take the Applications manager,
// Administrator or Owner role.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge, Checkbox, Choices, DeleteSection, FormOutcome, IconPicker, LabelsField, NameFilter, PagedList, ReadOnlyNote, SubjectList } from "./components";
import { type Loaded, must, problemOf, useEditor, useLoaded, usePaged, useUnsaved } from "./hooks";
import { formatLabels, type FormErrors, formErrors, ifMatch, mergePatchJSON, parseLabels, writes } from "./resource";

type LinkResource = components["schemas"]["Link"];
type LinkFields = components["schemas"]["LinkFields"];

const t = m.admin.links;

type Audience = "everyone" | "groups";

interface Values {
  name: string;
  display_name: string;
  description: string;
  labels: string;
  url: string;
  audience: Audience;
  groups: string[];
  icon_id: string;
  category: string;
  show_in_launcher: boolean;
}

const newValues = (): Values => ({
  name: "",
  display_name: "",
  description: "",
  labels: "",
  url: "",
  audience: "everyone",
  groups: [],
  icon_id: "",
  category: "",
  show_in_launcher: true,
});

function valuesOf(l: LinkResource): Values {
  return {
    name: l.name,
    display_name: l.display_name ?? "",
    description: l.description ?? "",
    labels: formatLabels(l.labels),
    url: l.url,
    audience: l.audience.everyone ? "everyone" : "groups",
    groups: l.audience.groups ?? [],
    icon_id: l.icon_id ?? "",
    category: l.category ?? "",
    show_in_launcher: l.show_in_launcher ?? true,
  };
}

/** The link v stands for: everyone, or the groups chosen (kept while everyone is chosen, so switching back loses nothing). */
function linkBody(v: Values): { body: LinkFields } | { errors: Record<string, string> } {
  const labels = parseLabels(v.labels);
  if ("error" in labels) return { errors: { labels: labels.error } };
  return {
    body: {
      name: v.name.trim(),
      display_name: v.display_name.trim() || undefined,
      description: v.description.trim(),
      labels: labels.labels,
      url: v.url.trim(),
      audience: v.audience === "everyone" ? { everyone: true } : { groups: v.groups },
      icon_id: v.icon_id || undefined,
      category: v.category.trim(),
      show_in_launcher: v.show_in_launcher,
    },
  };
}

const formFields = new Set(["name", "display_name", "description", "labels", "url", "category"]);
const fieldOf = (f: string) => (formFields.has(f) ? f : f === "audience" || f === "audience.groups" ? "audience" : undefined);

function Fieldset({ v, set, readOnly }: { v: Values; set: <K extends keyof Values>(k: K, x: Values[K]) => void; readOnly: boolean }) {
  return (
    <>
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
      <Field label={t.url} name="url" description={t.urlHint} value={v.url} onChange={(x) => set("url", x)} isReadOnly={readOnly} isRequired type="url" />
      <Choices<Audience>
        label={t.audience}
        name="audience"
        value={v.audience}
        onChange={(x) => set("audience", x)}
        choices={(["everyone", "groups"] as const).map((a) => ({ value: a, label: t.audiences[a].label, description: t.audiences[a].description, isDisabled: readOnly }))}
      />
      {v.audience === "groups" && (
        <SubjectList
          title={t.groups}
          label={t.addGroup}
          description={t.addGroupHint}
          types={["group"]}
          value={v.groups.map((id) => ({ type: "group", id }))}
          onChange={(x) => set("groups", x.map((s) => s.id))}
          isReadOnly={readOnly}
        />
      )}
      <Field label={m.admin.category} name="category" description={m.admin.categoryHint} value={v.category} onChange={(x) => set("category", x)} isReadOnly={readOnly} />
      <IconPicker value={v.icon_id} onChange={(x) => set("icon_id", x)} isReadOnly={readOnly} />
      <Checkbox name="show_in_launcher" isSelected={v.show_in_launcher} onChange={(x) => set("show_in_launcher", x)} isDisabled={readOnly}>
        {t.showInLauncher}
      </Checkbox>
      <LabelsField value={v.labels} onChange={(x) => set("labels", x)} isDisabled={readOnly} />
    </>
  );
}

function BackToLinks() {
  return (
    <p className="back">
      <Link to="/admin/links">{t.back}</Link>
    </p>
  );
}

export function Links({ caller }: { caller: Caller }) {
  const [name, setName] = useState("");
  const paged = usePaged(
    async (page_token) => must(await api.GET("/links", { params: { query: { ...(name ? { name } : {}), ...(page_token ? { page_token } : {}) } } })),
    [name],
  );
  return (
    <ConsolePage title={m.admin.sections.links.title}>
      <p className="lead">{t.lead}</p>
      {writes(caller.roles).applications && (
        <p>
          <Link to="/admin/links/new" className="button button-primary button-inline">
            {t.new}
          </Link>
        </p>
      )}
      <NameFilter label={t.filterLabel} value={name} onChange={setName} />
      <PagedList paged={paged} label={m.admin.sections.links.title} empty={name ? t.noMatch(name) : t.none}>
        {(l) => (
          <li key={l.id} className="item">
            <div className="item-text">
              <strong>
                <Link to="/admin/links/$linkId" params={{ linkId: l.id }}>
                  {l.display_name || l.name}
                </Link>
              </strong>
              <span className="muted">{l.url}</span>
            </div>
            {!(l.show_in_launcher ?? true) && <Badge>{t.hidden}</Badge>}
          </li>
        )}
      </PagedList>
    </ConsolePage>
  );
}

export function NewLink() {
  const navigate = useNavigate();
  const [v, setValues] = useState<Values>(newValues);
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  useUnsaved(JSON.stringify(v) !== JSON.stringify(newValues()));
  const set = <K extends keyof Values>(k: K, x: Values[K]) => setValues((old) => ({ ...old, [k]: x }));

  const submit = async () => {
    const b = linkBody(v);
    if ("errors" in b) {
      setErrors({ fields: b.errors, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setSaving(true);
    try {
      const l = must(await api.POST("/links", { body: b.body }));
      setValues(newValues());
      void navigate({ to: "/admin/links/$linkId", params: { linkId: l.id } });
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, fieldOf) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ConsolePage title={t.new}>
      <BackToLinks />
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Fieldset v={v} set={set} readOnly={false} />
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

export function LinkPage({ caller, linkId }: { caller: Caller; linkId: string }) {
  const navigate = useNavigate();
  const link = useLoaded(async () => must(await api.GET("/links/{link_id}", { params: { path: { link_id: linkId } } })), [linkId]);
  if (!link.data) {
    return (
      <ConsolePage title={m.admin.sections.links.title}>
        <BackToLinks />
        {link.error ? <Alert>{link.missing ? t.missing : link.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const l = link.data;
  const canChange = writes(caller.roles).applications;
  return (
    <ConsolePage title={l.display_name || l.name}>
      <BackToLinks />
      <p className="lead">{t.pageLead}</p>
      {!canChange && <ReadOnlyNote>{t.needsManager}</ReadOnlyNote>}
      <Editor key={l.id} link={link} canChange={canChange} />
      {canChange && (
        <DeleteSection
          title={t.deleteTitle}
          help={t.deleteHelp}
          label={t.delete}
          confirmTitle={t.deleteConfirm(l.name)}
          body={t.deleteBody}
          typed={l.name}
          onDelete={async () => {
            must(await api.DELETE("/links/{link_id}", { params: { path: { link_id: l.id }, header: ifMatch(l.etag) } }));
          }}
          onDeleted={() => void navigate({ to: "/admin/links" })}
          reload={() => void link.reload()}
        />
      )}
    </ConsolePage>
  );
}

function Editor({ link, canChange }: { link: Loaded<LinkResource>; canChange: boolean }) {
  const l = link.data!;
  const editor = useEditor({
    record: l,
    valuesOf,
    bodyOf: linkBody,
    send: async (patch, etag) =>
      must(
        await api.PATCH("/links/{link_id}", {
          params: { path: { link_id: l.id }, header: ifMatch(etag) },
          body: patch,
          headers: mergePatchJSON,
        }),
      ),
    reload: link.reload,
    onSaved: (r) => link.set(r),
    fieldOf,
  });
  return (
    <section aria-labelledby="link-details">
      <h2 id="link-details">{t.details}</h2>
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={editor.errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void editor.save();
        }}
      >
        <Fieldset v={editor.values} set={editor.set} readOnly={!canChange} />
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
