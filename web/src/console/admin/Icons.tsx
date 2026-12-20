// Icons (DESIGN.md sections 5 and 11): images for launcher tiles, served by
// Katra to anyone from content-addressed URLs. The list with previews and
// uploading one (the limits stated before choosing a file); one icon's
// name and labels, and deleting it. Writes take the Applications manager,
// Administrator or Owner role.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { FileTrigger, Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { CopyValue, DeleteSection, type Icon, iconName, LabelsField, NameFilter, PagedList, ReadOnlyNote } from "./components";
import { type Loaded, must, problemOf, useActions, useEditor, useLoaded, usePaged } from "./hooks";
import { formatLabels, ifMatch, mergePatchJSON, parseLabels, problemKind, writes } from "./resource";

const t = m.admin.icons;

const acceptedTypes = ["image/png", "image/webp"];

/** An icon's size, dimensions and type, in words. */
function facts(i: Icon): string {
  return t.facts(i.width, i.height, t.size(i.size), i.content_type === "image/png" ? "PNG" : "WebP");
}

export function Icons({ caller }: { caller: Caller }) {
  const [name, setName] = useState("");
  const paged = usePaged(
    async (page_token) => must(await api.GET("/icons", { params: { query: { ...(name ? { name } : {}), ...(page_token ? { page_token } : {}) } } })),
    [name],
  );
  const canChange = writes(caller.roles).applications;
  return (
    <ConsolePage title={m.admin.sections.icons.title}>
      <p className="lead">{t.lead}</p>
      {canChange ? <Upload /> : <ReadOnlyNote>{t.needsManager}</ReadOnlyNote>}
      <h2>{t.listTitle}</h2>
      <NameFilter label={t.filterLabel} value={name} onChange={setName} />
      <PagedList paged={paged} label={t.listTitle} empty={name ? t.noMatch(name) : t.none}>
        {(i) => (
          <li key={i.id} className="item icon-item">
            <img className="icon-thumb" src={i.url} alt="" width={48} height={48} />
            <div className="item-text">
              <strong>
                <Link to="/admin/icons/$iconId" params={{ iconId: i.id }}>
                  {iconName(i)}
                </Link>
              </strong>
              <span className="muted">{facts(i)}</span>
            </div>
          </li>
        )}
      </PagedList>
    </ConsolePage>
  );
}

/** Uploading an image: the API checks it whole, and says why when it refuses. */
function Upload() {
  const navigate = useNavigate();
  const actions = useActions();
  const upload = (file: File) =>
    actions.run(
      "upload",
      async () => {
        const icon = must(
          await api.POST("/icons", {
            // The image's bytes, sent as they are with their own type.
            body: file as unknown as string,
            bodySerializer: (b) => b,
            headers: { "Content-Type": file.type },
          }),
        );
        void navigate({ to: "/admin/icons/$iconId", params: { iconId: icon.id } });
      },
      (e) => {
        switch (problemKind(problemOf(e))) {
          case "too-large":
            return t.tooLarge;
          case "unsupported-media-type":
            return t.wrongType;
          default:
            return undefined;
        }
      },
    );
  return (
    <section aria-labelledby="upload">
      <h2 id="upload">{t.upload}</h2>
      <p>{t.limits}</p>
      <Alert>{actions.error}</Alert>
      <FileTrigger
        acceptedFileTypes={acceptedTypes}
        onSelect={(files) => {
          const file = files?.[0];
          if (file) void upload(file);
        }}
      >
        <Button variant="secondary" className="button-inline" isPending={actions.busy === "upload"}>
          {t.choose}
        </Button>
      </FileTrigger>
    </section>
  );
}

export function IconPage({ caller, iconId }: { caller: Caller; iconId: string }) {
  const navigate = useNavigate();
  const icon = useLoaded(async () => must(await api.GET("/icons/{icon_id}", { params: { path: { icon_id: iconId } } })), [iconId]);
  if (!icon.data) {
    return (
      <ConsolePage title={m.admin.sections.icons.title}>
        <BackToIcons />
        {icon.error ? <Alert>{icon.missing ? t.missing : icon.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const i = icon.data;
  const canChange = writes(caller.roles).applications;
  return (
    <ConsolePage title={iconName(i)}>
      <BackToIcons />
      <div className="icon-preview">
        <img src={i.url} alt={t.previewAlt(iconName(i))} width={i.width} height={i.height} />
      </div>
      {!canChange && <ReadOnlyNote>{t.needsManager}</ReadOnlyNote>}
      {canChange && !i.name && <Alert tone="info">{t.nameIt}</Alert>}
      <dl className="facts">
        <dt>{t.details}</dt>
        <dd>{facts(i)}</dd>
        <CopyValue label={t.address} value={new URL(i.url, window.location.origin).href} />
      </dl>
      <Editor key={i.id} icon={icon} canChange={canChange} />
      {canChange && (
        <DeleteSection
          title={t.deleteTitle}
          help={t.deleteHelp}
          label={t.delete}
          confirmTitle={t.deleteConfirm(iconName(i))}
          body={t.deleteBody}
          typed={i.name}
          inUse={t.inUse}
          onDelete={async () => {
            must(await api.DELETE("/icons/{icon_id}", { params: { path: { icon_id: i.id }, header: ifMatch(i.etag) } }));
          }}
          onDeleted={() => void navigate({ to: "/admin/icons" })}
          reload={() => void icon.reload()}
        />
      )}
    </ConsolePage>
  );
}

function BackToIcons() {
  return (
    <p className="back">
      <Link to="/admin/icons">{t.back}</Link>
    </p>
  );
}

interface Values {
  name: string;
  labels: string;
}

function Editor({ icon, canChange }: { icon: Loaded<Icon>; canChange: boolean }) {
  const i = icon.data!;
  const editor = useEditor({
    record: i,
    valuesOf: (r: Icon): Values => ({ name: r.name ?? "", labels: formatLabels(r.labels) }),
    bodyOf: (v: Values) => {
      const labels = parseLabels(v.labels);
      if ("error" in labels) return { errors: { labels: labels.error } };
      return { body: { name: v.name.trim() || undefined, labels: labels.labels } };
    },
    send: async (patch, etag) =>
      must(
        await api.PATCH("/icons/{icon_id}", {
          params: { path: { icon_id: i.id }, header: ifMatch(etag) },
          body: patch,
          headers: mergePatchJSON,
        }),
      ),
    reload: icon.reload,
    onSaved: (r) => icon.set(r),
    fieldOf: (f) => (f === "name" || f === "labels" ? f : undefined),
  });
  return (
    <section aria-labelledby="icon-details">
      <h2 id="icon-details">{t.nameAndLabels}</h2>
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={editor.errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void editor.save();
        }}
      >
        <Alert>{editor.errors.form}</Alert>
        <Alert tone="success">{editor.notice}</Alert>
        <Field
          label={t.name}
          name="name"
          description={t.nameHint}
          value={editor.values.name}
          onChange={(x) => editor.set("name", x)}
          isReadOnly={!canChange}
          autoComplete="off"
        />
        <LabelsField value={editor.values.labels} onChange={(x) => editor.set("labels", x)} isDisabled={!canChange} />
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
