// Access policies (DESIGN.md section 5): the list, searched by name;
// a new policy; one policy's fields, its ordered rules, the applications
// that use it, and deleting it. The console's own policy is built in, shown
// read-only. Writes take the Applications manager, Administrator or Owner
// role.

import { useRef, useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage, Trail } from "../Shell";
import { useLeave, useUnsaved } from "../unsaved";
import { Badge, Checkbox, Choices, DeleteSection, FormOutcome, LabelsField, LinesField, ReadOnlyNote, SearchBox, SubjectList } from "./components";
import { copyId, PagedTable } from "./DataTable";
import { all, type Loaded, must, problemOf, useEditor, useLoaded, usePaged } from "./hooks";
import {
  type AccessPolicy,
  type Assurance,
  moveRule,
  newPolicyValues,
  newRule,
  policyBody,
  policyField,
  type PolicyValues,
  policyValuesOf,
  ruleField,
  type RuleEffect,
  type RuleValues,
} from "./policies";
import { type FormErrors, formErrors, ifMatch, isBuiltIn, mergePatchJSON, writes, problemKind } from "./resource";

const t = m.admin.policies;

type SetValue = <K extends keyof PolicyValues>(k: K, x: PolicyValues[K]) => void;

function BackToPolicies({ page }: { page: string }) {
  return <Trail to="/admin/policies" section={m.admin.sections.policies.title} page={page} />;
}

export function Policies({ caller }: { caller: Caller }) {
  const navigate = useNavigate();
  const tt = m.admin.table;
  const [q, setQ] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/access-policies", { params: { query: { summary: true, ...(q ? { q } : {}), ...(page_token ? { page_token } : {}) } } })),
    [q],
  );
  return (
    <ConsolePage title={m.admin.sections.policies.title}>
      <p className="lead">{t.lead}</p>
      {writes(caller.roles).applications && (
        <p>
          <Link to="/admin/policies/new" className="button button-primary button-inline">
            {t.new}
          </Link>
        </p>
      )}
      <SearchBox label={t.filterLabel} onSearch={setQ} />
      <PagedTable
        paged={paged}
        label={m.admin.sections.policies.title}
        empty={q ? t.noMatch(q) : t.none}
        nameOf={(p) => p.name}
        columns={[
          {
            id: "name",
            title: tt.name,
            sort: (p) => p.name,
            cell: (p) => (
              <>
                <Link to="/admin/policies/$policyId" params={{ policyId: p.id }}>
                  {p.name}
                </Link>{" "}
                {isBuiltIn(p) && <Badge>{m.admin.builtIn}</Badge>} {p.require_post_quantum && <Badge tone="good">{t.pqOnly}</Badge>}
                {p.description && <div className="muted">{p.description}</div>}
              </>
            ),
          },
          { id: "apps", title: tt.applications, sort: (p) => p.summary?.applications ?? 0, cell: (p) => p.summary?.applications ?? "" },
          { id: "rules", title: t.rules, sort: (p) => p.rules?.length ?? 0, cell: (p) => p.rules?.length ?? 0 },
        ]}
        actions={(p) => [
          { id: "open", label: tt.open, run: () => void navigate({ to: "/admin/policies/$policyId", params: { policyId: p.id } }) },
          copyId(),
          ...(writes(caller.roles).applications && !isBuiltIn(p)
            ? [
                {
                  id: "delete",
                  label: tt.delete,
                  confirm: () => ({ title: t.deleteConfirm(p.name), body: t.deleteBody, label: t.delete, typed: true }),
                  explain: (e: unknown) => (problemKind(problemOf(e)) === "in-use" ? t.inUse : undefined),
                  run: async () => {
                    must(await api.DELETE("/access-policies/{access_policy_id}", { params: { path: { access_policy_id: p.id }, header: ifMatch(p.etag) } }));
                    paged.reload();
                  },
                },
              ]
            : []),
        ]}
      />
    </ConsolePage>
  );
}

type AssuranceChoice = Assurance | "any";
const assuranceOrder: AssuranceChoice[] = ["any", "mfa", "passkey", "hardware"];

/** One rule: its effect, whom it matches, and what an allow rule requires. */
function RuleEditor({
  rule,
  index,
  count,
  readOnly,
  error,
  onChange,
  onMove,
  onRemove,
}: {
  rule: RuleValues;
  index: number;
  count: number;
  readOnly: boolean;
  error?: string;
  onChange: (r: RuleValues) => void;
  onMove: (delta: number) => void;
  onRemove: () => void;
}) {
  const n = index + 1;
  const update = (patch: Partial<RuleValues>) => onChange({ ...rule, ...patch });
  return (
    <fieldset className="rule">
      <legend>{t.rule(n)}</legend>
      <div className="stack">
        <Choices<RuleEffect>
          label={t.effect}
          name={`rule-${rule.key}-effect`}
          value={rule.effect}
          onChange={(x) => update({ effect: x })}
          choices={(["allow", "deny"] as const).map((e) => ({ value: e, label: t.effects[e].label, description: t.effects[e].description, isDisabled: readOnly }))}
        />
        <Checkbox isSelected={rule.everyone} onChange={(x) => update({ everyone: x })} isDisabled={readOnly}>
          {t.everyone}
        </Checkbox>
        {!rule.everyone && (
          <SubjectList
            title={t.subjects}
            label={t.addSubject}
            description={t.addSubjectHint}
            types={["group", "service_account"]}
            value={[...rule.groups.map((id) => ({ type: "group" as const, id })), ...rule.service_accounts.map((id) => ({ type: "service_account" as const, id }))]}
            onChange={(x) =>
              update({ groups: x.filter((s) => s.type === "group").map((s) => s.id), service_accounts: x.filter((s) => s.type === "service_account").map((s) => s.id) })
            }
            isReadOnly={readOnly}
          />
        )}
        {rule.effect === "allow" ? (
          <>
            <Choices<AssuranceChoice>
              label={t.assurance}
              name={`rule-${rule.key}-assurance`}
              value={rule.assurance || "any"}
              onChange={(x) => update({ assurance: x === "any" ? "" : x })}
              choices={assuranceOrder.map((a) => ({
                value: a,
                label: t.assurances[a].label,
                description: t.assurances[a].description,
                // Hardware assurance is unreachable until attestation is verified (DESIGN.md section 6): offered only to keep a rule that has it.
                isDisabled: readOnly || (a === "hardware" && rule.assurance !== "hardware"),
              }))}
            />
            <Field
              label={t.maxAge}
              description={t.maxAgeHint}
              value={rule.max_age_minutes}
              onChange={(x) => update({ max_age_minutes: x })}
              isReadOnly={readOnly}
              inputMode="numeric"
            />
          </>
        ) : (
          <p className="muted">{t.denyNote}</p>
        )}
        {error && <p className="field-error">{error}</p>}
        {!readOnly && (
          <div className="row">
            <Button variant="secondary" className="button-inline" aria-label={t.moveUpLabel(n)} isDisabled={index === 0} onPress={() => onMove(-1)}>
              {t.moveUp}
            </Button>
            <Button variant="secondary" className="button-inline" aria-label={t.moveDownLabel(n)} isDisabled={index === count - 1} onPress={() => onMove(1)}>
              {t.moveDown}
            </Button>
            <Button variant="quiet" className="button-inline" aria-label={t.removeRuleLabel(n)} onPress={onRemove}>
              {t.removeRule}
            </Button>
          </div>
        )}
      </div>
    </fieldset>
  );
}

/** The rules, in order, moved up and down; a polite announcement says where one went. */
function RulesEditor({ rules, onChange, readOnly, errors }: { rules: RuleValues[]; onChange: (r: RuleValues[]) => void; readOnly: boolean; errors: Record<string, string> }) {
  const added = useRef(0);
  const [announce, setAnnounce] = useState("");
  return (
    <fieldset className="group">
      <legend>{t.rules}</legend>
      <div className="stack">
        <p className="muted">{t.rulesHelp}</p>
        {rules.length === 0 && <p className="muted">{t.noRules}</p>}
        {rules.length > 0 && (
          <ol className="rules" aria-label={t.rules}>
            {rules.map((r, i) => (
              <li key={r.key}>
                <RuleEditor
                  rule={r}
                  index={i}
                  count={rules.length}
                  readOnly={readOnly}
                  error={errors[ruleField(i)]}
                  onChange={(x) => onChange(rules.map((o, j) => (j === i ? x : o)))}
                  onMove={(d) => {
                    onChange(moveRule(rules, i, d));
                    setAnnounce(t.moved(i + 1, i + 1 + d));
                  }}
                  onRemove={() => {
                    onChange(rules.filter((_, j) => j !== i));
                    setAnnounce(t.removed(i + 1));
                  }}
                />
              </li>
            ))}
          </ol>
        )}
        <p className="sr-only" role="status">
          {announce}
        </p>
        {!readOnly && (
          <div className="row">
            <Button
              variant="secondary"
              className="button-inline"
              onPress={() => {
                added.current += 1;
                onChange([...rules, newRule(`n${added.current}`)]);
                setAnnounce(t.added(rules.length + 1));
              }}
            >
              {t.addRule}
            </Button>
          </div>
        )}
      </div>
    </fieldset>
  );
}

function PolicyFieldset({ v, set, readOnly, errors }: { v: PolicyValues; set: SetValue; readOnly: boolean; errors: Record<string, string> }) {
  return (
    <>
      <Field label={t.name} name="name" description={m.admin.nameHint} value={v.name} onChange={(x) => set("name", x)} isReadOnly={readOnly} isRequired autoComplete="off" />
      <Field label={t.description} name="description" value={v.description} onChange={(x) => set("description", x)} isReadOnly={readOnly} autoComplete="off" />
      <div className="field">
        <Checkbox name="require_post_quantum" isSelected={v.require_post_quantum} onChange={(x) => set("require_post_quantum", x)} isDisabled={readOnly}>
          {t.requirePq}
        </Checkbox>
        <p className="muted">{t.requirePqHelp}</p>
      </div>
      <RulesEditor rules={v.rules} onChange={(x) => set("rules", x)} readOnly={readOnly} errors={errors} />
      <LinesField
        label={t.hardware}
        name="hardware_aaguids"
        description={t.hardwareHint}
        value={v.hardware_aaguids}
        onChange={(x) => set("hardware_aaguids", x)}
        isReadOnly={readOnly}
      />
      <LabelsField value={v.labels} onChange={(x) => set("labels", x)} isDisabled={readOnly} />
    </>
  );
}

export function NewPolicy() {
  const navigate = useNavigate();
  const leave = useLeave();
  const [v, setValues] = useState<PolicyValues>(newPolicyValues);
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  useUnsaved(JSON.stringify(v) !== JSON.stringify(newPolicyValues()));
  const set: SetValue = (k, x) => setValues((old) => ({ ...old, [k]: x }));

  const submit = async () => {
    const b = policyBody(v);
    if ("errors" in b) {
      setErrors({ fields: b.errors, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setSaving(true);
    try {
      const p = must(await api.POST("/access-policies", { body: b.body }));
      setValues(newPolicyValues());
      leave(() => void navigate({ to: "/admin/policies/$policyId", params: { policyId: p.id } }));
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, policyField) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ConsolePage title={t.new}>
      <BackToPolicies page={t.new} />
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <PolicyFieldset v={v} set={set} readOnly={false} errors={errors.fields} />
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

export function PolicyPage({ caller, policyId }: { caller: Caller; policyId: string }) {
  const navigate = useNavigate();
  const leave = useLeave();
  const policy = useLoaded(
    async () => must(await api.GET("/access-policies/{access_policy_id}", { params: { path: { access_policy_id: policyId } } })),
    [policyId],
  );
  if (!policy.data) {
    return (
      <ConsolePage title={m.admin.sections.policies.title}>
        <BackToPolicies page={m.admin.sections.policies.title} />
        {policy.error ? <Alert>{policy.missing ? t.missing : policy.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const p = policy.data;
  const builtIn = isBuiltIn(p);
  const w = writes(caller.roles);
  const canChange = w.applications && !builtIn;
  return (
    <ConsolePage title={p.name}>
      <BackToPolicies page={p.name} />
      {p.description && <p className="lead">{p.description}</p>}
      {builtIn ? <ReadOnlyNote>{t.builtInNote}</ReadOnlyNote> : !w.applications && <ReadOnlyNote>{t.needsManager}</ReadOnlyNote>}
      <PolicyEditor key={p.id} policy={policy} canChange={canChange} />
      <UsedBy policyId={p.id} />
      {canChange && (
        <DeleteSection
          title={t.deleteTitle}
          help={t.deleteHelp}
          label={t.delete}
          confirmTitle={t.deleteConfirm(p.name)}
          body={t.deleteBody}
          typed={p.name}
          inUse={t.inUse}
          onDelete={async () => {
            must(await api.DELETE("/access-policies/{access_policy_id}", { params: { path: { access_policy_id: p.id }, header: ifMatch(p.etag) } }));
          }}
          onDeleted={() => {
        leave(() => void navigate({ to: "/admin/policies" }));
      }}
          reload={() => void policy.reload()}
        />
      )}
    </ConsolePage>
  );
}

function PolicyEditor({ policy, canChange }: { policy: Loaded<AccessPolicy>; canChange: boolean }) {
  const p = policy.data!;
  const editor = useEditor({
    record: p,
    valuesOf: policyValuesOf,
    bodyOf: policyBody,
    send: async (patch, etag) =>
      must(
        await api.PATCH("/access-policies/{access_policy_id}", {
          params: { path: { access_policy_id: p.id }, header: ifMatch(etag) },
          body: patch,
          headers: mergePatchJSON,
        }),
      ),
    reload: policy.reload,
    onSaved: (r) => policy.set(r),
    fieldOf: policyField,
  });
  return (
    <section aria-labelledby="policy-details">
      <h2 id="policy-details">{t.details}</h2>
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={editor.errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void editor.save();
        }}
      >
        <PolicyFieldset v={editor.values} set={editor.set} readOnly={!canChange} errors={editor.errors.fields} />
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

/** The applications that use the policy: they keep it from being deleted. */
function UsedBy({ policyId }: { policyId: string }) {
  const apps = useLoaded(
    async () =>
      (
        await all(async (page_token) =>
          must(await api.GET("/applications", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } })),
        )
      ).filter((a) => a.access_policy_id === policyId),
    [policyId],
  );
  return (
    <section aria-labelledby="used-by">
      <h2 id="used-by">{t.usedBy}</h2>
      <Alert>{apps.error}</Alert>
      {apps.data?.length === 0 && <p className="muted">{t.usedByNone}</p>}
      {apps.data && apps.data.length > 0 && (
        <ul className="items" aria-labelledby="used-by">
          {apps.data.map((a) => (
            <li key={a.id} className="item">
              <div className="item-text">
                <strong>
                  <Link to="/admin/applications/$applicationId" params={{ applicationId: a.id }}>
                    {a.display_name || a.name}
                  </Link>
                </strong>
                <span className="muted">{a.name}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
