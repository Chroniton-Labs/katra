// Client keys, of an application or a service account (DESIGN.md sections
// 5 and 9): listed (secrets never shown again), a secret rotated (the new
// one shown once, the others kept for a while or deleted), a public key
// added for private_key_jwt, a key deleted.

import { useState } from "react";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { when } from "../account";
import type { components } from "../api.gen";
import { api } from "../client";
import { useUnsaved } from "../unsaved";
import { type SigningAlgorithm, isPostQuantum, signingAlgorithms } from "./applications";
import { Badge, Choices, ConfirmButton, LinesField, OneTimeSecret } from "./components";
import { must, problemOf, useActions, useLoaded } from "./hooks";
import { type CreatedKey, type KeepPrevious, type Key, type KeyKind, keepPrevious, publicJwk } from "./keys";
import { type FormErrors, formErrors } from "./resource";

export type KeyOwner = { type: "application"; id: string } | { type: "service_account"; id: string };

type KeyFields = components["schemas"]["KeyFields"];
type RotateSecret = components["schemas"]["RotateSecret"];

async function listKeys(o: KeyOwner): Promise<Key[]> {
  if (o.type === "application") {
    return must(await api.GET("/applications/{application_id}/keys", { params: { path: { application_id: o.id } } })).items;
  }
  return must(await api.GET("/service-accounts/{service_account_id}/keys", { params: { path: { service_account_id: o.id } } })).items;
}

async function rotateSecret(o: KeyOwner, body: RotateSecret): Promise<CreatedKey> {
  if (o.type === "application") {
    return must(await api.POST("/applications/{application_id}/keys:rotateSecret", { params: { path: { application_id: o.id } }, body }));
  }
  return must(await api.POST("/service-accounts/{service_account_id}/keys:rotateSecret", { params: { path: { service_account_id: o.id } }, body }));
}

export async function addKey(o: KeyOwner, body: KeyFields): Promise<CreatedKey> {
  if (o.type === "application") {
    return must(await api.POST("/applications/{application_id}/keys", { params: { path: { application_id: o.id } }, body }));
  }
  return must(await api.POST("/service-accounts/{service_account_id}/keys", { params: { path: { service_account_id: o.id } }, body }));
}

async function deleteKey(o: KeyOwner, keyId: string): Promise<void> {
  if (o.type === "application") {
    must(await api.DELETE("/applications/{application_id}/keys/{key_id}", { params: { path: { application_id: o.id, key_id: keyId } } }));
  } else {
    must(await api.DELETE("/service-accounts/{service_account_id}/keys/{key_id}", { params: { path: { service_account_id: o.id, key_id: keyId } } }));
  }
}

/** What to call a key in a list and its buttons. */
function keyName(k: Key): string {
  const kind = k.kind === "secret" ? m.admin.keys.kinds.secret : m.admin.keys.publicKey(k.algorithm ?? "");
  return k.description ? `${kind}: ${k.description}` : kind;
}

/**
 * The keys of owner. kinds are those it may hold: a web application's
 * follow its authentication method, a service account takes both. onSecret
 * hears of a new secret, which is shown here.
 */
export function ClientKeys({
  owner,
  kinds,
  canChange,
  lead,
  onSecret,
}: {
  owner: KeyOwner;
  kinds: readonly KeyKind[];
  canChange: boolean;
  lead: string;
  onSecret?: () => void;
}) {
  const keys = useLoaded(() => listKeys(owner), [owner.type, owner.id]);
  const actions = useActions();
  const [secret, setSecret] = useState("");
  const list = keys.data ?? [];
  const now = Date.now();
  return (
    <section aria-labelledby="keys">
      <h2 id="keys">{m.admin.keys.title}</h2>
      <p className="muted">{lead}</p>
      <Alert>{actions.error || keys.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      {keys.data && list.length === 0 && <p className="muted">{m.admin.keys.none}</p>}
      {list.length > 0 && (
        <ul className="items" aria-label={m.admin.keys.title}>
          {list.map((k) => (
            <li key={k.id} className="item">
              <div className="item-text">
                <strong>{keyName(k)}</strong>
                <span className="muted">
                  {m.admin.keys.meta(when(k.create_time, now), when(k.last_use_time, now))}
                  {k.expire_time && ` · ${m.admin.keys.expires(when(k.expire_time, now))}`}
                  {k.kid && ` · ${m.admin.keys.kid(k.kid)}`}
                </span>
                {k.kind === "public_key" &&
                  (isPostQuantum(k.algorithm) ? <Badge tone="good">{m.admin.postQuantum}</Badge> : <Badge>{m.admin.classical}</Badge>)}
              </div>
              {canChange && (
                <ConfirmButton
                  variant="quiet"
                  label={m.admin.keys.delete}
                  ariaLabel={m.admin.keys.deleteLabel(keyName(k))}
                  title={m.admin.keys.deleteTitle(keyName(k))}
                  body={<p>{k.kind === "secret" ? m.admin.keys.deleteSecretBody : m.admin.keys.deleteKeyBody}</p>}
                  confirmLabel={m.admin.keys.delete}
                  isPending={actions.busy === k.id}
                  onConfirm={() =>
                    void actions
                      .run(k.id, async () => {
                        await deleteKey(owner, k.id);
                        return m.admin.keys.deleted;
                      })
                      .then(() => keys.reload())
                  }
                />
              )}
            </li>
          ))}
        </ul>
      )}
      {secret && <OneTimeSecret secret={secret} onDone={() => setSecret("")} />}
      {canChange && kinds.includes("secret") && !secret && keys.data && (
        <NewSecret
          owner={owner}
          hasSecret={keys.data.some((k) => k.kind === "secret")}
          onCreated={(s) => {
            setSecret(s);
            onSecret?.();
            actions.clear();
            void keys.reload();
          }}
        />
      )}
      {canChange && kinds.includes("public_key") && (
        <AddPublicKey
          owner={owner}
          onAdded={() => {
            actions.clear();
            void keys.reload();
          }}
        />
      )}
    </section>
  );
}

const keepOrder: KeepPrevious[] = ["now", "hour", "day", "week", "month"];

/**
 * A new secret. With none listed it is only added; with one listed it is a
 * rotation, and the person chooses how long the others keep working.
 */
function NewSecret({ owner, hasSecret, onCreated }: { owner: KeyOwner; hasSecret: boolean; onCreated: (secret: string) => void }) {
  const [keep, setKeep] = useState<KeepPrevious>("now");
  const [description, setDescription] = useState("");
  useUnsaved(!!description);
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setErrors({ fields: {}, form: "" });
    setBusy(true);
    try {
      const desc = description.trim() ? { description: description.trim() } : {};
      const k = hasSecret ? await rotateSecret(owner, { keep_previous_for: keepPrevious[keep], ...desc }) : await addKey(owner, { kind: "secret", ...desc });
      setDescription("");
      setKeep("now");
      onCreated(k.secret ?? "");
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, (f) => (f === "keep_previous_for" || f === "description" ? f : undefined)) : { fields: {}, form: m.api.unreachable });
    } finally {
      setBusy(false);
    }
  };
  return (
    <Form
      className="stack admin-form key-form"
      validationBehavior="aria"
      validationErrors={errors.fields}
      aria-label={hasSecret ? m.admin.keys.rotate : m.admin.keys.createSecret}
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h3>{hasSecret ? m.admin.keys.rotate : m.admin.keys.createSecret}</h3>
      <Alert>{errors.form}</Alert>
      {hasSecret && (
        <Choices<KeepPrevious>
          label={m.admin.keys.keepLabel}
          name="keep_previous_for"
          description={m.admin.keys.keepHelp}
          value={keep}
          onChange={setKeep}
          choices={keepOrder.map((k) => ({ value: k, label: m.admin.keys.keep[k] }))}
        />
      )}
      <Field label={m.admin.keys.description} name="description" description={m.admin.keys.descriptionHint} value={description} onChange={setDescription} />
      <div className="row">
        <Button type="submit" className="button-inline" isPending={busy}>
          {hasSecret ? m.admin.keys.rotateButton : m.admin.keys.createSecretButton}
        </Button>
      </div>
    </Form>
  );
}

/** Adding a public key, pasted as a JWK, for private_key_jwt. */
function AddPublicKey({ owner, onAdded }: { owner: KeyOwner; onAdded: () => void }) {
  const [alg, setAlg] = useState<SigningAlgorithm>("ML-DSA-65");
  const [text, setText] = useState("");
  const [description, setDescription] = useState("");
  useUnsaved(!!(text || description));
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setNotice("");
    const parsed = publicJwk(text, alg);
    if ("error" in parsed) {
      setErrors({ fields: { jwk: parsed.error }, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setBusy(true);
    try {
      await addKey(owner, { kind: "public_key", jwk: parsed.jwk, ...(description.trim() ? { description: description.trim() } : {}) });
      setText("");
      setDescription("");
      setNotice(m.admin.keys.added);
      onAdded();
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, (f) => (f === "jwk" || f === "description" ? f : undefined)) : { fields: {}, form: m.api.unreachable });
    } finally {
      setBusy(false);
    }
  };
  return (
    <Form
      className="stack admin-form key-form"
      validationBehavior="aria"
      validationErrors={errors.fields}
      aria-label={m.admin.keys.addKey}
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h3>{m.admin.keys.addKey}</h3>
      <Alert>{errors.form}</Alert>
      <Alert tone="success">{notice}</Alert>
      <Choices<SigningAlgorithm>
        label={m.admin.keys.algorithm}
        name="alg"
        value={alg}
        onChange={setAlg}
        choices={signingAlgorithms.map((a) => ({ value: a, label: m.admin.algorithms[a].label, description: m.admin.algorithms[a].keyDescription }))}
      />
      <LinesField label={m.admin.keys.jwk} name="jwk" description={m.admin.keys.jwkHint} value={text} onChange={setText} isRequired />
      <Field label={m.admin.keys.description} name="description" description={m.admin.keys.descriptionHint} value={description} onChange={setDescription} />
      <div className="row">
        <Button type="submit" className="button-inline" isPending={busy}>
          {m.admin.keys.addKeyButton}
        </Button>
      </div>
    </Form>
  );
}
