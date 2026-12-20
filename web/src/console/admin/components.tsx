// The Admin section's shared pieces: paged lists, the exact-name filter,
// confirmations (typed for what cannot be undone), one-time links and
// secrets, values to copy, labels, choices and selects, the picker and names
// for people, groups and service accounts, lists of them, and the icon picker.

import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import {
  Button as AriaButton,
  Checkbox as AriaCheckbox,
  ComboBox,
  Dialog,
  DialogTrigger,
  FieldError,
  Heading,
  Input,
  Label,
  ListBox,
  ListBoxItem,
  Modal,
  ModalOverlay,
  Popover,
  Radio,
  RadioGroup,
  Select,
  SelectValue,
  Text,
  TextArea,
  TextField,
} from "react-aria-components";
import { Link } from "@tanstack/react-router";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import type { components } from "../api.gen";
import { api } from "../client";
import { all, errorMessage, must, type Paged, problemOf, useActions, useLoaded, useUnsaved } from "./hooks";
import { type FormErrors, isStale, problemKind, type Subject, type SubjectType } from "./resource";
import { describeSubject, type SubjectInfo, SubjectSearch } from "./subjects";

/** A paged list: its items, "Load more" while the API says more may follow. */
export function PagedList<T>({
  paged,
  label,
  empty,
  children,
}: {
  paged: Paged<T>;
  label: string;
  empty: string;
  children: (item: T) => ReactNode;
}) {
  if (paged.status === "loading") return <p role="status">{m.console.loading}</p>;
  if (paged.status === "failed") {
    return (
      <Alert>
        {paged.error}
        <div className="row">
          <Button variant="secondary" className="button-inline" onPress={paged.reload}>
            {m.admin.retry}
          </Button>
        </div>
      </Alert>
    );
  }
  return (
    <>
      {paged.items.length === 0 ? (
        <p className="muted">{empty}</p>
      ) : (
        <ul className="items" aria-label={label}>
          {paged.items.map(children)}
        </ul>
      )}
      {paged.error && <Alert>{paged.error}</Alert>}
      {paged.more && (
        <Button variant="secondary" className="button-inline" isPending={paged.loadingMore} onPress={paged.loadMore}>
          {m.admin.loadMore}
        </Button>
      )}
    </>
  );
}

/** The exact-name filter a list offers: applied on submit, cleared with Show all. */
export function NameFilter({ label, value, onChange }: { label: string; value: string; onChange: (name: string) => void }) {
  const [text, setText] = useState(value);
  return (
    <form
      role="search"
      className="admin-filter"
      onSubmit={(e) => {
        e.preventDefault();
        onChange(text.trim());
      }}
    >
      <Field label={label} description={m.admin.filterHint} value={text} onChange={setText} type="search" />
      <div className="row">
        <Button type="submit" variant="secondary" className="button-inline">
          {m.admin.filter}
        </Button>
        {value && (
          <Button
            variant="quiet"
            className="button-inline"
            onPress={() => {
              setText("");
              onChange("");
            }}
          >
            {m.admin.showAll}
          </Button>
        )}
      </div>
    </form>
  );
}

/**
 * A button that asks first, in a modal dialog. With typed, the person types
 * it (a username, a group's name) to confirm something that cannot be undone.
 */
export function ConfirmButton({
  label,
  ariaLabel,
  title,
  body,
  confirmLabel,
  typed,
  variant = "secondary",
  isPending,
  onConfirm,
}: {
  label: string;
  ariaLabel?: string;
  title: string;
  body: ReactNode;
  confirmLabel: string;
  typed?: string;
  variant?: "primary" | "secondary" | "quiet";
  isPending?: boolean;
  onConfirm: () => void;
}) {
  const [text, setText] = useState("");
  return (
    <DialogTrigger onOpenChange={(open) => open || setText("")}>
      <Button variant={variant} className="button-inline" aria-label={ariaLabel} isPending={isPending}>
        {label}
      </Button>
      <ModalOverlay className="modal-overlay" isDismissable>
        <Modal className="modal">
          <Dialog role="alertdialog" className="dialog">
            {({ close }) => (
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (typed !== undefined && text !== typed) return;
                  close();
                  onConfirm();
                }}
              >
                <Heading slot="title">{title}</Heading>
                <div>{body}</div>
                {typed !== undefined && <Field label={m.admin.typeToConfirm(typed)} value={text} onChange={setText} autoFocus />}
                <div className="row">
                  <Button type="submit" className="button-inline" isDisabled={typed !== undefined && text !== typed} autoFocus={typed === undefined}>
                    {confirmLabel}
                  </Button>
                  <Button variant="secondary" className="button-inline" onPress={close}>
                    {m.admin.cancel}
                  </Button>
                </div>
              </form>
            )}
          </Dialog>
        </Modal>
      </ModalOverlay>
    </DialogTrigger>
  );
}

/**
 * Deleting a resource, after typing its name (typed) when it has one. A
 * 412 reads it again; inUse says what still refers to it, for the API's
 * in-use refusal.
 */
export function DeleteSection({
  title,
  help,
  label,
  confirmTitle,
  body,
  typed,
  inUse,
  onDelete,
  onDeleted,
  reload,
}: {
  title: string;
  help: string;
  label: string;
  confirmTitle: string;
  body: string;
  typed?: string;
  inUse?: string;
  onDelete: () => Promise<void>;
  onDeleted: () => void;
  reload: () => void;
}) {
  const id = useId();
  const actions = useActions();
  return (
    <section aria-labelledby={id} className="danger">
      <h2 id={id}>{title}</h2>
      <Alert>{actions.error}</Alert>
      <p className="muted">{help}</p>
      <ConfirmButton
        label={label}
        title={confirmTitle}
        body={<p>{body}</p>}
        confirmLabel={label}
        typed={typed}
        isPending={actions.busy === "delete"}
        onConfirm={() =>
          void actions
            .run("delete", onDelete, (e) => {
              const p = problemOf(e);
              if (isStale(p)) {
                reload();
                return m.admin.changedReloaded;
              }
              return problemKind(p) === "in-use" ? inUse : undefined;
            })
            .then((ok) => ok && onDeleted())
        }
      />
    </section>
  );
}

/**
 * How a long form's save went, beside its button: the refusal, a pointer
 * to the fields above that say what is wrong, or the notice.
 */
export function FormOutcome({ errors, notice }: { errors: FormErrors; notice?: string }) {
  const fields = Object.keys(errors.fields).length > 0;
  return (
    <>
      <Alert>{[errors.form, fields ? m.admin.checkFields : ""].filter(Boolean).join(" ")}</Alert>
      <Alert tone="success">{notice}</Alert>
    </>
  );
}

/** An invitation's link, shown once, with copy. */
export function OneTimeLink({ url, onDone, children }: { url: string; onDone?: () => void; children?: ReactNode }) {
  const id = useId();
  useUnsaved(true);
  const [copied, setCopied] = useState(false);
  return (
    <section className="one-time" aria-labelledby={`${id}-h`}>
      <h2 id={`${id}-h`}>{m.admin.link.title}</h2>
      {children}
      <p className="alert alert-info">{m.admin.link.shownOnce}</p>
      <p className="secret" aria-label={m.admin.link.label}>
        {url}
      </p>
      <div className="row">
        <Button
          variant="secondary"
          className="button-inline"
          onPress={async () => {
            await navigator.clipboard.writeText(url);
            setCopied(true);
          }}
        >
          {copied ? m.admin.link.copied : m.admin.link.copy}
        </Button>
        {onDone && (
          <Button variant="quiet" className="button-inline" onPress={onDone}>
            {m.admin.link.done}
          </Button>
        )}
      </div>
    </section>
  );
}

/** A secret, shown once, with copy. */
export function OneTimeSecret({ secret, onDone }: { secret: string; onDone: () => void }) {
  const id = useId();
  useUnsaved(true);
  const [copied, setCopied] = useState(false);
  return (
    <section className="one-time" aria-labelledby={`${id}-h`}>
      <h3 id={`${id}-h`}>{m.admin.secret.title}</h3>
      <p className="alert alert-info">{m.admin.secret.shownOnce}</p>
      <p className="secret" aria-label={m.admin.secret.label}>
        {secret}
      </p>
      <div className="row">
        <Button
          variant="secondary"
          className="button-inline"
          onPress={async () => {
            await navigator.clipboard.writeText(secret);
            setCopied(true);
          }}
        >
          {copied ? m.admin.copied : m.admin.secret.copy}
        </Button>
        <Button variant="quiet" className="button-inline" onPress={onDone}>
          {m.admin.secret.done}
        </Button>
      </div>
    </section>
  );
}

/** A value to configure elsewhere, with copy; inside a <dl className="facts">. */
export function CopyValue({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="contents">
      <dt>{label}</dt>
      <dd className="copy-value">
        <code>{value}</code>
        <Button
          variant="quiet"
          className="button-inline"
          aria-label={m.admin.copyLabel(label)}
          onPress={async () => {
            await navigator.clipboard.writeText(value);
            setCopied(true);
          }}
        >
          {copied ? m.admin.copied : m.admin.copy}
        </Button>
      </dd>
    </div>
  );
}

/** Lines of text, one item a line (redirect URIs, AAGUIDs). */
export function LinesField({
  label,
  name,
  description,
  value,
  onChange,
  isReadOnly,
  isRequired,
}: {
  label: string;
  name: string;
  description?: string;
  value: string;
  onChange: (v: string) => void;
  isReadOnly?: boolean;
  isRequired?: boolean;
}) {
  return (
    <TextField name={name} value={value} onChange={onChange} isReadOnly={isReadOnly} isRequired={isRequired} className="field">
      <Label>{label}</Label>
      <TextArea rows={3} spellCheck={false} autoCapitalize="none" autoCorrect="off" />
      {description && <Text slot="description">{description}</Text>}
      <FieldError />
    </TextField>
  );
}

/** Labels, one key=value a line. */
export function LabelsField({ value, onChange, isDisabled }: { value: string; onChange: (v: string) => void; isDisabled?: boolean }) {
  return (
    <TextField name="labels" value={value} onChange={onChange} isDisabled={isDisabled} className="field">
      <Label>{m.admin.labels.label}</Label>
      <TextArea rows={3} spellCheck={false} autoCapitalize="none" autoCorrect="off" />
      <Text slot="description">{m.admin.labels.hint}</Text>
      <FieldError />
    </TextField>
  );
}

export function Checkbox({
  name,
  isSelected,
  onChange,
  isDisabled,
  children,
}: {
  name?: string;
  isSelected: boolean;
  onChange: (v: boolean) => void;
  isDisabled?: boolean;
  children: ReactNode;
}) {
  return (
    <AriaCheckbox name={name} isSelected={isSelected} onChange={onChange} isDisabled={isDisabled} className="checkbox">
      <span className="box" aria-hidden="true" />
      {children}
    </AriaCheckbox>
  );
}

export interface Choice<T extends string> {
  value: T;
  label: string;
  description?: string;
  isDisabled?: boolean;
}

/** One of a few choices, as radio buttons. */
export function Choices<T extends string>({
  label,
  name,
  value,
  onChange,
  choices,
  description,
}: {
  label: string;
  name?: string;
  /** null while none is chosen. */
  value: T | null;
  onChange: (v: T) => void;
  choices: Choice<T>[];
  description?: string;
}) {
  return (
    <RadioGroup name={name} value={value} onChange={(v) => onChange(v as T)} className="field choices">
      <Label>{label}</Label>
      {description && <Text slot="description">{description}</Text>}
      {choices.map((c) => (
        <Radio key={c.value} value={c.value} isDisabled={c.isDisabled} className="radio">
          <span className="dot" aria-hidden="true" />
          <span className="radio-text">
            {c.label}
            {c.description && <span className="muted">{c.description}</span>}
          </span>
        </Radio>
      ))}
      <FieldError />
    </RadioGroup>
  );
}

export interface Option {
  value: string;
  label: string;
}

// React Aria needs a key for every option; "" stands for none.
const noneKey = "-";

/** One of a list too long for radio buttons, as a select. */
export function SelectField({
  label,
  name,
  value,
  onChange,
  options,
  description,
  isDisabled,
}: {
  label: string;
  name?: string;
  value: string;
  onChange: (v: string) => void;
  options: Option[];
  description?: string;
  isDisabled?: boolean;
}) {
  const items = options.map((o) => ({ id: o.value || noneKey, label: o.label }));
  return (
    <Select
      name={name}
      value={value || noneKey}
      onChange={(k) => onChange(k === null || k === noneKey ? "" : String(k))}
      isDisabled={isDisabled}
      className="field select"
    >
      <Label>{label}</Label>
      <AriaButton className="select-button">
        <SelectValue />
        <span aria-hidden="true">▾</span>
      </AriaButton>
      {description && <Text slot="description">{description}</Text>}
      <FieldError />
      <Popover className="picker-popover" placement="bottom start">
        <ListBox className="picker-list" items={items}>
          {(o) => (
            <ListBoxItem id={o.id} textValue={o.label} className="picker-item">
              {o.label}
            </ListBoxItem>
          )}
        </ListBox>
      </Popover>
    </Select>
  );
}

/** What kind of subject this is, in words. */
export function kindLabel(type: SubjectType): string {
  return m.admin.subjects.kinds[type];
}

/**
 * Finds a person, group or service account by name (types says which) and
 * hands it to onPick. The first 200 of each kind are searched as the
 * person types; beyond them, an exact name is looked up.
 */
export function SubjectPicker({
  label,
  types,
  onPick,
  exclude = [],
  name,
  description,
  isDisabled,
}: {
  label: string;
  types: readonly SubjectType[];
  onPick: (s: SubjectInfo) => void;
  exclude?: readonly Subject[];
  name?: string;
  description?: string;
  isDisabled?: boolean;
}) {
  const search = useRef<SubjectSearch | null>(null);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SubjectInfo[]>([]);
  const [error, setError] = useState("");
  // A pick starts the picker afresh, keeping focus in it: clearing a combo
  // box's input while it has focus would open its list again.
  const [picks, setPicks] = useState(0);
  const typesKey = types.join(",");

  useEffect(() => {
    search.current = null;
  }, [typesKey]);

  useEffect(() => {
    let live = true;
    const t = window.setTimeout(
      () => {
        search.current ??= new SubjectSearch(types);
        search.current.search(query).then(
          (found) => {
            if (!live) return;
            setResults(found.filter((f) => !exclude.some((x) => x.type === f.type && x.id === f.id)).slice(0, 50));
            setError("");
          },
          (e: unknown) => live && setError(errorMessage(e)),
        );
      },
      query ? 200 : 0,
    );
    return () => {
      live = false;
      window.clearTimeout(t);
    };
    // types and exclude are compared by value, as keys.
  }, [query, typesKey, exclude.map((x) => `${x.type}:${x.id}`).join(",")]);

  return (
    <ComboBox
      key={picks}
      name={name}
      className="field picker"
      items={results}
      inputValue={query}
      onInputChange={setQuery}
      selectedKey={null}
      onSelectionChange={(key) => {
        const picked = results.find((r) => `${r.type}:${r.id}` === key);
        if (picked) {
          onPick(picked);
          setQuery("");
          setPicks((n) => n + 1);
        }
      }}
      allowsEmptyCollection
      isDisabled={isDisabled}
    >
      <Label>{label}</Label>
      <div className="picker-input">
        <Input placeholder={m.admin.subjects.searchPlaceholder} spellCheck={false} autoCapitalize="none" autoCorrect="off" autoFocus={picks > 0} />
        <AriaButton className="picker-toggle">
          <span aria-hidden="true">▾</span>
        </AriaButton>
      </div>
      {(description || error) && <Text slot="description">{error || description}</Text>}
      <FieldError />
      <Popover className="picker-popover" placement="bottom start">
        <ListBox<SubjectInfo>
          className="picker-list"
          renderEmptyState={() => <p className="picker-empty">{query ? m.admin.subjects.noMatch(query) : m.admin.subjects.none}</p>}
        >
          {(r) => (
            <ListBoxItem id={`${r.type}:${r.id}`} textValue={r.name} className="picker-item">
              <strong>{r.name}</strong>
              <span className="muted">
                {kindLabel(r.type)}
                {r.detail && ` · ${r.detail}`}
              </span>
            </ListBoxItem>
          )}
        </ListBox>
      </Popover>
    </ComboBox>
  );
}

/** Where the console shows a subject. */
function SubjectLink({ s, children }: { s: Subject; children: ReactNode }) {
  if (s.type === "user") {
    return (
      <Link to="/admin/people/$userId" params={{ userId: s.id }}>
        {children}
      </Link>
    );
  }
  if (s.type === "group") {
    return (
      <Link to="/admin/groups/$groupId" params={{ groupId: s.id }}>
        {children}
      </Link>
    );
  }
  return (
    <Link to="/admin/service-accounts/$serviceAccountId" params={{ serviceAccountId: s.id }}>
      {children}
    </Link>
  );
}

/**
 * Groups or service accounts (types says which) a form names: listed with
 * Remove, and a picker to add more. Read-only, just the list.
 */
export function SubjectList({
  title,
  label,
  description,
  types,
  value,
  onChange,
  isReadOnly,
  error,
}: {
  /** What the list is, also its accessible name. */
  title: string;
  /** The picker's label. */
  label: string;
  description?: string;
  types: readonly SubjectType[];
  value: readonly Subject[];
  onChange: (v: Subject[]) => void;
  isReadOnly?: boolean;
  error?: string;
}) {
  const id = useId();
  return (
    <div className="subject-list">
      <p id={id} className="list-label">
        {title}
      </p>
      {value.length === 0 ? (
        <p className="muted">{m.admin.subjects.noneChosen}</p>
      ) : (
        <ul className="items" aria-labelledby={id}>
          {value.map((s) => (
            <SubjectListRow
              key={`${s.type}:${s.id}`}
              subject={s}
              isReadOnly={isReadOnly}
              onRemove={() => onChange(value.filter((x) => !(x.type === s.type && x.id === s.id)))}
            />
          ))}
        </ul>
      )}
      {!isReadOnly && (
        <SubjectPicker
          label={label}
          description={description}
          types={types}
          exclude={value}
          onPick={(s) => onChange([...value, { type: s.type, id: s.id }])}
        />
      )}
      {error && <p className="field-error">{error}</p>}
    </div>
  );
}

function SubjectListRow({ subject, isReadOnly, onRemove }: { subject: Subject; isReadOnly?: boolean; onRemove: () => void }) {
  const info = useSubjectInfo(subject);
  return (
    <li className="item">
      <div className="item-text">
        <SubjectName subject={subject} info={info} />
      </div>
      {!isReadOnly && (
        <Button variant="quiet" className="button-inline" aria-label={m.admin.subjects.removeLabel(info?.name ?? "")} onPress={onRemove}>
          {m.admin.remove}
        </Button>
      )}
    </li>
  );
}

export type Icon = components["schemas"]["Icon"];

/** What to call an icon: its name, or a short form of its hash while it has none. */
export function iconName(i: Icon): string {
  return i.name ?? m.admin.icons.unnamed(i.sha256.slice(0, 8));
}

/** Every icon: few enough to list in a picker. */
export function allIcons(): Promise<Icon[]> {
  return all(async (page_token) => must(await api.GET("/icons", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } })));
}

/** A launcher tile's icon, chosen by sight: none (the name's initials) or one of the uploaded icons. */
export function IconPicker({ value, onChange, isReadOnly }: { value: string; onChange: (id: string) => void; isReadOnly?: boolean }) {
  const icons = useLoaded(allIcons, []);
  return (
    <RadioGroup
      name="icon_id"
      value={value || noneKey}
      onChange={(v) => onChange(v === noneKey ? "" : v)}
      isDisabled={isReadOnly}
      className="field icon-picker"
    >
      <Label>{m.admin.icons.picker}</Label>
      <Text slot="description">
        {m.admin.icons.pickerHint}{" "}
        {!isReadOnly && <Link to="/admin/icons">{m.admin.icons.manage}</Link>}
      </Text>
      <div className="icon-choices">
        <Radio value={noneKey} className="icon-choice">
          <span className="icon-thumb icon-none" aria-hidden="true">
            {m.admin.icons.initialsSample}
          </span>
          <span>{m.admin.icons.pickerNone}</span>
        </Radio>
        {(icons.data ?? []).map((i) => (
          <Radio key={i.id} value={i.id} className="icon-choice">
            <img className="icon-thumb" src={i.url} alt="" width={48} height={48} />
            <span>{iconName(i)}</span>
          </Radio>
        ))}
      </div>
      {icons.error && <p className="field-error">{icons.error}</p>}
      {icons.data?.length === 0 && <p className="muted">{m.admin.icons.pickerEmpty}</p>}
      <FieldError />
    </RadioGroup>
  );
}

/** A subject's name and second line, once looked up. */
export function useSubjectInfo(subject: Subject): SubjectInfo | null {
  const [info, setInfo] = useState<SubjectInfo | null>(null);
  const { type, id } = subject;
  useEffect(() => {
    let live = true;
    describeSubject({ type, id }).then(
      (i) => live && setInfo(i),
      () => live && setInfo({ type, id, name: m.admin.subjects.unknown, detail: "", handle: "" }),
    );
    return () => {
      live = false;
    };
  }, [type, id]);
  return info;
}

/** A subject's name, looked up, linking to its page; with its kind unless plain. */
export function SubjectName({ subject, info: given, plain }: { subject: Subject; info?: SubjectInfo | null; plain?: boolean }) {
  const looked = useSubjectInfo(subject);
  const info = given ?? looked;
  const name = info?.name ?? m.admin.subjects.loading;
  return (
    <span className="subject">
      <strong>
        <SubjectLink s={subject}>{name}</SubjectLink>
      </strong>
      {!plain && (
        <span className="muted">
          {kindLabel(subject.type)}
          {info?.detail && ` · ${info.detail}`}
        </span>
      )}
    </span>
  );
}

/** A short state word in a pill. */
export function Badge({ tone = "neutral", children }: { tone?: "neutral" | "good" | "warn" | "bad"; children: ReactNode }) {
  return <span className={`pill pill-${tone}`}>{children}</span>;
}

/** A line saying what this role cannot change here, and why. */
export function ReadOnlyNote({ children }: { children: ReactNode }) {
  return <p className="muted read-only">{children}</p>;
}
