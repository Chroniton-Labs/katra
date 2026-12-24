// The stateful parts of the Admin section's resource pattern: calls that
// fail with the API's problem, paged lists, records loaded for a page,
// actions with their outcome, and edit forms.

import { useCallback, useEffect, useRef, useState } from "react";
import { m } from "../../messages";
import { useUnsaved } from "../unsaved";
import { type FormErrors, formErrors, isStale, type Json, type JsonObject, mergePatch, type Problem, problemMessage, rebase } from "./resource";

/** An API call that failed, with the problem it answered (none when the answer had no body). */
export class ApiError extends Error {
  constructor(
    readonly problem: Problem | undefined,
    readonly status: number,
  ) {
    super(problem?.title ?? `HTTP ${status}`);
  }
}

/** The data of an openapi-fetch result, or an ApiError for a refusal. */
export function must<T>(r: { data?: T; error?: Problem; response: Response }): T {
  if (!r.response.ok) throw new ApiError(r.error, r.response.status);
  // A successful answer's data is what the contract says; a 204 has none, and callers of those ignore it.
  const data = r.data as T;
  return data;
}

/** The problem behind e, when it is an API refusal. */
export function problemOf(e: unknown): Problem | undefined {
  if (!(e instanceof ApiError)) return undefined;
  return e.problem ?? { type: "about:blank", title: e.message, status: e.status };
}

/** What to tell the person about e: the API's refusal, or that Katra could not be reached. */
export function errorMessage(e: unknown): string {
  return e instanceof ApiError ? problemMessage(problemOf(e)) : m.api.unreachable;
}

/** A page of a list, as the API returns it. */
export interface Page<T> {
  items: T[];
  next_page_token?: string;
}

export interface Paged<T> {
  items: T[];
  status: "loading" | "ready" | "failed";
  error: string;
  /** Whether the API said more may follow. */
  more: boolean;
  loadingMore: boolean;
  loadMore(): void;
  reload(): void;
  /** Changes the items that are listed. */
  update(change: (item: T) => T): void;
}

/**
 * A list read page by page (page_size and page_token): the first page when
 * deps change, the next on loadMore. A full page always carries a token,
 * so the last page may come back empty.
 */
export function usePaged<T>(fetchPage: (pageToken: string | undefined) => Promise<Page<T>>, deps: readonly unknown[]): Paged<T> {
  const [items, setItems] = useState<T[]>([]);
  const [status, setStatus] = useState<Paged<T>["status"]>("loading");
  const [error, setError] = useState("");
  const [next, setNext] = useState<string | undefined>();
  const [loadingMore, setLoadingMore] = useState(false);
  const generation = useRef(0);
  // fetchPage is a new function on every render; deps say when it means something new.
  const fetchRef = useRef(fetchPage);
  fetchRef.current = fetchPage;

  const reload = useCallback(() => {
    const gen = ++generation.current;
    setStatus("loading");
    setError("");
    // A Load more this replaces never reports back.
    setLoadingMore(false);
    fetchRef.current(undefined).then(
      (page) => {
        if (gen !== generation.current) return;
        setItems(page.items);
        setNext(page.next_page_token);
        setStatus("ready");
      },
      (e: unknown) => {
        if (gen !== generation.current) return;
        // What is listed may answer an earlier search.
        setItems([]);
        setNext(undefined);
        setError(errorMessage(e));
        setStatus("failed");
      },
    );
  }, deps);

  useEffect(reload, [reload]);

  const loadMore = useCallback(() => {
    if (!next) return;
    const gen = generation.current;
    setLoadingMore(true);
    fetchRef.current(next).then(
      (page) => {
        if (gen !== generation.current) return;
        setItems((have) => [...have, ...page.items]);
        setNext(page.next_page_token);
        setLoadingMore(false);
      },
      (e: unknown) => {
        if (gen !== generation.current) return;
        setError(errorMessage(e));
        setLoadingMore(false);
      },
    );
  }, [next]);

  const update = useCallback((change: (item: T) => T) => setItems((have) => have.map(change)), []);

  return { items, status, error, more: !!next, loadingMore, loadMore, reload, update };
}

/** Every item of a list, following page tokens; for lists that stay small (role bindings). */
export async function all<T>(fetchPage: (pageToken: string | undefined) => Promise<Page<T>>): Promise<T[]> {
  const out: T[] = [];
  let token: string | undefined;
  do {
    const page = await fetchPage(token);
    out.push(...page.items);
    token = page.items.length > 0 ? page.next_page_token : undefined;
  } while (token);
  return out;
}

export interface Loaded<T> {
  data: T | undefined;
  error: string;
  /** Whether the API said it does not exist. */
  missing: boolean;
  reload(): Promise<T | undefined>;
  set(data: T): void;
}

/** A record a page shows, loaded when deps change. */
export function useLoaded<T>(load: () => Promise<T>, deps: readonly unknown[]): Loaded<T> {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState("");
  const [missing, setMissing] = useState(false);
  const generation = useRef(0);
  const loadRef = useRef(load);
  loadRef.current = load;

  const reload = useCallback(async () => {
    const gen = ++generation.current;
    try {
      const d = await loadRef.current();
      if (gen === generation.current) {
        setData(d);
        setError("");
        setMissing(false);
      }
      return d;
    } catch (e) {
      if (gen === generation.current) {
        setError(errorMessage(e));
        setMissing(e instanceof ApiError && e.status === 404);
      }
      return undefined;
    }
  }, deps);

  useEffect(() => {
    setData(undefined);
    void reload();
  }, [reload]);

  return { data, error, missing, reload, set: setData };
}

export interface Actions {
  /** The name of the action under way, or "". */
  busy: string;
  error: string;
  notice: string;
  /**
   * Runs an action named name: fn's message, if any, is the notice; a
   * refusal is the error, worded by explain when it has something
   * particular to say about it.
   */
  run(name: string, fn: () => Promise<string | void>, explain?: (e: unknown) => string | undefined): Promise<boolean>;
  clear(): void;
}

/** Actions on a page, one at a time, and how the last one went. */
export function useActions(): Actions {
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const run = useCallback(async (name: string, fn: () => Promise<string | void>, explain?: (e: unknown) => string | undefined) => {
    setBusy(name);
    setError("");
    setNotice("");
    try {
      const msg = await fn();
      if (msg) setNotice(msg);
      return true;
    } catch (e) {
      setError(explain?.(e) ?? errorMessage(e));
      return false;
    } finally {
      setBusy("");
    }
  }, []);
  const clear = useCallback(() => {
    setError("");
    setNotice("");
  }, []);
  return { busy, error, notice, run, clear };
}

export interface Editor<V> {
  values: V;
  set<K extends keyof V>(key: K, value: V[K]): void;
  dirty: boolean;
  errors: FormErrors;
  notice: string;
  saving: boolean;
  save(): Promise<void>;
}

const noErrors: FormErrors = { fields: {}, form: "" };

/**
 * An edit form for a versioned resource. It sends what changed as a merge
 * patch for the version it was read at (send puts that etag in If-Match).
 * When someone else changed the resource meanwhile (412), it reads it again
 * and shows it as it now is; other refusals land on the fields they name
 * (422, and 409 for a name or email address taken) or on the form. While
 * the input is unsaved, an API answer that would sign in again asks first.
 * The form follows the record when it changes and nothing is being edited.
 */
export function useEditor<R extends { etag: string }, V>({
  record,
  valuesOf,
  bodyOf,
  send,
  reload,
  onSaved,
  fieldOf,
}: {
  record: R;
  valuesOf: (r: R) => V;
  /** The writable fields the values stand for, or messages for the fields that are wrong. */
  bodyOf: (v: V) => { body: JsonObject } | { errors: Record<string, string> };
  send: (patch: Record<string, Json>, etag: string) => Promise<R>;
  reload: () => Promise<R | undefined>;
  onSaved: (r: R) => void;
  fieldOf: (apiField: string) => string | undefined;
}): Editor<V> {
  const [values, setValues] = useState(() => valuesOf(record));
  const [errors, setErrors] = useState<FormErrors>(noErrors);
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const base = JSON.stringify(valuesOf(record));
  const synced = useRef(base);
  // The version the values being edited rest on.
  const etag = useRef(record.etag);
  const dirty = JSON.stringify(values) !== base;
  useUnsaved(dirty);

  // The record changed under the form: saved by another form of this page,
  // or read again. What isn't being edited follows it. What is, and changed
  // there too, stays as typed on the version it was typed over, so saving it
  // is refused as someone else's change rather than undoing it.
  useEffect(() => {
    if (record.etag === etag.current) return;
    const { values: next, conflict } = rebase(values, JSON.parse(synced.current) as V, JSON.parse(base) as V);
    if (conflict) return;
    setValues(next);
    synced.current = base;
    etag.current = record.etag;
  }, [base, record.etag]);

  const set = useCallback(<K extends keyof V>(key: K, value: V[K]) => {
    setValues((v) => ({ ...v, [key]: value }));
    setNotice("");
  }, []);

  const save = async () => {
    const before = bodyOf(valuesOf(record));
    const after = bodyOf(values);
    if ("errors" in after) {
      setErrors({ fields: after.errors, form: "" });
      return;
    }
    const patch = "body" in before ? mergePatch(before.body, after.body) : after.body;
    setErrors(noErrors);
    setNotice("");
    if (Object.keys(patch).length === 0) {
      // What was typed means what is saved already (a trailing newline): show it as saved, so the form isn't left unsaved.
      setValues(valuesOf(record));
      setNotice(m.admin.nothingToSave);
      return;
    }
    setSaving(true);
    try {
      const saved = await send(patch as Record<string, Json>, etag.current);
      synced.current = JSON.stringify(valuesOf(saved));
      etag.current = saved.etag;
      setValues(valuesOf(saved));
      onSaved(saved);
      setNotice(m.admin.saved);
    } catch (e) {
      const p = problemOf(e);
      if (isStale(p)) {
        const fresh = await reload();
        if (fresh) {
          synced.current = JSON.stringify(valuesOf(fresh));
          etag.current = fresh.etag;
          setValues(valuesOf(fresh));
        }
        setErrors({ fields: {}, form: m.admin.changedReloaded });
      } else if (p) {
        setErrors(formErrors(p, fieldOf));
      } else {
        setErrors({ fields: {}, form: m.api.unreachable });
      }
    } finally {
      setSaving(false);
    }
  };

  return { values, set, dirty, errors, notice, saving, save };
}
