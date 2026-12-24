// Choosing an icon from the selfh.st library (DESIGN.md section 11): type a
// name, pick a picture. Katra fetches and keeps both; the browser asks only
// Katra, and shows each picture as data, since asking for it takes a token.

import { useEffect, useId, useState } from "react";
import { Button as AriaButton } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Field } from "../../ui/components";
import { api } from "../client";
import { errorMessage, must, problemOf } from "./hooks";
import { iconRefusal } from "./icons";

const t = m.admin.icon.library;

interface LibraryIcon {
  reference: string;
  name: string;
}

export function IconLibrary({ onChoose }: { onChoose: (reference: string) => void }) {
  const [q, setQ] = useState("");
  const [found, setFound] = useState<{ icons: LibraryIcon[]; more: boolean }>();
  const [error, setError] = useState("");
  const results = useId();
  useEffect(() => {
    if (!q.trim()) {
      setFound(undefined);
      setError("");
      return;
    }
    let stale = false;
    const abort = new AbortController();
    const timer = window.setTimeout(async () => {
      try {
        const answer = must(await api.GET("/icon-library", { params: { query: { q: q.trim() } }, signal: abort.signal }));
        if (stale) return;
        setFound(answer);
        setError("");
      } catch (e) {
        if (stale) return;
        setFound(undefined);
        setError(iconRefusal(problemOf(e)) ?? errorMessage(e));
      }
    }, 250);
    return () => {
      stale = true;
      abort.abort();
      window.clearTimeout(timer);
    };
  }, [q]);
  return (
    <div
      className="icon-library stack"
      // Around it may be a form with unsaved changes, which Enter in the search must not save.
      onKeyDown={(e) => {
        if (e.key === "Enter" && e.target instanceof HTMLInputElement) e.preventDefault();
      }}
    >
      <Field label={t.search} description={t.searchHint} value={q} onChange={setQ} type="search" maxLength={100} autoFocus />
      <Alert>{error}</Alert>
      <p className="muted" role="status" id={results}>
        {found && t.found(found.icons.length, found.more)}
      </p>
      {found && found.icons.length > 0 && (
        <ul className="icon-choices" aria-labelledby={results}>
          {found.icons.map((i) => (
            <li key={i.reference}>
              <AriaButton className="icon-choice" onPress={() => onChoose(i.reference)}>
                <Picture reference={i.reference} />
                <span>{i.name}</span>
              </AriaButton>
            </li>
          ))}
        </ul>
      )}
      <p className="muted">{t.credit}</p>
    </div>
  );
}

function Picture({ reference }: { reference: string }) {
  const [src, setSrc] = useState("");
  useEffect(() => {
    let stale = false;
    const abort = new AbortController();
    const load = async () => {
      const { data } = await api.GET("/icon-library/{icon_reference}/image", { params: { path: { icon_reference: reference } }, parseAs: "blob", signal: abort.signal });
      if (!data || stale) return;
      const reader = new FileReader();
      reader.onload = () => stale || setSrc(reader.result as string);
      reader.readAsDataURL(data as unknown as Blob);
    };
    // Without its picture an icon still has its name.
    load().catch(() => undefined);
    return () => {
      stale = true;
      abort.abort();
    };
  }, [reference]);
  return src ? <img src={src} alt="" width={48} height={48} /> : <span className="icon-choice-none" aria-hidden="true" />;
}
