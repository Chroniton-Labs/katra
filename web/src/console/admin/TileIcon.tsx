// The icon section of an application's or a link's page (DESIGN.md section
// 11): the current icon, or the initials the tile shows without one; the
// limits, stated before a file is chosen; uploading, replacing and removing
// it. Each is a write of the application or link, for the version the page
// shows, and the page takes the answer as its new record.

import { useId, useState } from "react";
import { FileTrigger } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { initials } from "../apps";
import { api } from "../client";
import { must, problemOf, useActions, useLoaded } from "./hooks";
import { IconLibrary } from "./IconLibrary";
import { iconContentType, iconRefusal, iconTypes } from "./icons";
import { isStale } from "./resource";

const t = m.admin.icon;

/** What an icon's owner shows of itself here. */
interface Owner {
  etag: string;
  name: string;
  display_name?: string;
  icon_url: string | null;
}

/** An application's or link's icon beside its name, or the initials its tile shows without one. */
export function IconThumb({ label, iconUrl }: { label: string; iconUrl: string | null }) {
  return iconUrl ? (
    <img className="icon-thumb" src={iconUrl} alt="" width={48} height={48} />
  ) : (
    <span className="icon-thumb icon-none" aria-hidden="true">
      {initials(label)}
    </span>
  );
}

export function TileIcon<R extends Owner>({
  record,
  canChange,
  upload,
  choose,
  remove,
  onChanged,
  reload,
}: {
  record: R;
  canChange: boolean;
  /** Sends file as the icon of the version etag. */
  upload: (file: File, contentType: string, etag: string) => Promise<R>;
  /** Makes one of the icon library's the icon of the version etag. */
  choose: (reference: string, etag: string) => Promise<R>;
  /** Removes the icon of the version etag. */
  remove: (etag: string) => Promise<R>;
  onChanged: (r: R) => void;
  reload: () => Promise<unknown>;
}) {
  const actions = useActions();
  // Whether there is a library is the installation's: see its settings.
  const settings = useLoaded(async () => must(await api.GET("/settings")), []);
  const opener = useId();
  const [choosing, setChoosing] = useState(false);
  const label = record.display_name || record.name;
  const explain = (e: unknown) => {
    if (isStale(problemOf(e))) void reload();
    return iconRefusal(problemOf(e));
  };
  const send = (file: File) =>
    actions.run(
      "upload",
      async () => {
        onChanged(await upload(file, iconContentType(file), record.etag));
        return t.uploaded;
      },
      explain,
    );
  const pick = async (reference: string) => {
    // The choices stay as they are meanwhile, so focus stays where it is.
    if (actions.busy) return;
    await actions.run(
      "library",
      async () => {
        onChanged(await choose(reference, record.etag));
        setChoosing(false);
        document.getElementById(opener)?.focus();
        return t.uploaded;
      },
      explain,
    );
  };
  const drop = () =>
    actions.run(
      "remove",
      async () => {
        onChanged(await remove(record.etag));
        return t.removed;
      },
      explain,
    );
  return (
    <section aria-labelledby="tile-icon">
      <h2 id="tile-icon">{t.title}</h2>
      <p className="muted">{t.lead}</p>
      <div className="icon-current">
        {record.icon_url ? (
          <img className="icon-preview" src={record.icon_url} alt={t.previewAlt(label)} width={96} height={96} />
        ) : (
          <>
            <span className="icon-preview icon-none" aria-hidden="true">
              {initials(label)}
            </span>
            <p className="muted">{t.none}</p>
          </>
        )}
      </div>
      {canChange && (
        <>
          <p>{t.limits}</p>
          <Alert>{actions.error}</Alert>
          <Alert tone="success">{actions.notice}</Alert>
          <div className="row">
            <FileTrigger
              acceptedFileTypes={iconTypes}
              onSelect={(files) => {
                const file = files?.[0];
                if (file) void send(file);
              }}
            >
              <Button variant="secondary" className="button-inline" isPending={actions.busy === "upload"}>
                {record.icon_url ? t.replace : t.upload}
              </Button>
            </FileTrigger>
            {settings.data?.configuration.icon_library && (
              <Button
                id={opener}
                variant="secondary"
                className="button-inline"
                aria-expanded={choosing}
                isPending={actions.busy === "library"}
                onPress={() => setChoosing(!choosing)}
              >
                {t.library.open}
              </Button>
            )}
            {record.icon_url && (
              <Button variant="quiet" className="button-inline" isPending={actions.busy === "remove"} onPress={() => void drop()}>
                {t.remove}
              </Button>
            )}
          </div>
          {choosing && <IconLibrary onChoose={(reference) => void pick(reference)} />}
        </>
      )}
    </section>
  );
}
