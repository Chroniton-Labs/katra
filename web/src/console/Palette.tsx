// The command palette (Ctrl-K or ⌘K, or the Search button): the console's
// pages, what the person can create, and, with a role, people, groups, apps,
// policies and service accounts by any part of their name. Loaded on first
// use.

import { useEffect, useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Autocomplete, Dialog, Header, Input, type Key, Menu, MenuItem, MenuSection, Modal, ModalOverlay, SearchField } from "react-aria-components";
import { m } from "../messages";
import { all, errorMessage, must } from "./admin/hooks";
import { writes } from "./admin/resource";
import { fold } from "./apps";
import { api, type Caller } from "./client";
import { startOver } from "./unsaved";
import { navFor } from "./nav";

const t = m.console.palette;

interface Item {
  id: string;
  title: string;
  detail: string;
  go: () => void;
}

/** How many of each kind are offered. */
const most = 5;
const searchPause = 200;

export function Palette({ caller, onClose }: { caller: Caller; onClose: () => void }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  // An answer counts only for the text it was asked with.
  const [answer, setAnswer] = useState<{ q: string } & Found>({ q: "", items: [], error: "" });
  const q = query.trim();
  const has = (title: string) => fold(title).includes(fold(q));
  const admin = caller.roles.length > 0;

  const pages: Item[] = navFor(caller.roles).flatMap((g) =>
    g.items.map((i) => ({ id: `page:${i.to}`, title: i.title, detail: g.title, go: () => void navigate({ to: i.to }) })),
  );
  const w = writes(caller.roles);
  const actions: Item[] = [
    ...(w.people
      ? [
          { id: "do:invite", title: t.actions.invite, detail: "", go: () => {
              void navigate({ to: "/admin/invitations/new" });
              // Already there: a new one.
              startOver();
            },
          },
          { id: "do:group", title: m.admin.groups.new, detail: "", go: () => void navigate({ to: "/admin/groups/new" }) },
        ]
      : []),
    ...(w.applications
      ? [
          { id: "do:app", title: m.admin.apps.add, detail: "", go: () => void navigate({ to: "/admin/apps/new" }) },
          { id: "do:policy", title: m.admin.policies.new, detail: "", go: () => void navigate({ to: "/admin/policies/new" }) },
        ]
      : []),
    ...(w.serviceAccounts ? [{ id: "do:account", title: m.admin.serviceAccounts.new, detail: "", go: () => void navigate({ to: "/admin/service-accounts/new" }) }] : []),
  ];

  useEffect(() => {
    if (!admin || !q) return;
    let live = true;
    const timer = window.setTimeout(() => {
      void search(q, navigate).then((r) => live && setAnswer({ q, ...r }));
    }, searchPause);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [q, admin, navigate]);
  const answered = answer.q === q;
  const found = answered ? answer.items : [];
  const searching = admin && q !== "" && !answered;

  const sections = [
    { title: t.found, items: found },
    { title: t.pages, items: pages.filter((i) => has(i.title)) },
    { title: t.create, items: actions.filter((i) => has(i.title)) },
  ].filter((s) => s.items.length > 0);
  const offered = sections.flatMap((s) => s.items);

  return (
    <ModalOverlay className="modal-overlay palette-overlay" isOpen isDismissable onOpenChange={(open) => open || onClose()}>
      <Modal className="modal palette">
        {/* Escape closes at once; the search field would keep the first press to clear itself. */}
        <div
          onKeyDownCapture={(e) => {
            if (e.key !== "Escape") return;
            e.stopPropagation();
            onClose();
          }}
        >
          <Dialog aria-label={t.label} className="palette-dialog">
            <Autocomplete inputValue={query} onInputChange={setQuery}>
              <SearchField aria-label={t.label} autoFocus className="field">
                <Input placeholder={t.placeholder} spellCheck={false} autoComplete="off" maxLength={200} />
              </SearchField>
              <p className="muted palette-state" role="status">
                {searching ? t.searching : (answered && answer.error) || (q && offered.length === 0 ? m.console.apps.noMatch(q) : "")}
              </p>
              <Menu
                className="menu palette-list"
                aria-label={t.results}
                onAction={(key: Key) => {
                  onClose();
                  offered.find((i) => i.id === key)?.go();
                }}
              >
                {sections.map((s) => (
                  <MenuSection key={s.title} id={s.title}>
                    <Header className="palette-header">{s.title}</Header>
                    {s.items.map((i) => (
                      <MenuItem key={i.id} id={i.id} textValue={i.title} className="menu-item palette-item">
                        <span>{i.title}</span>
                        <span className="muted">{i.detail}</span>
                      </MenuItem>
                    ))}
                  </MenuSection>
                ))}
              </Menu>
            </Autocomplete>
          </Dialog>
        </div>
      </Modal>
    </ModalOverlay>
  );
}

interface Found {
  items: Item[];
  /** Why some of it is missing, if any is. */
  error: string;
}

/** What contains q, kind by kind: one that can't be read leaves out only its own. */
async function search(q: string, navigate: ReturnType<typeof useNavigate>): Promise<Found> {
  const query = { q, page_size: most };
  const has = (r: { name: string; display_name?: string }) => fold(`${r.name} ${r.display_name ?? ""}`).includes(fold(q));
  const kinds = await Promise.allSettled<Item[]>([
    api.GET("/users", { params: { query } }).then((r) =>
      must(r).items.map((u) => ({
        id: u.id,
        title: u.display_name || u.username,
        detail: `${u.username} · ${t.kinds.person}`,
        go: () => void navigate({ to: "/admin/people/$userId", params: { userId: u.id } }),
      })),
    ),
    // Applications and links have no q, and are few: all are read and searched here.
    all(async (page_token) => must(await api.GET("/applications", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } }))).then((items) =>
      items
        .filter(has)
        .slice(0, most)
        .map((a) => ({
          id: a.id,
          title: a.display_name || a.name,
          detail: t.kinds.application,
          go: () => void navigate({ to: "/admin/applications/$applicationId", params: { applicationId: a.id } }),
        })),
    ),
    all(async (page_token) => must(await api.GET("/links", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } }))).then((items) =>
      items
        .filter(has)
        .slice(0, most)
        .map((l) => ({
          id: l.id,
          title: l.display_name || l.name,
          detail: t.kinds.link,
          go: () => void navigate({ to: "/admin/links/$linkId", params: { linkId: l.id } }),
        })),
    ),
    api.GET("/groups", { params: { query } }).then((r) =>
      must(r).items.map((g) => ({ id: g.id, title: g.name, detail: t.kinds.group, go: () => void navigate({ to: "/admin/groups/$groupId", params: { groupId: g.id } }) })),
    ),
    api.GET("/access-policies", { params: { query } }).then((r) =>
      must(r).items.map((p) => ({ id: p.id, title: p.name, detail: t.kinds.policy, go: () => void navigate({ to: "/admin/policies/$policyId", params: { policyId: p.id } }) })),
    ),
    api.GET("/service-accounts", { params: { query } }).then((r) =>
      must(r).items.map((s) => ({
        id: s.id,
        title: s.name,
        detail: t.kinds.serviceAccount,
        go: () => void navigate({ to: "/admin/service-accounts/$serviceAccountId", params: { serviceAccountId: s.id } }),
      })),
    ),
  ]);
  const refused = kinds.find((k) => k.status === "rejected");
  return { items: kinds.flatMap((k) => (k.status === "fulfilled" ? k.value : [])), error: refused ? errorMessage(refused.reason) : "" };
}
