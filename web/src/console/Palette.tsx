// The command palette (Ctrl-K or ⌘K, or the Search button): the console's
// pages, what the person can create, and, with a role, people, groups, apps,
// policies and service accounts by any part of their name. Loaded on first
// use.

import { useEffect, useRef, useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Autocomplete, Dialog, Header, Input, type Key, Menu, MenuItem, MenuSection, Modal, ModalOverlay, SearchField } from "react-aria-components";
import { m } from "../messages";
import { writes } from "./admin/resource";
import { fold } from "./apps";
import { api, type Caller } from "./client";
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
  const [found, setFound] = useState<Item[]>([]);
  const [state, setState] = useState<"idle" | "searching" | "failed">("idle");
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
          { id: "do:invite", title: t.actions.invite, detail: "", go: () => void navigate({ to: "/admin/invitations/new" }) },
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

  // Only the newest search's answer is shown.
  const newest = useRef(0);
  useEffect(() => {
    const mine = ++newest.current;
    if (!admin || !q) {
      setFound([]);
      setState("idle");
      return;
    }
    setState("searching");
    const timer = window.setTimeout(() => {
      search(q, navigate).then(
        (items) => {
          if (mine !== newest.current) return;
          setFound(items);
          setState("idle");
        },
        () => mine === newest.current && setState("failed"),
      );
    }, searchPause);
    return () => window.clearTimeout(timer);
  }, [q, admin, navigate]);

  const sections = [
    { title: t.found, items: found },
    { title: t.pages, items: pages.filter((i) => has(i.title)) },
    { title: t.create, items: actions.filter((i) => has(i.title)) },
  ].filter((s) => s.items.length > 0);
  const all = sections.flatMap((s) => s.items);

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
                <Input placeholder={t.placeholder} spellCheck={false} autoComplete="off" />
              </SearchField>
              <p className="muted palette-state" role="status">
                {state === "searching" ? t.searching : state === "failed" ? t.failed : q && all.length === 0 ? m.console.apps.noMatch(q) : ""}
              </p>
              <Menu
                className="menu palette-list"
                aria-label={t.results}
                onAction={(key: Key) => {
                  onClose();
                  all.find((i) => i.id === key)?.go();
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

/** The data of an answer, or an error for a refusal. */
function data<T>(r: { data?: T }): T {
  if (r.data === undefined) throw new Error("refused");
  return r.data;
}

async function search(q: string, navigate: ReturnType<typeof useNavigate>): Promise<Item[]> {
  const query = { q, page_size: most };
  const all = { page_size: 200 };
  // Applications and links have no q: there are few, so their first pages are searched here.
  const [users, groups, policies, accounts, applications, links] = await Promise.all([
    api.GET("/users", { params: { query } }).then(data),
    api.GET("/groups", { params: { query } }).then(data),
    api.GET("/access-policies", { params: { query } }).then(data),
    api.GET("/service-accounts", { params: { query } }).then(data),
    api.GET("/applications", { params: { query: all } }).then(data),
    api.GET("/links", { params: { query: all } }).then(data),
  ]);
  const named = (r: { name: string; display_name?: string }) => fold(`${r.name} ${r.display_name ?? ""}`).includes(fold(q));
  return [
    ...users.items.map((u) => ({
      id: u.id,
      title: u.display_name || u.username,
      detail: `${u.username} · ${t.kinds.person}`,
      go: () => void navigate({ to: "/admin/people/$userId", params: { userId: u.id } }),
    })),
    ...applications.items
      .filter(named)
      .slice(0, most)
      .map((a) => ({
        id: a.id,
        title: a.display_name || a.name,
        detail: t.kinds.application,
        go: () => void navigate({ to: "/admin/applications/$applicationId", params: { applicationId: a.id } }),
      })),
    ...links.items
      .filter(named)
      .slice(0, most)
      .map((l) => ({
        id: l.id,
        title: l.display_name || l.name,
        detail: t.kinds.link,
        go: () => void navigate({ to: "/admin/links/$linkId", params: { linkId: l.id } }),
      })),
    ...groups.items.map((g) => ({
      id: g.id,
      title: g.name,
      detail: t.kinds.group,
      go: () => void navigate({ to: "/admin/groups/$groupId", params: { groupId: g.id } }),
    })),
    ...policies.items.map((p) => ({
      id: p.id,
      title: p.name,
      detail: t.kinds.policy,
      go: () => void navigate({ to: "/admin/policies/$policyId", params: { policyId: p.id } }),
    })),
    ...accounts.items.map((s) => ({
      id: s.id,
      title: s.name,
      detail: t.kinds.serviceAccount,
      go: () => void navigate({ to: "/admin/service-accounts/$serviceAccountId", params: { serviceAccountId: s.id } }),
    })),
  ];
}
