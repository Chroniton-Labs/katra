// A page's parts as tabs. The one shown is in the address (#sessions), so
// it can be linked to and survives a reload.

import { useLocation, useNavigate } from "@tanstack/react-router";
import { type ReactNode, useEffect, useState } from "react";
import { Tab, TabList, TabPanel, Tabs } from "react-aria-components";

export interface Part {
  id: string;
  title: string;
  content: ReactNode;
  /**
   * Stays mounted while another part is shown: for one that holds what is
   * being typed, or a link or code shown once.
   */
  keep?: boolean;
}

export function Tabbed({ label, parts }: { label: string; parts: readonly Part[] }) {
  const hash = useLocation({ select: (l) => l.hash });
  const navigate = useNavigate();
  const first = parts[0]!.id;
  const known = parts.some((p) => p.id === hash);
  const [shown, setShown] = useState(known ? hash : first);
  const show = (id: string) => {
    setShown(id);
    void navigate({ to: ".", hash: id, replace: true, hashScrollIntoView: false });
  };
  useEffect(() => {
    if (known) setShown(hash);
    else if (hash === "") setShown(first);
    // Another hash (the skip link's) leaves the part shown, and the address says which again.
    else show(shown);
  }, [hash]);
  return (
    <Tabs
      selectedKey={shown}
      onSelectionChange={(key) => show(String(key))}
    >
      <TabList aria-label={label} className="tab-list">
        {parts.map((p) => (
          <Tab key={p.id} id={p.id} className="tab">
            {p.title}
          </Tab>
        ))}
      </TabList>
      {parts.map((p) => (
        <TabPanel key={p.id} id={p.id} shouldForceMount={p.keep} className="tab-panel">
          {p.content}
        </TabPanel>
      ))}
    </Tabs>
  );
}
