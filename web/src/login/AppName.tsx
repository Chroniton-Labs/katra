// The application a person is signing in to: its icon, if it has one, and
// what it is called.

import { type ReactNode } from "react";

export interface RequestingApp {
  application: string;
  icon_url?: string;
}

export function AppName({ app, children }: { app: RequestingApp; children: ReactNode }) {
  return (
    <span className="requesting-app">
      {app.icon_url && <img src={app.icon_url} alt="" width={32} height={32} />}
      <span>{children}</span>
    </span>
  );
}
