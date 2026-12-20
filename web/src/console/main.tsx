import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createRootRoute, createRoute, createRouter, redirect, RouterProvider } from "@tanstack/react-router";
import { m } from "../messages";
import { callbackPath } from "./auth";
import { me, session } from "./client";
import { Account } from "./pages/Account";
import { Apps } from "./pages/Apps";
import { Admin } from "./pages/Coming";
import { Failed, Loading, NotFound, SignInFailed } from "./pages/Status";
import { Shell } from "./Shell";
import "../ui/styles.css";
import "./console.css";

// Every page needs to know who is signed in (the navigation shows Admin only
// to people with a role): the root route loads GET /me, again on navigation
// once it is a minute old.
const root = createRootRoute({
  loader: () => me(),
  staleTime: 60_000,
  component: function RootRoute() {
    return <Shell caller={root.useLoaderData()} />;
  },
  notFoundComponent: NotFound,
  errorComponent: Failed,
  pendingComponent: Loading,
});

// Apps is the landing page; /apps, its name in links people keep, leads there.
const home = createRoute({
  getParentRoute: () => root,
  path: "/",
  component: function AppsRoute() {
    return <Apps caller={root.useLoaderData()} />;
  },
});
const apps = createRoute({
  getParentRoute: () => root,
  path: "/apps",
  beforeLoad: () => {
    throw redirect({ to: "/", replace: true });
  },
});
const account = createRoute({
  getParentRoute: () => root,
  path: "/account",
  component: function AccountRoute() {
    return <Account caller={root.useLoaderData()} />;
  },
});
const admin = createRoute({
  getParentRoute: () => root,
  path: "/admin",
  component: function AdminRoute() {
    return <Admin caller={root.useLoaderData()} />;
  },
});

const router = createRouter({
  routeTree: root.addChildren([home, apps, account, admin]),
  basepath: "/console",
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

const view = createRoot(document.getElementById("root")!);

// The console needs tokens before anything else: back from signing in, it
// completes the sign-in and returns to the page it left; anywhere else it
// goes to sign in, silently while the Katra session lasts.
async function start() {
  view.render(<Loading text={m.console.signingIn} />);
  if (window.location.pathname !== callbackPath) return session.signIn();
  let returnTo: string;
  try {
    returnTo = await session.complete(new URLSearchParams(window.location.search));
  } catch {
    view.render(
      <StrictMode>
        <SignInFailed onRetry={() => void session.signIn()} />
      </StrictMode>,
    );
    return;
  }
  window.history.replaceState(null, "", returnTo);
  view.render(
    <StrictMode>
      <RouterProvider router={router} />
    </StrictMode>,
  );
}

void start();
