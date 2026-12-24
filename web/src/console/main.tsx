import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createRootRoute, createRoute, createRouter, lazyRouteComponent, redirect, RouterProvider } from "@tanstack/react-router";
import { m } from "../messages";
import { AdminLayout, Overview } from "./admin/Admin";
import { callbackPath } from "./auth";
import { me, session } from "./client";
import { Account } from "./pages/Account";
import { Activity } from "./pages/Activity";
import { Apps } from "./pages/Apps";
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
const activity = createRoute({ getParentRoute: () => root, path: "/account/activity", component: Activity });
// Admin: its frame (the sections' navigation) around each section's pages,
// which load on first use (admin/routes.tsx), so people without a role never
// download them.
const admin = createRoute({
  getParentRoute: () => root,
  path: "/admin",
  component: function AdminRoute() {
    return <AdminLayout caller={root.useLoaderData()} />;
  },
});
type AdminRoute = keyof typeof import("./admin/routes");
const adminPage = <P extends string>(path: P, name: AdminRoute) =>
  createRoute({
    getParentRoute: () => admin,
    path,
    component: lazyRouteComponent(() => import("./admin/routes"), name),
  });
const overview = createRoute({
  getParentRoute: () => admin,
  path: "/",
  component: function OverviewRoute() {
    return <Overview caller={root.useLoaderData()} />;
  },
});
// Applications and links are listed together under Apps; their own lists'
// addresses, which people may have kept, lead there.
const toApps = <P extends string>(path: P) =>
  createRoute({
    getParentRoute: () => admin,
    path,
    beforeLoad: () => {
      throw redirect({ to: "/admin/apps", replace: true });
    },
  });

const router = createRouter({
  routeTree: root.addChildren([
    home,
    apps,
    account,
    activity,
    admin.addChildren([
      overview,
      adminPage("/people", "PeopleRoute"),
      adminPage("/people/$userId", "PersonRoute"),
      adminPage("/invitations", "InvitationsRoute"),
      adminPage("/invitations/new", "NewInvitationRoute"),
      adminPage("/groups", "GroupsRoute"),
      adminPage("/groups/new", "NewGroupRoute"),
      adminPage("/groups/$groupId", "GroupRoute"),
      adminPage("/roles", "RolesRoute"),
      adminPage("/apps", "AppsRoute"),
      adminPage("/apps/new", "NewAppRoute"),
      toApps("/applications"),
      adminPage("/applications/new", "NewApplicationRoute"),
      adminPage("/applications/$applicationId", "ApplicationRoute"),
      adminPage("/policies", "PoliciesRoute"),
      adminPage("/policies/new", "NewPolicyRoute"),
      adminPage("/policies/$policyId", "PolicyRoute"),
      adminPage("/service-accounts", "ServiceAccountsRoute"),
      adminPage("/service-accounts/new", "NewServiceAccountRoute"),
      adminPage("/service-accounts/$serviceAccountId", "ServiceAccountRoute"),
      toApps("/links"),
      adminPage("/links/new", "NewLinkRoute"),
      adminPage("/links/$linkId", "LinkRoute"),
      adminPage("/audit", "AuditRoute"),
      adminPage("/settings", "SettingsRoute"),
    ]),
  ]),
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
