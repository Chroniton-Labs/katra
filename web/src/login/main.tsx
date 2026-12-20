import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { Account } from "./pages/Account";
import { AuthError } from "./pages/AuthError";
import { Consent } from "./pages/Consent";
import { Device } from "./pages/Device";
import { Invite } from "./pages/Invite";
import { Logout, SignedOut } from "./pages/Logout";
import { NotFound } from "./pages/NotFound";
import { SignIn } from "./pages/SignIn";
import "../ui/styles.css";

const root = createRootRoute({ component: Outlet, notFoundComponent: NotFound });

const signIn = createRoute({
  getParentRoute: () => root,
  path: "/",
  validateSearch: (s: Record<string, unknown>): { return_to?: string; prompt?: string; acr?: string } => ({
    ...(typeof s.return_to === "string" ? { return_to: s.return_to } : {}),
    ...(typeof s.prompt === "string" ? { prompt: s.prompt } : {}),
    ...(typeof s.acr === "string" ? { acr: s.acr } : {}),
  }),
  component: function SignInRoute() {
    const search = signIn.useSearch();
    return <SignIn returnTo={search.return_to} prompt={search.prompt} acr={search.acr} />;
  },
});

const consent = createRoute({
  getParentRoute: () => root,
  path: "/consent",
  validateSearch: (s: Record<string, unknown>): { request: string } => ({
    request: typeof s.request === "string" ? s.request : "",
  }),
  component: function ConsentRoute() {
    return <Consent request={consent.useSearch().request} />;
  },
});

const authError = createRoute({
  getParentRoute: () => root,
  path: "/error",
  validateSearch: (s: Record<string, unknown>): { reason?: string } => (typeof s.reason === "string" ? { reason: s.reason } : {}),
  component: function AuthErrorRoute() {
    return <AuthError reason={authError.useSearch().reason} />;
  },
});

const invite = createRoute({ getParentRoute: () => root, path: "/invite", component: Invite });
const account = createRoute({ getParentRoute: () => root, path: "/account", component: Account });

const device = createRoute({
  getParentRoute: () => root,
  path: "/device",
  validateSearch: (s: Record<string, unknown>): { code?: string } => (typeof s.code === "string" ? { code: s.code } : {}),
  component: function DeviceRoute() {
    return <Device code={device.useSearch().code} />;
  },
});

const logout = createRoute({
  getParentRoute: () => root,
  path: "/logout",
  validateSearch: (s: Record<string, unknown>): { request: string; error?: string } => ({
    request: typeof s.request === "string" ? s.request : "",
    ...(typeof s.error === "string" ? { error: s.error } : {}),
  }),
  component: function LogoutRoute() {
    const search = logout.useSearch();
    return <Logout request={search.request} error={search.error} />;
  },
});
const signedOut = createRoute({ getParentRoute: () => root, path: "/signed-out", component: SignedOut });

const router = createRouter({
  routeTree: root.addChildren([signIn, invite, account, consent, authError, device, logout, signedOut]),
  basepath: "/login",
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
