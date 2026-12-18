import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { Account } from "./pages/Account";
import { Invite } from "./pages/Invite";
import { NotFound } from "./pages/NotFound";
import { SignIn } from "./pages/SignIn";
import "./styles.css";

const root = createRootRoute({ component: Outlet, notFoundComponent: NotFound });

const signIn = createRoute({
  getParentRoute: () => root,
  path: "/",
  validateSearch: (s: Record<string, unknown>): { return_to?: string; prompt?: string } => ({
    ...(typeof s.return_to === "string" ? { return_to: s.return_to } : {}),
    ...(typeof s.prompt === "string" ? { prompt: s.prompt } : {}),
  }),
  component: function SignInRoute() {
    const search = signIn.useSearch();
    return <SignIn returnTo={search.return_to} prompt={search.prompt} />;
  },
});

const invite = createRoute({ getParentRoute: () => root, path: "/invite", component: Invite });
const account = createRoute({ getParentRoute: () => root, path: "/account", component: Account });

const router = createRouter({
  routeTree: root.addChildren([signIn, invite, account]),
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
