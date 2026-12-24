// The Admin pages as route components, loaded on first use (main.tsx uses
// lazyRouteComponent): people without a role never download them.

import { rootRouteId, useLoaderData, useParams } from "@tanstack/react-router";
import { useState } from "react";
import { useStartOver } from "../unsaved";
import { ApplicationPage } from "./ApplicationPage";
import { NewApplication } from "./NewApplication";
import { Apps, NewApp } from "./Apps";
import { Audit } from "./Audit";
import { GroupPage, Groups, NewGroup } from "./Groups";
import { Invitations, NewInvitation } from "./Invitations";
import { LinkPage, NewLink } from "./Links";
import { People } from "./People";
import { Person } from "./Person";
import { NewPolicy, Policies, PolicyPage } from "./Policies";
import { Roles } from "./Roles";
import { NewServiceAccount, ServiceAccountPage, ServiceAccounts } from "./ServiceAccounts";
import { Settings } from "./Settings";

function useCaller() {
  return useLoaderData({ from: rootRouteId });
}

export function PeopleRoute() {
  return <People caller={useCaller()} />;
}

export function PersonRoute() {
  const { userId } = useParams({ from: "/admin/people/$userId" });
  return <Person key={userId} caller={useCaller()} userId={userId} />;
}

export function InvitationsRoute() {
  return <Invitations caller={useCaller()} />;
}

export function NewInvitationRoute() {
  const [nth, setNth] = useState(0);
  useStartOver(() => setNth((n) => n + 1));
  return <NewInvitation key={nth} />;
}

export function GroupsRoute() {
  return <Groups caller={useCaller()} />;
}

export function NewGroupRoute() {
  return <NewGroup />;
}

export function GroupRoute() {
  const { groupId } = useParams({ from: "/admin/groups/$groupId" });
  return <GroupPage key={groupId} caller={useCaller()} groupId={groupId} />;
}

export function RolesRoute() {
  return <Roles caller={useCaller()} />;
}

export function AppsRoute() {
  return <Apps caller={useCaller()} />;
}

export function NewAppRoute() {
  return <NewApp />;
}

export function NewApplicationRoute() {
  return <NewApplication />;
}

export function ApplicationRoute() {
  const { applicationId } = useParams({ from: "/admin/applications/$applicationId" });
  return <ApplicationPage key={applicationId} caller={useCaller()} applicationId={applicationId} />;
}

export function PoliciesRoute() {
  return <Policies caller={useCaller()} />;
}

export function NewPolicyRoute() {
  return <NewPolicy />;
}

export function PolicyRoute() {
  const { policyId } = useParams({ from: "/admin/policies/$policyId" });
  return <PolicyPage key={policyId} caller={useCaller()} policyId={policyId} />;
}

export function ServiceAccountsRoute() {
  return <ServiceAccounts caller={useCaller()} />;
}

export function NewServiceAccountRoute() {
  return <NewServiceAccount />;
}

export function ServiceAccountRoute() {
  const { serviceAccountId } = useParams({ from: "/admin/service-accounts/$serviceAccountId" });
  return <ServiceAccountPage key={serviceAccountId} caller={useCaller()} serviceAccountId={serviceAccountId} />;
}

export function NewLinkRoute() {
  return <NewLink />;
}

export function LinkRoute() {
  const { linkId } = useParams({ from: "/admin/links/$linkId" });
  return <LinkPage key={linkId} caller={useCaller()} linkId={linkId} />;
}

export function AuditRoute() {
  return <Audit caller={useCaller()} />;
}

export function SettingsRoute() {
  return <Settings caller={useCaller()} />;
}
