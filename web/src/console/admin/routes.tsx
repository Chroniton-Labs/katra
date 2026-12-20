// The Admin pages as route components, loaded on first use (main.tsx uses
// lazyRouteComponent): people without a role never download them.

import { rootRouteId, useLoaderData, useParams } from "@tanstack/react-router";
import { GroupPage, Groups, NewGroup } from "./Groups";
import { Invitations, NewInvitation } from "./Invitations";
import { People } from "./People";
import { Person } from "./Person";
import { Roles } from "./Roles";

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
  return <NewInvitation />;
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
