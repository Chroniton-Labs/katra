// Keeping what someone typed, or a secret shown once, from being lost by
// leaving the page: every way out asks first, and asks once.

import { useBlocker } from "@tanstack/react-router";
import { useCallback, useEffect, useRef } from "react";
import { m } from "../messages";
import { session } from "./client";

// What on the page would be lost now.
const unsaved = new Set<object>();
let freeUntil = 0;

/** Whether what is on the page may go: nothing is unsaved, or the person agrees to lose it. */
export function mayLose(question: string): boolean {
  return unsaved.size === 0 || window.confirm(question);
}

/**
 * While dirty, asks before leaving would lose the input: for another page of
 * the console, or because an API answer (a step-up or an ended sign-in)
 * takes the browser away to sign in again.
 */
export function useUnsaved(dirty: boolean) {
  const now = useRef(dirty);
  now.current = dirty;
  useEffect(() => {
    if (!dirty) return;
    const mark = {};
    unsaved.add(mark);
    const stop = session.guardLeaving(() => window.confirm(m.admin.unsavedLeave));
    return () => {
      unsaved.delete(mark);
      stop();
    };
  }, [dirty]);
  useBlocker({
    disabled: !dirty,
    enableBeforeUnload: false,
    shouldBlockFn: ({ current, next }) => {
      if (current.pathname === next.pathname && current.routeId === next.routeId) return false;
      if (Date.now() < freeUntil || !now.current) return false;
      if (!window.confirm(m.admin.unsavedPage)) return true;
      // Asked once, for everything on the page that would be lost.
      freeUntil = Date.now() + 500;
      return false;
    },
  });
}

/**
 * Goes on from a page whose form was just saved, or whose resource was just
 * deleted, without asking. If the person left it meanwhile, they stay where
 * they are now.
 */
export function useLeave(): (go: () => void) => void {
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return useCallback((go) => {
    if (!mounted.current) return;
    freeUntil = Date.now() + 500;
    go();
  }, []);
}

let restart: (() => void) | undefined;

/** Has startOver call fn while this page is shown. */
export function useStartOver(fn: () => void) {
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    const mine = () => latest.current();
    restart = mine;
    return () => {
      if (restart === mine) restart = undefined;
    };
  }, []);
}

/** Starts the page shown over, if it can and nothing on it would be lost unasked. */
export function startOver() {
  if (restart && mayLose(m.admin.unsavedPage)) restart();
}
