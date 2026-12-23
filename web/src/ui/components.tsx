// Katra's small component kit, shared by the login app and the console: React
// Aria Components (behaviour and accessibility) with Katra's own CSS
// (styles.css). Nothing here talks to an API.

import type { ReactNode } from "react";
import {
  Button as AriaButton,
  type ButtonProps as AriaButtonProps,
  FieldError,
  Input,
  Label,
  Text,
  TextField,
  type TextFieldProps,
} from "react-aria-components";
import { m } from "../messages";

export function Page({ title, lead, children }: { title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <main className="page">
      <div className="card">
        <p className="brand" aria-hidden="true">
          <span className="brand-mark">◆</span> {m.brand}
        </p>
        <h1>{title}</h1>
        {lead && <p className="lead">{lead}</p>}
        {children}
      </div>
    </main>
  );
}

type Variant = "primary" | "secondary" | "quiet";

export function Button({ variant = "primary", className, ...props }: AriaButtonProps & { variant?: Variant }) {
  return <AriaButton {...props} className={["button", `button-${variant}`, className].filter(Boolean).join(" ")} />;
}

export function Field({
  label,
  description,
  autoComplete,
  type = "text",
  inputMode,
  placeholder,
  ...props
}: TextFieldProps & {
  label: string;
  description?: string;
  autoComplete?: string;
  type?: string;
  inputMode?: "text" | "numeric";
  placeholder?: string;
}) {
  return (
    <TextField {...props} type={type} className="field">
      <Label>{label}</Label>
      <Input autoComplete={autoComplete} inputMode={inputMode} placeholder={placeholder} spellCheck={false} autoCapitalize="none" autoCorrect="off" />
      {description && <Text slot="description">{description}</Text>}
      <FieldError />
    </TextField>
  );
}

/** A message for the person: role=alert, so screen readers announce it. */
export function Alert({ tone = "error", children }: { tone?: "error" | "success" | "info" | "warning"; children: ReactNode }) {
  if (!children) return null;
  return (
    <div className={`alert alert-${tone}`} role={tone === "error" ? "alert" : "status"}>
      {children}
    </div>
  );
}

export function Divider({ children }: { children: ReactNode }) {
  return (
    <div className="divider" role="separator">
      <span>{children}</span>
    </div>
  );
}
