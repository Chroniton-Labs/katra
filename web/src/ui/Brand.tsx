// The installation's logo, or Katra's mark, and its name.

import { type Branding, branding } from "./branding";

function Mark({ src, className = "" }: { src?: string; className?: string }) {
  if (src) return <img className={`brand-logo ${className}`} src={src} alt="" />;
  return (
    <span className={`brand-mark ${className}`} aria-hidden="true">
      ◆
    </span>
  );
}

export function Brand({ of = branding }: { of?: Branding }) {
  return (
    <>
      {of.logo_dark ? (
        <>
          <Mark src={of.logo} className="on-light" />
          <Mark src={of.logo_dark} className="on-dark" />
        </>
      ) : (
        <Mark src={of.logo} />
      )}{" "}
      {of.name}
    </>
  );
}
