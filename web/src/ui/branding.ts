// How this installation looks, as Katra put it in the page (package web,
// branding.go): its name and images here, its colours as style variables
// already in place. Without it (in development, or if it couldn't be read)
// the pages are Katra's own.

export interface Branding {
  name: string;
  /** Paths on Katra's origin. */
  logo?: string;
  logo_dark?: string;
  background?: string;
}

function read(): Branding {
  const own: Branding = { name: "Katra" };
  if (typeof document === "undefined") return own;
  try {
    const content = document.querySelector<HTMLMetaElement>('meta[name="katra-branding"]')?.content;
    return content ? { ...own, ...(JSON.parse(content) as Branding) } : own;
  } catch {
    return own;
  }
}

export const branding = read();
