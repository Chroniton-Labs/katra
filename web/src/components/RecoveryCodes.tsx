import { useState } from "react";
import { Checkbox } from "react-aria-components";
import { Button, Page } from "./ui";

/** New recovery codes, shown once, with copy and download. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const text = `Katra recovery codes (${window.location.host})\nEach code works once.\n\n${codes.join("\n")}\n`;

  return (
    <Page
      title="Save your recovery codes"
      lead="If you lose your authenticator app, a recovery code and your password get you back in. This is the only time they're shown."
    >
      <ul className="codes" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="stack">
        <div className="row">
          <Button
            variant="secondary"
            className="grow"
            onPress={async () => {
              await navigator.clipboard.writeText(text);
              setCopied(true);
            }}
          >
            {copied ? "Copied" : "Copy"}
          </Button>
          <Button
            variant="secondary"
            className="grow"
            onPress={() => {
              const a = document.createElement("a");
              a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
              a.download = "katra-recovery-codes.txt";
              a.click();
              URL.revokeObjectURL(a.href);
            }}
          >
            Download
          </Button>
        </div>
        <Checkbox isSelected={saved} onChange={setSaved} className="checkbox">
          <span className="box" aria-hidden="true" />
          I've saved these codes somewhere safe
        </Checkbox>
        <Button isDisabled={!saved} onPress={onDone}>
          Continue
        </Button>
      </div>
    </Page>
  );
}
