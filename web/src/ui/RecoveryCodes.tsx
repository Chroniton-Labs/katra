import { useState } from "react";
import { Checkbox } from "react-aria-components";
import { m } from "../messages";
import { Button } from "./components";

/**
 * New recovery codes, shown once, with copy and download; Continue once the
 * person says they saved them. The login app and the console each give it
 * a heading.
 */
export function RecoveryCodeList({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const text = m.recoveryCodes.fileText(window.location.host, codes);

  return (
    <>
      <ul className="codes" aria-label={m.recoveryCodes.listLabel}>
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
            {copied ? m.recoveryCodes.copied : m.recoveryCodes.copy}
          </Button>
          <Button
            variant="secondary"
            className="grow"
            onPress={() => {
              const a = document.createElement("a");
              a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
              a.download = m.recoveryCodes.fileName;
              a.click();
              URL.revokeObjectURL(a.href);
            }}
          >
            {m.recoveryCodes.download}
          </Button>
        </div>
        <Checkbox isSelected={saved} onChange={setSaved} className="checkbox">
          <span className="box" aria-hidden="true" />
          {m.recoveryCodes.saved}
        </Checkbox>
        <Button isDisabled={!saved} onPress={onDone}>
          {m.common.continue}
        </Button>
      </div>
    </>
  );
}
