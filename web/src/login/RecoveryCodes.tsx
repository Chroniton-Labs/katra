import { m } from "../messages";
import { Page } from "../ui/components";
import { RecoveryCodeList } from "../ui/RecoveryCodes";

/** New recovery codes on a page of their own, shown once. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <Page title={m.recoveryCodes.title} lead={m.recoveryCodes.lead}>
      <RecoveryCodeList codes={codes} onDone={onDone} />
    </Page>
  );
}
