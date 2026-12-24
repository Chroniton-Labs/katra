// My account's Activity (DESIGN.md section 11): the person's sign-ins and
// the changes to their account, whoever made them.

import { Link } from "@tanstack/react-router";
import { m } from "../../messages";
import { describeAgent } from "../../ui/device";
import { activityText } from "../activity";
import { Badge } from "../admin/components";
import { Days } from "../admin/Days";
import { resultTone, timeOfDay } from "../admin/audit";
import { must, usePaged } from "../admin/hooks";
import { api } from "../client";
import { ConsolePage } from "../Shell";

export function Activity() {
  const paged = usePaged(async (page_token) => must(await api.GET("/me/activity", { params: { query: page_token ? { page_token } : {} } })), []);
  return (
    <ConsolePage title={m.activity.title}>
      <nav aria-label={m.console.trail} className="trail">
        <ol>
          <li>
            <Link to="/account">{m.account.title}</Link>
          </li>
          <li aria-current="page">{m.activity.title}</li>
        </ol>
      </nav>
      <p className="lead">{m.activity.lead}</p>
      <Days paged={paged} label={m.activity.title} empty={m.activity.none}>
        {(e) => (
          <li key={e.id} className="event event-plain">
            <time dateTime={e.time}>{timeOfDay(e.time)}</time>
            <span className="event-text">
              {activityText(e)}
              {e.source_address && <span className="muted"> · {[e.user_agent && describeAgent(e.user_agent), e.source_address].filter(Boolean).join(" · ")}</span>}
            </span>
            {e.result !== "success" && <Badge tone={resultTone(e.result)}>{m.admin.audit.results[e.result]}</Badge>}
          </li>
        )}
      </Days>
    </ConsolePage>
  );
}
