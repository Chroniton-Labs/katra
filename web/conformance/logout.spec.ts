import { definePlan } from "./harness";
import { logoutEnabled, logoutPlan } from "./plans";

definePlan(logoutPlan, logoutEnabled(process.env), "KATRATEST_CONFORMANCE_LOGOUT=0");
