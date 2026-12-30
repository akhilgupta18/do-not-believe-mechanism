# Policy reference

Every field of a policy, and exactly how a decision is made. To write one, start with [Writing policies](guides/policies.md). Implementation: `packages/policy/src/evaluator.ts`.

## 1. Anatomy of a policy

```jsonc
{
  "name": "Engineering → source code",
  "effect": "allow",                 // allow | deny
  "mode": "enforce",                 // enforce | monitor (log-only)
  "enabled": true,
  "priority": 100,                   // lower first: the first satisfied allow grants, with its obligations; deny always wins
  "subjects": { "groups": ["grp_engineering"], "users": [], "roles": [], "everyone": false },
  "targets":  { "applications": ["app_gitlab"], "sensitivities": [], "all": false },
  "actions":  ["connect", "read", "write"],      // omitted = all actions
  "conditions": {
    "minAuthStrength": "mfa",        // none < password < mfa < phishing_resistant (= MFA and phishing-resistant)
    "device": "healthy",             // any < registered < healthy_or_warning < healthy
    "requireManagedDevice": true,
    "allowedCountries": ["DE", "US"], "blockedCountries": ["KP"],
    "timeWindow": { "days": [1,2,3,4,5], "startHour": 8, "endHour": 18, "timezone": "Europe/Berlin" },
    "maxRiskScore": 60,              // 0–100, from open risk signals
    "maxSessionAgeMinutes": 240,
    "allowUnmanagedViaIsolation": false   // low-sensitivity apps only
  },
  "obligations": { "readOnly": false, "browserIsolation": false }
}
```

## 2. Decision algorithm

1. **Platform pre-checks** produce an immediate `DENY`, before any policy is looked at:
   - `USER_DISABLED`: the person's account is disabled, or a guest's time is over or their sponsor hasn't confirmed;
   - `APP_NOT_PUBLISHED`: the app is not published;
   - `EMERGENCY_ONLY`: an [emergency account](outage.md#break-glass-access) opens only apps in [emergency mode](outage.md#emergency-mode), and this one is not.

   Connector health (`CONNECTOR_UNAVAILABLE`, which tells the user it is not their fault) is checked only once the user is known to be entitled, after steps 4–5, so non-entitled users never learn whether an app is up. The same goes for `RECENT_RECOVERY`: the person's authenticator app or passkeys were reset recently, and the app is high or critical. It opens again at the time shown, or when an administrator ends the waiting period (**Users → person → End now**).
2. Each enabled policy is checked for subject, target and action match, and its conditions are evaluated. **Allow** policies are first merged with the tenant's **sensitivity guardrails**, and the stricter value wins:

   | Sensitivity | Guardrail (default) |
   |---|---|
   | low | risk ≤ 90 |
   | medium | registered device, risk ≤ 80 |
   | high | MFA, healthy-or-warning device, risk ≤ 70 |
   | critical | phishing-resistant MFA, healthy **managed** device, risk ≤ 50 |

   **Guests** match an allow policy only by `users` or `groups`, never by `everyone` or `roles`; deny policies match them like anyone. A *restricted* guest (the default) always gets `BROWSER_ISOLATION`. On low and medium apps the guardrail's device requirement is then dropped; one written in the policy still counts.

   **Approved access requests** say who may open an app, not how. A grant has to meet one of the app's standing allow policies for the same kind of access, as they are at that moment: the person's own if one covers them, otherwise any. If the app has none, the guardrails remain.

   **In [emergency mode](outage.md#emergency-mode)** device requirements above "registered" drop to a registered device. Everything else still counts.

   **Removed in an access review:** for that person and app, allow policies are skipped, also a guest's own. Only access from an approved request still counts.
3. **Monitor-mode** policies are evaluated and recorded under `decision.monitor` (and audited as `policy.monitor_mismatch` when they disagree), but never change the outcome.
4. **Deny policies are mandatory requirements.** If a deny policy matches, access is denied unless *all* its conditions pass. A deny policy with no conditions blocks unconditionally (`EXPLICIT_DENY`). Deny overrides allow.
   **`actions` on SSH, databases and other direct connections.** Only `connect` exists there, and it can do everything. So a deny on any action blocks the connection, and an allow that lists other actions without `write` doesn't open it. For the same reason an allow with `readOnly` or `browserIsolation` lets nobody in there: neither can be kept on such a connection.
5. **Default deny.** No matching allow policy → `DENY / NOT_ENTITLED` ("You are not a member of a group that has access to this application.").
6. If any matching allow policy is fully satisfied, access is granted. When several are, the one with the lowest `priority` number (then by name) grants, and its obligations apply. Those obligations determine the outcome: `BROWSER_ISOLATION` > `ALLOW_READ_ONLY` > `ALLOW`. A read-only grant denies `write` and `admin` actions.
7. Otherwise, the engine explains the **closest** allow policy (the one with the fewest failed conditions) and converts its failures into the most helpful outcome:
   - only MFA missing → `REQUIRE_MFA`
   - only MFA or phishing-resistant auth missing → `REQUIRE_STEP_UP`
   - only device management missing → `REQUIRE_MANAGED_DEVICE`
   - anything else → `DENY`, whose primary code is the issue re-authentication cannot fix (location > risk > device > time > session age > auth)

**When the location is unknown.** DNB looks the country up itself, or your proxy says it ([Rules about countries](guides/policies.md#rules-about-countries)). Without either, `allowedCountries` refuses everyone, and `blockedCountries` blocks **nobody**: the decision says "Location unknown: the blocked-countries rule could not be checked". Saving such a rule on an installation without that setting shows a warning. If a place must never get in, use `allowedCountries`.

## 3. Outcomes

| Outcome | Meaning | Portal behaviour |
|---|---|---|
| `ALLOW` | Full access | Launch |
| `ALLOW_READ_ONLY` | GET/HEAD only through the proxy | Launch, writes rejected |
| `BROWSER_ISOLATION` | Allowed only via isolation (unmanaged device on a low-risk app, or a restricted guest) | Launch with obligation recorded: read-only, no caching, file downloads refused; can't be delegated to an agent (see threat model R8) |
| `REQUIRE_MFA` / `REQUIRE_STEP_UP` | Re-authenticate with a stronger factor | "Verify with MFA", "Verify with a passkey" or "Set up MFA", whichever works for the person |
| `REQUIRE_MANAGED_DEVICE` | Use a managed device | Link to device guidance |
| `DENY` | Not allowed | Reasons + remediation |

## 4. Explanations

Every decision includes:
- `reasons[]`: plain language, safe for end users ("Your device posture is unhealthy (failed: disk encryption).")
- `remediation[]`: concrete steps ("Enable disk encryption (FileVault / BitLocker), then re-run the device posture check.")
- `trace[]`: per-policy subject, target and condition results, for admins and auditors only. It is never returned by portal endpoints.
- `durationMs`: evaluation latency, also exported as `dnb_policy_evaluation_duration_seconds`

`explain(decision)` renders the canonical text stored in the audit log's `reason`:

```
Decision: DENY

Reason:
- Your device posture is unhealthy (failed: disk encryption).
- This app requires a phishing-resistant sign-in (security key or passkey).

Remediation:
- Enable disk encryption (FileVault / BitLocker), then re-run the device posture check.
- Sign in again using your security key or passkey.
- Contact IT if the issue persists.
```

## 5. Authoring policies

- **Templates:** standard workforce, sensitive (managed and healthy), privileged/admin, contractor browser-only, read-only, geo-block.
- **Plain English** (`POST /api/policies/parse`) is a deterministic grammar, not an LLM. It always shows "here's what I understood" and refuses unknown names rather than guessing:
  `Allow <groups|users|everyone> to access <apps | all apps | critical-sensitivity apps> [from managed] [healthy|compliant|registered devices] [with MFA | with security keys] [from DE, US | except from KP] [during business hours] [read-only] [in monitor mode]`, and `Block … [from KP | except from DE, AT]`
- **Simulation** (`POST /api/policies/simulate`): what-if for a user × app × device × auth strength × country × risk score, optionally with an unsaved draft.
- **Impact analysis** (`POST /api/policies/impact`): evaluates every active user × published app before and after a draft or deletion, and reports gained and lost access. One analysis evaluates at most `DNB_IMPACT_MAX_EVALUATIONS` pairs (20,000); larger tenants get a result marked `truncated` with a note in `assumptions`. The console requires a preview before saving changes to enforce-mode policies.
- **Safe rollout:** create a policy in `monitor` mode, watch `policy.monitor_mismatch` audit events, then switch it to `enforce`.

## 6. Rules for AI agents

Agents and people are never mixed in one policy. Agent policies use the same form with these fields:

| Field | Meaning |
|---|---|
| `subjects.agents`, `subjects.allAgents` | Which agents |
| `targets`, `actions` | Which apps. `read` is GET, HEAD and OPTIONS, `write` is everything else, `connect` is TCP |
| `conditions.apiRules` | Allowed `methods` and `pathPrefixes`. Allow rules match whole path segments, upper and lower case exactly. Deny rules match more: any case, any path that starts with the text (a deny on `/admin` also covers `/admin.json` and `/administrator`), and an encoded path (`/%61dmin`) like the plain one. They never allow TCP |
| `conditions.sourceIpRanges` | Networks it may call from, such as `10.40.0.0/16` |
| `conditions.timeWindow` | As for people |
| `conditions.delegatedOnly` | Only on behalf of a person |
| `obligations.readOnly` | No changes |
| `obligations.requestsPerMinute` | Its budget (default 600) |
| `obligations.logRequests` | `all` (default) or `writes` |
| `obligations.approval` | `writes`: the person the agent acts for [approves every change](guides/ai-agents.md#ask-before-each-change). Without a person it can only read; never TCP |
| `obligations.mcp` | On an MCP server: the tools it may call, with rules for their arguments ([AI agents](guides/ai-agents.md#mcp-servers-which-tools-with-which-values)) |

Critical apps are only reachable if a policy names them.

## 7. More examples

Payroll, strongest protection, office hours:
```json
{ "name": "Finance → Payroll", "effect": "allow", "subjects": { "groups": ["grp_finance"] },
  "targets": { "applications": ["app_payroll"] },
  "conditions": { "minAuthStrength": "phishing_resistant", "device": "healthy", "requireManagedDevice": true,
                  "timeWindow": { "days": [1,2,3,4,5], "startHour": 7, "endHour": 20, "timezone": "Europe/Berlin" } } }
```
An assistant that reads tickets for people:
```json
{ "name": "Support copilot → tickets", "effect": "allow", "subjects": { "agents": ["agt_…"] },
  "targets": { "applications": ["app_tickets"] },
  "conditions": { "apiRules": { "methods": ["GET"], "pathPrefixes": ["/api/tickets", "/api/search"] },
                  "sourceIpRanges": ["10.40.0.0/16"], "delegatedOnly": true },
  "obligations": { "requestsPerMinute": 120, "logRequests": "all" } }
```
Nobody from certain countries:
```json
{ "name": "Block embargoed locations", "effect": "deny", "subjects": { "everyone": true }, "targets": { "all": true },
  "conditions": { "blockedCountries": ["KP", "IR", "SY", "CU"] } }
```

## 8. OPA compatibility

The policy JSON is engine-agnostic. To delegate decisions to Open Policy Agent, export policies as data (`GET /api/policies`), send the `AccessContext` as `input`, and port `evaluate()` to Rego with the same deny-overrides, guardrail-merge and closest-policy semantics. The TypeScript evaluator remains the reference implementation and test oracle.
