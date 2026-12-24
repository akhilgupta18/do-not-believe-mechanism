# Writing policies

A policy says who may open what, and under which conditions. Nothing is allowed until a policy allows it.

You need the *security admin* or *super admin* role. App owners can [ask for a policy](application-owners.md#3-ask-for-access-rules).

## Write one

**Policies → New policy.** The quickest way is a sentence:

![A rule written as a sentence, and what DNB understood](../images/policy-in-plain-english.png)

1. Type it and click **Translate**. DNB shows what it understood and refuses names it doesn't know. It follows fixed patterns and doesn't guess.
2. Click **Use this**, and adjust the fields if you like.
3. **Simulate** it for a real person. Also try someone who should *not* get in.
4. **Preview impact** shows who gains and who loses access, across all people and apps.
5. Save.

Not sure? Save it in **monitor mode**. DNB then records what the rule would do without applying it. Look for `policy.monitor_mismatch` in the audit log, and switch to *enforce* when you are satisfied.

## Sentences it understands

```text
Allow <groups, people or everyone> to access <apps, all apps or critical apps>
  [from managed] [healthy | compliant | registered devices]
  [with MFA | with security keys]
  [from DE, US] [during business hours] [read-only] [in monitor mode]
```

*During business hours* is Monday to Friday, 8:00 to 18:00 **UTC**. Change the hours and the time zone in the form below the sentence.

A sentence that starts with *Block* can name countries, but not hours, devices or sign-in: those would say when access stays possible. Write such a rule as *Allow …*.

Country codes are two capital letters (`from DE`). A lower-case one (`from de`) is not taken for a country. DNB says what it didn't use; **Use this** then fills the form without that part, and the hint stays on the page until you have checked it.

## Recipes

| You want | Write or choose |
|---|---|
| Start without registering devices | *Allow Pilot to access Wiki with MFA*, for low-sensitivity apps only |
| A team opens its tools | *Allow Engineering to access GitLab from healthy devices with MFA* |
| Payroll only with the strongest protection | Mark the app **critical**, then *Allow Finance to access Payroll during business hours*, and set your time zone. The level adds passkeys and managed devices by itself |
| Contractors may only read the wiki | *Allow Contractors to access Team Wiki read-only* |
| Contractors with their own laptop | The template *Contractor browser-only access*, for low-sensitivity apps. They don't need to register it: any computer works after an MFA sign-in, with read-only access and without file downloads (what a page shows can still be copied) |
| Nobody from certain countries | The template *Block high-risk locations*. It needs a [country header](../configuration.md#traffic-and-proxies) from your proxy |
| Nobody at all for now | A policy with the effect **deny** and no conditions. Deny always wins |

## How DNB decides

1. The app's **sensitivity** adds minimum requirements to every rule. A rule can be stricter, never weaker. [The levels](../how-it-works.md#the-ideas-behind-the-rules).
2. A matching **deny** rule blocks, unless all the conditions written in it are met.
3. If one **allow** rule is fully met, access is granted. If several are, the one with the lowest priority number counts, including its *read-only* setting.
4. Otherwise the answer is no. The person sees the reasons from the rule they came closest to meeting.

Changes apply to apps that are already open, on the next click.

## Good habits

- Write rules for **groups**, not people. Joiners and leavers then need no rule changes.
- Let **sensitivity** do the heavy lifting, and keep rules short.
- Before a big change, use **Preview impact**. After it, watch **Overview → Top denial reasons**.
- Avoid *all apps* for anything but deny rules.

Every field, outcome and special case: [Policy reference](../policy-model.md). Rules for software instead of people: [AI agents](ai-agents.md).
