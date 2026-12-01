# Case notes: claims about incidents, and what this package would do with them

ProofGate exists to answer one question about a sentence like "our networks were breached by AI-enabled
actors": **where is the evidence?** This file records public cases and the status this package assigns to
them, so that a real incident is never quoted as a verified fact.

## 2026-11-30 — Government of Canada, "AI-enabled" intrusion

**Claim, with author and date.** Office of the Chief Information Officer, Treasury Board of Canada
Secretariat, 30 November 2026: unauthorized activity was detected in government networks over the past
several weeks and "appears to be the result of malicious cyber threat actors using AI-enabled tools"; some
public-facing pages may go offline while patches are applied; affected parties will be notified.
Source: `canada.ca/en/treasury-board-secretariat/news/2026/11/statement-from-the-office-of-the-chief-information-officer-of-the-government-of-canada-on-cyber-threat-activity.html`, read 2026-12-01)

**What accompanies the claim.** Nothing this package can verify: no indicators, no sample, no log, no
statement that data was taken, no attribution. The separately reported Global Affairs Canada breach
(NEXCOL permit portal, identified 25 November, offline, restored 28 November) is described by the minister,
not documented.

**Status this package assigns.** `unverified` — not `refuted`, and not `confirmed`. The statement is a
first-party claim by the operator of the network; that is the strongest kind of claim about one's own
network, and it is still not an evidence bundle. Under the design rules, `unverified` is the correct floor
and it is what a reader should see next to the sentence.

**Why it matters for the product.** Three of the four failure modes this package reports are present in
the public discussion of this incident:

| discussion pattern | what ProofGate would require |
|---|---|
| "AI-enabled actors broke in" | the effect and the evidence: what executed, when, with which authorization |
| "some websites may go offline" | a receipt per state change, not a press line |
| "affected users will be notified" | the list of affected records, or the statement that it is not yet known |
| "similar incidents elsewhere" | a per-incident record; similarity is an assessment, not a measurement |

The lesson is not that the Canadian statement is wrong. It is that a statement with an author and a date
is a claim, and a claim without an evidence bundle stays `unverified` — which is exactly what this runtime
returns when no tool in a trajectory said `ok:true`.
