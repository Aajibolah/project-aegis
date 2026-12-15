# Dashboard walkthrough: from alarm to resolution

This page follows one situation through the dashboard from start to finish. The screenshots come from a running simulation (`aegisd daemon --simulate`), where the whole flow, including signing, was carried out for real. For what each part of the page means, see the [Dashboard tour](#/docs/dashboard-tour).

## 1. A real machine that is still learning

![A real Windows machine in dry run, still learning](./dashboard/16-real-machine-learning.png)

This is the dashboard on a real machine (a Windows computer in dry run, watching one folder), a few seconds after starting. Three things to notice:

- The badge says **Dry run**, so Aegis will only record what it would do.
- The two bars under the counters show the **learning** progress: 60 of 2,000 file events so far. Until a bar is full, the learned detector is not used for that kind of activity. Warning signs that do not need learning, such as decoy files, work right away.
- The only "process" is *host activity, program unknown*. On Windows and macOS the agent sees file changes but not which program made them. On Linux you would see real program names here.

## 2. Alarms arrive

![The whole dashboard after several simulated attacks](./dashboard/14-full-page.png)

Here several pretend attacks have run. Reading from the top: the counters show the open incidents, the Simulate panel (simulation only) lets you cause more, then come the **Incidents**, the **Processes** table and the **Audit stream**. The most recent and most serious incidents are at the top.

To decide what to do about an incident, read its row from left to right:

1. **The program** and who ran it.
2. **The tier.** *Alert* is a warning. *Network block* cuts the program's new connections. *Suspend* freezes it.
3. **The status.** *Dry run: nothing changed* means Aegis only said what it would do. *Contained* means it really did it. *Released* means an operator let it go.
4. **The score**, from 0 to 1.
5. **The last line**: the incident id, the time, and the latest note, including any **warning signs** such as `decoy_touched` or `egress_violation`. This is usually the quickest way to see *why*.

## 3. Deciding: release, approve, or leave it

You have three choices for each incident.

- **Leave it.** If it really is an attack, the program stays contained (or, in dry run, nothing was done and you should deal with the program yourself).
- **Release** when the program is fine this time but you are not sure about the future. It lets this one process go.
- **Approve program** when the program is always fine and keeps being flagged. Aegis stops watching that exact file.

Both buttons need a token signed with your operator key, because they make Aegis less strict. The signing command is shown in the dialog, ready to copy. Run it where your secret key is kept (not on the protected machine), then paste the result.

![After releasing one program and approving another](./dashboard/11-released-and-approved.png)

In this screenshot the top incident was **approved** ("released: the program was approved by a signed operator token") and the one below it was **released** ("released by signed operator token"). Both are greyed out and marked *Released*. The released one still offers **Approve program**, because release only let that one process go. The one at the bottom is still open.

## 4. Approved programs

![The approved programs list](./dashboard/12-approved-programs.png)

Approving adds the program to this list, with the start of its file hash. If the file changes, the approval stops applying and the program is watched again. **Watch again** removes an approval, and needs no signature, because it only makes Aegis stricter.

## 5. Checking what happened

![The audit stream with only notable events](./dashboard/13-audit-notable.png)

The **Audit stream** shows the latest events as Aegis judged them. The **Notable** switch hides quiet events so the interesting ones stand out. The last column is the score (or "learning" during warm-up). For the permanent record, use `aegisd audit show`, and check it has not been tampered with using `aegisd audit verify`.

## 6. When the dashboard cannot reach the daemon

![The disconnected banner](./dashboard/15-disconnected.png)

If the daemon stops or the network path to it drops, the dot turns red, "Disconnected" appears, and a banner says the page is showing the **last known state**. The numbers are then old. Nothing here changes any protection: containment that was already applied stays in place until it is released, even if the daemon is down. Start the daemon again and the page recovers on its own.

## Common questions about the dashboard

- **Why can't I click Release in a read-only way?** Because releasing is the one action that lowers protection. It always needs your signature.
- **Why is there no incident for a program I know did something odd?** The learned detector does not act on "merely unusual" behaviour, only on behaviour that carries a concrete sign (encrypted-looking writes, renames to odd extensions, beacon timing, a decoy touched). See [How it works](#/docs/how-it-works).
- **Does the dashboard send anything out?** No. It talks only to the daemon on your own machine. It has no analytics and loads nothing from other sites.
