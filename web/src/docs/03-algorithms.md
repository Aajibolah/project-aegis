# Algorithms and decision trees

This page explains how Aegis decides, in plain language first and with the numbers after. Everything here is what the code does today. Ideas that are not built yet are marked **planned**.

## The big picture: two questions

For every program, Aegis asks two separate questions.

1. **Is this unusual for this machine?** Answered by two small learning detectors.
2. **Does it show a concrete warning sign?** Answered by fixed rules.

Only when **both** are yes can a program be contained. Unusual without a warning sign is only watched. That is the main protection against false alarms: a new but harmless program (a game, a compiler, an installer) is unusual but shows no warning sign.

## Step 1: turn activity into four numbers

Each program gets a sliding window of its recent events (10 seconds of file activity, and a longer history for network). The window becomes four numbers between 0 and 1, where bigger means more attack-like. File activity and network activity each have their own four numbers and their own detectors.

**File activity**

| # | Number | Meaning |
|---|---|---|
| 1 | Average randomness | How random the written data is, on average. Encrypted and compressed data look random. |
| 2 | Work rate | How many file operations per second, on a log scale. |
| 3 | Encrypted-looking share | The share of writes whose randomness is above 7.2 bits per byte. |
| 4 | Destructive share | The share of operations that delete, or rename a file to an odd extension. |

Randomness is measured as Shannon entropy, in bits per byte (0 is a file of one repeated byte, 8 is perfectly random). Aegis samples up to **eight places** across a file, not just the start, so ransomware that encrypts only every few blocks behind a normal-looking header is still seen. It also checks whether the file's first bytes match its extension: a `.pdf` that is not a PDF counts as destroyed.

**Network activity**

| # | Number | Meaning |
|---|---|---|
| 1 | Connection rate | Connections per second, on a log scale. |
| 2 | Repeat share | The share of connections to the same address and port. |
| 3 | Regularity | How steady the timing is (see beacons below). |
| 4 | Uncommon-port share | The share of connections to ports other than the usual ones (80, 443, 22 and similar). |

## Step 2: the warning signs

These are fixed rules, written down so you can read and challenge them.

**Files are risky when either of these holds:**

- at least 3 encrypted-looking writes, and they are at least half of the program's writes; or
- at least 3 renames or writes that leave an odd extension, and they are at least 30% of its operations.

Deleting files **alone** is never a warning sign, because cleaning a build folder is everyday work.

**Network is risky when** the destination is outside the machine and either:

- the connections form a beacon (below), or
- there are at least 60 connections in the window and at least half use uncommon ports.

**Beacon detection.** A beacon is malware calling home on a timer. Aegis keeps 30 minutes of connection times per destination, grouped three ways (exact address and port, same host, same network), so rotating addresses and ports still add up. It takes the gaps between connections, finds the middle gap, and measures the share of gaps within 30% of it. A steady beacon scores 1.0, one with 40% jitter about 0.75, and random browsing about 0.2. Gaps shorter than 50 ms are treated as parallel connections, not a beacon. Beacons on port 443 are judged too, with stricter requirements because ordinary programs use it constantly.

## Step 3: the two detectors

Each model (file, network) has two detectors that look at the four numbers. The higher of their two answers is the program's score.

### Detector A: Half-Space Trees (the decision-tree detector)

This is the "decision tree" part of Aegis. It is an **anomaly forest**, from the paper *Fast Anomaly Detection for Streaming Data* (Tan, Ting and Liu, 2011).

How it works, simply:

- Build **25 trees**, each **8 levels deep**. Each level of a tree asks a yes/no question about one of the four numbers, for example "is the randomness above 0.43?". The question and the number are chosen at random once, when the tree is made. The tree is therefore a set of boxes carved out of the four-number space.
- While learning, each of the last **250 normal events** is dropped through every tree and counted in the box it lands in. Boxes where normal activity gathers get big counts.
- To judge a new event, drop it through the trees and read the count of the box it lands in. **A box where normal things happen has a high count. An attack lands in an empty box with a low count.** The count, weighted by how deep the box is, is the event's "mass".
- Aegis learns the average mass and its spread (with the same running-average tool as Detector B, below), and turns "how far below normal is this mass" into a score.

Why this kind of tree: it needs no examples of attacks, learns continuously as one pass over a stream, uses fixed small memory, and is fast enough to run on every event.

### Detector B: running average and spread

For each of the four numbers, Aegis keeps a running average and spread using Welford's method (an exact way to compute them one value at a time). For a new value it computes how many "standard deviations" above the average it is (the z-value). A floor of 0.08 on the spread stops a very flat history from making the detector hair-trigger or blind. Only values **above** normal count. The detector's answer is the largest z-value among the four numbers.

### Turning distances into a score

Both detectors produce a z-value. A fixed table converts it to the 0 to 1 score that the policy uses:

| z (std deviations) | 0 | 2 | 3 | 4.5 | 6 | 8 or more |
|---|---|---|---|---|---|---|
| score | 0 | 0.2 | 0.5 | 0.75 | 0.9 | 1.0 |

Values in between are interpolated in a straight line.

## Step 4: from score to action (the decision tree you can read)

```text
event from a program
│
├─ program is on the exempt list (full path, root-owned, hash matches)?  ─► ignore it
├─ file activity is inside an exempt folder?                              ─► ignore it
│
├─ detector still learning (fewer than 2,000 normal events seen)?
│    └─ learn from it unless it shows a warning sign ─► score 0, no action
│
└─ score = higher of the two detectors
     │
     ├─ no warning sign in the activity?  ─► score is capped at 0.49 (watch only)
     │
     ├─ score below 0.35   normal    ─► learn from it, streak resets to 0
     ├─ 0.35 to 0.49       grey zone ─► streak stays as it is
     └─ 0.50 or more       anomalous ─► streak + 1
           │
           └─ streak is 3 or more, and the score earns a higher tier than the program has?
                ├─ 0.50 to 0.74  ALERT          tell the operator (optionally block new connections)
                ├─ 0.75 to 0.89  NETWORK BLOCK  drop the program tree's new connections
                └─ 0.90 to 1.00  SUSPEND        freeze the whole program tree
```

Every threshold above is a setting in the [rules file](#/docs/configuration). The defaults are `benign_below = 0.35`, `tier1_at = 0.50`, `tier2_at = 0.75`, `tier3_at = 0.90`, `streak_threshold = 3`.

## Why these choices

- **Two detectors, not one.** The forest catches odd *combinations* of numbers that no single number shows. The averages catch one number going far out of range even when the forest has not seen enough to judge. Each covers the other's blind spot.
- **A streak of three.** A single odd event is common in normal use. Three in a row from the same program is much rarer. This trades a fraction of a second for far fewer false alarms.
- **Learning only from normal events.** An attacker cannot slowly teach Aegis that encryption is normal, because high-scoring events never update the baseline.
- **Readable rules for the final step.** The learning part says "unusual". The fixed warning signs and the tier table, which a person can read, decide whether to act. When Aegis freezes a program you can always see which rule was met.

## Honest limits

- The detectors have been tested on **imitation** behaviour (a ransomware sweep, a rename sweep, a beacon, a harmless spike), not on real malware. Real malware may behave differently, for instance by encrypting slowly or mimicking normal programs.
- A program that does only a little damage per minute, below the warning-sign rules, will not be contained.
- Aegis cannot protect files written before it first saw the attacking program, except through the [vault](#/docs/containment) once a program is flagged.

## Planned, not built

- **Supervised trees as a second opinion.** A gradient-boosted decision tree trained on labelled recordings of real attacks and real software, whose answer would be combined with the detectors above. It could catch known families sooner, and its splits are easy to explain. It needs a corpus of real samples, which is item 3 on the [roadmap](#/docs/roadmap).
- **More features.** Process lineage (a document reader starting a shell), extension-change patterns across folders, and shadow-copy deletion attempts.
- **Per-user and time-of-day baselines**, so activity that is normal at 2pm but not at 3am is judged differently.
