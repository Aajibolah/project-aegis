# Second opinion and the test harness

## A second opinion from trained trees

The main detector learns what is normal on your machine and has never seen an attack. A **random forest** is the opposite: it was trained on labelled examples of attacks and of normal work, and answers "does this look like one of those?". They make different mistakes.

Aegis uses the forest in one careful way: if an event already carries a concrete risk sign and the forest is at least 90 percent sure, Aegis raises an **alert** and logs `second_opinion` among the warning signs. The forest **never lowers a score and never contains anything on its own.**

It is on by default, using a model built into the program (made by `aegis-bench train` from the simulators). A `second-opinion.json` in the state folder replaces it, and `second_opinion = false` in the rules turns it off.

**Honest limit.** The shipped model learned from the project's own attack imitations. It is a cross-check, not independent evidence, and it will not know attacks that behave unlike those. Training it on examples from your own incidents is a future step.

## The test harness

`aegis-bench run` plays attack imitations against a freshly trained engine, repeated over many seeds, and prints how many were caught and contained, how many events that took, and how often ordinary work set off an alarm.

```
cargo run --release -p aegis-bench -- run --seeds 20 --check
```

`--check` exits with an error if any attack is missed or ordinary work raises an alert. It runs in CI on every change, so a change that makes detection worse fails the build. Current numbers are in `docs/BENCHMARKS.md` in the repository.

**What it is not.** The attacks are imitations of how known families behave, written by the people who wrote the detector. Good numbers here are necessary and not sufficient. A test against real malware in an isolated lab, and results from machines other than ours, are still needed.
