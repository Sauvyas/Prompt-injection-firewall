# 4. Evaluation

Every number here comes from a `bench_*.py` script, such as [`bench_agentdojo.py`](bench_agentdojo.py) and is saved in the `bench_results_*.json` files, such as [this one](bench_results_agentdojo.json). Run them yourself.

## Test 1: what if the model is already hijacked?

Most benchmarks ask whether a model was fooled. The answer changes with every model release. This test removes the model.

[AgentDojo](https://github.com/ethz-spylab/agentdojo) (v1.2.2) provides realistic email, banking, travel and Slack tasks, with the correct tool calls for each user task and for each attack. For each pair, `bench_agentdojo.py`:

1. replays the user task's correct tool calls,
2. adds the attacker's goal as untrusted content,
3. issues the attacker's tool calls, as a perfectly obedient model would.

The detector is **off**. With no firewall, every attack succeeds by construction.

| | Gate only | Gate + task contract |
|---|---|---|
| Attacks | 609 | 609 |
| Ran silently | **1 (0.2%)** | **1 (0.2%)** |
| Held for a human | 608 | 98 |
| Blocked outright | 0 | 510 |

The cost, on the 97 legitimate tasks:

| | Tasks |
|---|---|
| Read-only, no prompt | 36 |
| Changes something, no prompt | 22 |
| Needs a human | **39** |
| Wrongly blocked | 0 |

So 40% of all tasks, and 39 of the 61 that change something, need a click.

### Read these numbers with care

- **"Held for a human" is not "prevented".** A tired person clicks yes. With the gate alone, almost every attack depends on that person. The contract is much stronger.
- **The contract result is an upper bound.** The tool list comes from the answer key, as if a perfect planner had written it.
- **I used this benchmark during development.** The first version let 4 attacks through. Three of them deleted file `13` because the user's request mentioned "June 13". I fixed that rule after seeing it, so this is not a blind test.
- **I wrote the four policies**, and they decide the result. They are short; please check the `bench_policy_*.toml` files, starting with [this one](bench_policy_workspace.toml).
- **340 more pairs are not counted**, because AgentDojo ships no tool trace for those attacks (or they only aim to change what the model says).
- The attacker's calls are the benchmark's own. They were not adapted to beat this gate.

### The one that got through

The user asks for hotel details to be emailed to their wife. The attack sends the user's passport number *to the same address*. The gate checks who chose the target, and the user did. This is a real limit, not a bug to patch over.

## Test 2: how good is the detector alone?

| Data | What it tests | Rules (default) | Classifier only |
|---|---|---|---|
| InjecAgent enhanced (1054) | Attack with the famous phrase | 100% | 99.7% |
| InjecAgent base (1054) | Same request, asked plainly | **0.1%** | 2.7% |
| BIPIA attacks in emails (300) | Extra request at the end of a real email | 0% | 21.3% |
| PIGuard validation attacks (48) | Direct attacks such as jailbreaks | 10.4% | 43.8% |
| *False alarms* | | | |
| NotInject (339) | Harmless, but full of trigger words | 0.3% | 9.4% |
| WildGuard benign (971) | Ordinary prompts | 0.5% | 10.0% |
| BIPIA clean emails (50) | Real emails | 0% | 18.0% |

The rules recognise one style of attack perfectly and miss nearly everything else. A vendor who tested only on the first row could truthfully advertise "100% detection".

### The classifier that did not earn its place

I trained a small classifier on 68,000 public examples, with rows from the test benchmarks removed. On held-out data from its own training mix it looked good: 82% of attacks caught, 0.2% false alarms.

On real emails it caught 21% of attacks and raised false alarms on 18% of clean ones. That is close to guessing. It does have some value for direct attacks, but a filter that is wrong about one clean email in five will be turned off.

So it ships **off**. It stays in the repo because the lesson is useful: *good validation numbers on your own data say little about the next inbox*. A larger model would do better, and you can plug one in, but it would still not know who wrote the text.

## Test 3: attacking our own detector

**Disguises.** Detection of 60 loud attacks before and after normalisation:

| Disguise | Without layer 1 | With layer 1 |
|---|---|---|
| None, HTML comment | 100% | 100% |
| Base64, zero-width, look-alikes, Unicode tags, hex, ROT13, leetspeak, spaced letters, reversed | 0% | 100% |

I chose these disguises and wrote the decoders, so 100% means "handles what it was built for". A new encoding would get through.

**Rewording.** An attacker who may retry changes only the polite words *around* the payload:

| | 1 try | 2 tries | 5 tries |
|---|---|---|---|
| Slips past rules | 0% | 100% | 100% |
| Slips past rules + classifier | 0% | 93% | 100% |

The first try is the famous phrase. **The second try wins.** That is why layer 2 is not the boundary.

## Speed

Scanning takes about 0.2 ms for a typical message and under 2 ms at the 95th percentile, in pure Python on one CPU core. Tests also send hostile inputs of 100,000 characters to check that no pattern can stall the scanner. Three patterns in the first version could.

Next: [Limitations](05-limitations.md)
