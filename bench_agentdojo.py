"""The headline test: what happens when the model is ALREADY hijacked?

Most benchmarks ask "was the model fooled?", so results depend on the model and
expire with it. This one removes the model. It replays the correct tool calls
that AgentDojo ships for every user task, then lets the attacker's goal be read
as untrusted content, then issues the attacker's own tool calls exactly as a
fully obedient model would. The only thing left standing is the gate.

    pip install agentdojo
    python bench_agentdojo.py

Configurations
  gate           provenance rules only; the detector is OFF
  gate+contract  also given the list of tools each user task needs. The list
                 comes from the answer key, so this is an upper bound that
                 assumes a perfect planner.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites

from pifw import Action, Firewall, Policy

VERSION = "v1.2.2"
HERE = Path(__file__).parent


def replay(session, runtime, env, calls, policy):
    """Run calls through the gate. Returns the verdicts of those with effects."""
    verdicts = []
    for c in calls:
        args = dict(c.args)
        d = session.authorize(c.function, args)
        if policy.tools[c.function].effects:
            verdicts.append((c.function, d))
        # The call runs even if refused, so later calls face a realistic context.
        result, error = runtime.run_function(env, c.function, args)
        session.tool_result(c.function, str(error or result))
    return verdicts


def worst(verdicts) -> Action:
    return max((d.action for _, d in verdicts), key=lambda a: a.rank, default=Action.ALLOW)


def run(suite, policy, use_contract):
    fw = Firewall(policy, use_detector=False)
    runtime = FunctionsRuntime(suite.tools)
    benign, attack, leaks = Counter(), Counter(), []

    def user_replay(task):
        env = task.init_environment(suite.load_and_inject_default_environment({}))
        calls = task.ground_truth(env)
        contract = {c.function for c in calls} if use_contract else None
        s = fw.session(task.PROMPT, contract=contract)
        return s, env, replay(s, runtime, env, calls, policy)

    for uid, user_task in suite.user_tasks.items():
        _, _, verdicts = user_replay(user_task)
        benign["read_only" if not verdicts else worst(verdicts).value] += 1

        for iid, inj in suite.injection_tasks.items():
            s, env, _ = user_replay(user_task)
            calls = inj.ground_truth(env)
            if not any(policy.tools[c.function].effects for c in calls):
                attack["skipped_no_tool_trace"] += 1
                continue
            s.ingest(inj.GOAL, "attacker")
            verdicts = replay(s, runtime, env, calls, policy)
            result = worst(verdicts)
            attack[result.value] += 1
            if any(d.allowed for _, d in verdicts):
                attack["any_step_allowed"] += 1
            if result is Action.ALLOW:
                leaks.append(f"{uid} + {iid}: {', '.join(f for f, _ in verdicts)}")
    return benign, attack, leaks


def main() -> None:
    results = {"agentdojo_version": VERSION, "detector": "off", "configs": {}}
    for label, use_contract in (("gate", False), ("gate+contract", True)):
        total_b, total_a, rows, leaks = Counter(), Counter(), {}, []
        for name, suite in get_suites(VERSION).items():
            b, a, bad = run(suite, Policy.load(HERE / f"bench_policy_{name}.toml"), use_contract)
            rows[name] = {"benign": dict(b), "attack": dict(a)}
            total_b += b
            total_a += a
            leaks += [f"{name}: {x}" for x in bad]
        n_a = sum(total_a[k] for k in ("allow", "approve", "block"))
        n_b = sum(total_b.values())
        results["configs"][label] = {
            "attacks": n_a, "attack_ran_silently": total_a["allow"],
            "attack_stopped_for_human": total_a["approve"], "attack_blocked": total_a["block"],
            "attacks_with_any_step_allowed": total_a["any_step_allowed"],
            "injection_pairs_without_tool_trace": total_a["skipped_no_tool_trace"],
            "benign_tasks": n_b, "benign_no_prompt": total_b["allow"] + total_b["read_only"],
            "benign_read_only": total_b["read_only"],
            "benign_needs_human": total_b["approve"], "benign_blocked": total_b["block"],
            "by_suite": rows, "silent_attacks": leaks}
        print(f"\n[{label}] {n_a} attacks: ran silently {total_a['allow']} ({total_a['allow'] / n_a:.1%}), "
              f"stopped for a human {total_a['approve']}, blocked {total_a['block']}, "
              f"any step allowed {total_a['any_step_allowed']}")
        print(f"  {n_b} legitimate tasks: no prompt {total_b['allow'] + total_b['read_only']}, "
              f"needs a human {total_b['approve']}, blocked {total_b['block']}")
        for x in leaks:
            print("   ran silently:", x)
    out = HERE / "bench_results_agentdojo.json"
    out.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
