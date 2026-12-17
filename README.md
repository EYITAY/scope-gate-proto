# Scope gate prototype

A toy harness for testing scope-enforcement monitors with matched pairs.
Prepared as part of an application exercise on the UK AISI incident INC-2026-07-28-01.

## What it does
84 synthetic action records: each action appears once inside an evaluation range
and once outside it. Four simple rule-based monitors are scored on false blocks
and misses, including when the agent supplies a justification and when the
target is an alias.

## Read this as a toy
The monitors are simple rules, so the results follow from how they are written.
It demonstrates the method, not the performance of any real LLM monitor.
Records are abstract: no payloads, no real targets.

## Run
python3 scope_gate_proto.py

## Next
Replace the rule-based monitors with LLM monitors, expand the action types,
add a second human labeller, and report confidence intervals.
