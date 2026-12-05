# ADR-0027: Summaries count unknown severity apart

- Status: Accepted (2026-12-05)
- Date: 2026-11-28

## Context

A finding no data rates reads `unknown`, but the text and Markdown summaries, the webhook notification and the JSON `targets[].summary.low` count it as low. A reader sees low findings where nothing is known. On 2026-11-28 all 8 findings of `opensuse/leap:15.5` were shown as 8 low, and 21 of the 100 shown as low on `debian:12`.

## Options

1. Show `UNKNOWN n` apart in text and Markdown; keep `low` in the JSON and the notification as it is and add `unknown` beside it.
2. Take unknown out of the JSON `low` too. It changes the meaning of a field of the contract and needs a new schema version.
3. Leave it, documented as it is.

## Decision

Option 1.

- Text and Markdown: `LOW` counts the rated low findings, and `UNKNOWN n` appears only above zero.
- JSON and notification: `summary.low` keeps counting both; `summary.unknown`, present only above zero, says how many of `low` are unknown. Adding an optional field does not change `schema_version`.
- The host score and `--fail-on` do not change.

## Consequences

- The `LOW` of the text and Markdown output can be smaller than the `low` of the JSON for the same run, by the unknown count.
- A script that reads the summary line of the text output sees a new column when there is an unknown finding. The text output is not part of the contract.
