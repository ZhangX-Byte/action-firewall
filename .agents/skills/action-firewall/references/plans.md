# Local plans

Use one working directory per project. Start with `action-firewall inspect --json`. This is offline. A fresh directory has revision 0 and no actions. An unreadable plan is an error, never an empty project. Preserve the current revision, stable IDs, unrelated entries and associations. Use `--dir DIR` on every command for a different plan directory.

A proposal is a complete UTF-8 JSON document. This example shows the shape only. Replace all names and intentions with the user's own. If the user only wants a record, set record to true and omit rules and watches.

```json
{
  "version": 1, "revision": 0,
  "scenarios": [{"id":"s1","name":"Work area","actions":["a1"]}],
  "actions": [{
    "id":"a1","name":"User's operation","record":true,
    "rules":[{"id":"d1","when":"User's condition","decision":"approve","approver":"Named reviewer"}],
    "watches":[{"id":"w1","when":"User's alert condition","notify":["Chosen channel"]}]
  }]
}
```

- Use short stable ASCII IDs of letters, digits, underscores or hyphens. Both arrays may be empty. An action can belong to several scenarios. Give each action a short name in the user’s vocabulary. Scenarios and actions can include a plain-text `description` to preserve useful context separately from the name. Only include details the user wants to save.
- `tool` on an action is an optional exact gateway tool name. Leave it out for an unconnected action. Never guess a tool from the display name.
- `when` is the user's condition in plain language. Decision choices are allow, approve, deny and quarantine. Only approve takes an approver. A missing approver is unresolved. For a watch omit notify for a console-only alert. For either kind, record missing trusted data, an unknown channel or other blockers in `needs`, an array of short strings. Record only dependencies that the requested condition actually needs. Mark an inferred dependency as unverified. Do not substitute agent-provided claims for trusted facts.
- Keep credentials and URLs out. Never copy raw business records into a plan. Use stdin or a private temporary file for a proposal. Do not interpolate user text into shell commands. Never edit the saved plan in place.

## Preview and save

1. Run `action-firewall plan --json --file -` with the proposal on stdin. This includes structural validation. Check the `changes` entries and the two full versions. Explain additions, changes, removals and any reordering in plain language. A local validation says nothing about live enforcement. Skip an unchanged save.
2. After the user agrees to save this exact local change, run `action-firewall apply --json --confirm DIGEST --file -` with the same input and the digest returned as `confirm`. Check the response and re-read with inspect. On conflict, re-read and reconcile changes before showing another preview. Never replace a newer plan blindly.
3. For later updates, revise the existing plan. If they ask for an explanation only, stop before writing. Local approval to save never authorizes remote changes.

Ask for a channel only if the user wants external notifications, and for a reviewer only when approval is requested. If they give a complete instruction, use it without a questionnaire. Avoid invented historical counts. No history means no measured impact.
