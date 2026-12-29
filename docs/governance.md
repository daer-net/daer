# daer governance

This charter covers control plane, routing policy and kernel integration. Existing commitments remain in force until explicitly amended.

## Authority

Project maintainers decide disputes and changes spanning delegated areas.
Record appointments, departures, delegations and revocations in an accessible
review, commit or decision. Identify the grantor, holder, scope and effective date.
A successor accepts the mandate and open obligations. Delegates decide only
within scope. Keep the current rule while authority or a conflict is unresolved.

## Principles

Keep one authoritative source for each rule. Separate decisions from implementation
and evidence. Match review and verification to impact and reversal cost. Check
behavior against reproducible tests and state their limits. Enforce durable
cross-component invariants mechanically and keep local contracts near the code.

## Decisions

Seek affected owners' review. Record who expressly approved the change, when,
why and on what evidence. Silence, merge access and passing tests confer no mandate.

Use an architecture decision record (ADR) when a contract requires one or
all three conditions apply.

- Reversal requires substantial rework or a breaking migration.
- The decision sets a subsystem boundary or system invariant.
- Discarded approaches or failure modes must remain visible to future maintainers.

Discuss alternatives and objections in one proposed ADR under `docs/adr/`.
Record the outcome there. Only accepted decisions bind their scope. Preserve
history and amend or supersede a decision through a later ADR. Record any
exception with the approving authority, owner, rationale, scope and expiry.
Amend conflicting decisions before granting an exception.

## Responsibilities

- [Using daer](index.md) covers user tasks, interfaces and explanations.
- [Decision records](adr/index.md).
- [Engineering](dev/index.md) routes contributions and incident reviews.
- [Standards](dev/standards/README.md) define verifiable engineering constraints.

## Amendments

Only maintainers can amend this charter under the rules already in force.
A proposal cannot authorize its own adoption. Record approval and the effective
date. Update affected standards, checks and links together. Editorial corrections
follow ordinary review.
