// Package sdk connects a service to Action Firewall. It needs nothing but the standard
// library, and what it exports is covered by the compatibility promise from v1.0 on.
//
// For the service behind a tool there are
//
//   - [FactProvider], the endpoint that answers what the model must not decide (facts/v2),
//   - [Executor], the endpoints that apply a permitted action exactly once and tell later
//     what became of it (exec/v2), with a [Ledger] in the database of the service,
//   - [WebhookReceiver] for the messages of the gateway.
//
// For a caller there is [Client], which submits an action and waits for its result.
//
// docs/sdk.md has a guide, examples/voucher-service a complete service, and
// "action-firewall conformance" tries a running service.
package sdk
