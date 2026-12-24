# The Go SDK

Package `sdk` connects a service that is written in Go. It checks what the gateway signs,
applies an action at most once and answers in exactly the formats that the gateway expects.
It needs only the standard library. For other languages the protocols are described in
[Action bundles](action-bundles.md#the-fact-endpoint-factsv2), and
[`conformance`](#trying-a-running-service) tests a service in any language.

```sh
go get github.com/ZhangX-Byte/action-firewall@v1.0.0
```

```go
import "github.com/ZhangX-Byte/action-firewall/sdk"
```

| You want to | Use |
| --- | --- |
| answer questions about a target (`facts.endpoint`) | `sdk.FactProvider` |
| apply permitted actions and say what became of them (`executor.endpoint`, `executor.query_endpoint`) | `sdk.Executor` with an `sdk.Ledger` |
| receive messages (`ACTION_FIREWALL_RESULT_WEBHOOK_URL`, `..._APPROVAL_WEBHOOK_URL`) | `sdk.WebhookReceiver` |
| submit actions and wait for them | `sdk.Client` |
| only check signatures, with handlers of your own | `Keys.VerifyExecution`, `Keys.VerifyQuery`, `Keys.VerifyMessage` |

[`examples/voucher-service`](../examples/voucher-service) is a complete service with a MySQL
database. The package has an example for each type (`go doc -all`).

## The bundle

The SDK speaks `facts/v2` and `exec/v2`, not `facts/v1`:

```yaml
facts:
  protocol: facts/v2
  endpoint: "https://vouchers.internal/facts"
  token_env: VOUCHER_FACT_TOKEN
executor:
  protocol: exec/v2
  endpoint: "https://vouchers.internal/execute"
  query_endpoint: "https://vouchers.internal/query"
  verifies_credential: true          # sdk.Executor does
  secret_env: VOUCHER_CREDENTIAL_SECRET
```

Token and secret have the same values in the service and in the gateway.

## Facts

```go
facts, err := sdk.FactProvider{
	Token: os.Getenv("VOUCHER_FACT_TOKEN"),
	Lookup: func(ctx context.Context, q sdk.FactsRequest) (sdk.Facts, error) {
		c, err := customers.Get(ctx, q.TenantID, q.Target.ID) // return sdk.ErrNotFound if there is none
		if err != nil {
			return sdk.Facts{}, err
		}
		return sdk.Facts{Version: c.Version, Values: map[string]any{"customer_active": c.Active}}, nil
	},
}.Handler()
```

- `Values` needs every fact that the definition requests. If one is missing the service logs
  its name and answers 500, and the gateway permits nothing.
- `Version` has to change when the target does. The execution gets it back.
- Set `ObservedAt` if the values come from a cache.

## Executions

```go
// The second one is empty, except while the secret is being replaced.
keys, err := sdk.NewKeys(os.Getenv("VOUCHER_CREDENTIAL_SECRET"), os.Getenv("VOUCHER_CREDENTIAL_SECRET_PREVIOUS"))
if err != nil {
	return err
}
// func sendVoucher(ctx context.Context, e sdk.Execution) (any, error)
execute, query, err := sdk.Executor{Keys: keys, Ledger: ledger, Execute: sendVoucher}.Handlers()
```

`Execute` is called at most once for each attempt. What it returns decides what the gateway
believes:

| Return | Means | The action becomes |
| --- | --- | --- |
| a result and no error | applied | `SUCCEEDED`, with the result |
| `sdk.Refuse("reason")` | nothing has happened and nothing will | `FAILED`, and may be submitted again |
| `sdk.ErrVersionConflict` | the same, because the target has changed since `FactVersion` | `FAILED`, `DOWNSTREAM_VERSION_CONFLICT` |
| any other error, or a panic | nobody knows | `UNKNOWN`. The key stays blocked until you or a reviewer resolve it |

Never refuse if you are not sure. After a refusal the action can be submitted again, and it
would be applied twice.

The handlers check the signature, the scope and the expiry, find out about repetitions, and
answer them with the first receipt. The context of `Execute` does not end when the gateway
hangs up; it ends when the credential expires, and after that nothing may be applied.

### The ledger

`sdk.Ledger` is what your service remembers about executions: one row for each tenant and
idempotency key. Implement its three methods in your database. `sdk.MemoryLedger` is for tests
only, since a restart would let every action happen again.

1. `Begin` stores a new record. Of two calls at the same time only one may get `true`, so let a
   primary key decide. A `REFUSED` record of another attempt with an earlier
   `ExpiresAt` is replaced; every other one stays.
2. `Finish` ends the record of this attempt if it is still `IN_PROGRESS`.
3. `Find` reads it.

Rows are never deleted while the gateway keeps the action.

**Commit the effect and the record together** if both are in the same database: `Execute`
changes the record to `APPLIED` in the transaction of the effect, on the condition that it is
still `IN_PROGRESS`, and rolls back if it is not. Then a crash leaves both or nothing, and a
record that is `IN_PROGRESS` after `ExpiresAt` can safely be changed to `REFUSED`.
[`mysql.go`](../examples/voucher-service/mysql.go) shows it.

If the effect is elsewhere, for example at a bank, such a record says that nobody knows. Ask the
bank and correct the record, or let a person resolve the action in the console.

## Webhooks

```go
results, err := sdk.WebhookReceiver{Keys: keys, Receive: func(ctx context.Context, m sdk.Message) error {
	var result sdk.ResultMessage
	if err := json.Unmarshal(m.Body, &result); err != nil {
		return err
	}
	return store(ctx, m.EventID, result) // the same EventID may come again
}}.Handler()
```

`keys` are made from `ACTION_FIREWALL_WEBHOOK_SECRET` here. An error makes the gateway send the message again. A wrong signature is answered with 401, and
the gateway gives such a message up at once. An `sdk.ApprovalMessage` contains tokens: whoever
has one can decide.

## Submitting actions

```go
client, err := sdk.NewClient("https://firewall.example.com", os.Getenv("FIREWALL_TOKEN"), nil)
status, err := client.Submit(ctx, sdk.Action{
	Tool:      sdk.Tool{Name: "send_voucher"},
	Target:    sdk.Target{Type: "customer", ID: "cust_1"},
	Arguments: map[string]any{"amount": 80, "reason": "late_delivery"},
})
if err == nil && !status.Terminal {
	status, err = client.Wait(ctx, status.ActionID)
}
```

- A denied action is no error: `State` is `REJECTED` and `Reason` has the code of the rule.
- Only `Terminal` says that a status is final. `UNKNOWN` is not: it may have been executed.
- `Wait` goes on until the action is final, also while people decide. Give `ctx` a deadline.
- After a lost connection submit the same action again. It is not executed twice, but returned
  with `Replayed`.
- An `*sdk.Error` has the `Code` of the gateway, for example `IDEMPOTENCY_CONFLICT`.

## Replacing a secret

Give `sdk.NewKeys` the new and the previous secret, restart the service, and only then change the
gateway. `Keys.IDs()` are the key ids that the gateway logs too. The whole procedure is in
[Rotating secrets](operations/rotate-secrets.md).

## Trying a running service

`action-firewall conformance` calls a service like the gateway does, with the same code, and
says what is right and what is wrong. The service can be written in any language.

**It really applies the action.** It sends two that have to be applied, and several that a
service has to refuse, but a broken one may apply those too. So it only starts with
`-this-is-a-test-system`.

```sh
export VOUCHER_FACT_TOKEN=... VOUCHER_CREDENTIAL_SECRET=...
action-firewall conformance -bundle actions/send_voucher \
  -target cust_1,cust_2 -arguments '{"amount":80,"reason":"late_delivery"}' -this-is-a-test-system
```

```text
tool       send_voucher 1 for tenant shop, credential key e69b06ce6f9eb75e
ok         facts: customer_active, reason_confirmed, version "1"
ok         facts: refused with a wrong token
ok         execution without a credential: refused with HTTP 401
WRONG      execution with an expired credential: applied
…
```

- `-facts-url`, `-execute-url` and `-query-url` replace the endpoints of the bundle, which
  usually are those of production.
- `-target` names targets that the action can be applied to. The second action takes the second
  one, for services that apply something only once per target.
- `-tenant` is needed if the bundle is for every tenant.
- With the variable of the previous secret set, it also checks that the service knows both.
- Without a bundle, give `-tool`, `-target-type`, `-tenant`, `-execute-url`, and `-query-url` and
  `-facts-url` with `-request-facts` if there are any. `-fact-token-env` and `-secret-env` name
  the variables then.

It tests wrong, missing, expired and misused credentials, a repeated request, a lost answer with
the same request right behind it, a query for something unknown, the shape of facts and answers,
and time limits. It cannot see how often your service has really acted: at the end it lists the
actions to look for. Exit code 0 means that nothing wrong was found, 1 that something is wrong, 2
that nothing was tested.

## Compatibility

From v1.0 on, everything that `sdk` exports keeps its name and its meaning until v2. Structs may
get new fields, so write their literals with field names. New states and error codes may appear.
The interface `Ledger` gets no new method.
