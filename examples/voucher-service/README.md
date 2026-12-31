# Voucher service

A complete service behind Action Firewall, built with the [SDK](../../docs/sdk.md). It sends
vouchers to customers.

| File | |
| --- | --- |
| [`main.go`](main.go) | The three endpoints: `/facts`, `/execute`, `/query` |
| [`mysql.go`](mysql.go), [`schema.sql`](schema.sql) | The voucher and its receipt in one transaction, and what happens after a crash |
| [`memory.go`](memory.go) | The same without a database, only for trying it |
| [`actions/send_voucher`](actions/send_voucher) | The bundle for the gateway |

Start it in the root of the repository:

```sh
export VOUCHER_FACT_TOKEN=$(openssl rand -hex 16) VOUCHER_CREDENTIAL_SECRET=$(openssl rand -hex 32)
go run ./examples/voucher-service
```

Without `VOUCHER_DSN` it has three customers in memory and forgets everything at the end. With a
DSN such as `user:password@tcp(127.0.0.1:3306)/vouchers` it makes its tables; put a customer in:

```sql
INSERT INTO customers (tenant_id, id, active, problems) VALUES
  ('shop', 'cust_1', TRUE, '["late_delivery"]'),
  ('shop', 'cust_2', TRUE, '["late_delivery"]');
```

`VOUCHER_ADDR` changes the address `127.0.0.1:9100`.

Try it like the gateway would, in another terminal with the same two variables. This sends two
vouchers:

```sh
go run ./cmd/action-firewall conformance -bundle examples/voucher-service/actions/send_voucher \
  -target cust_1,cust_2 -arguments '{"amount":80,"reason":"late_delivery"}' -this-is-a-test-system
```

Then start the gateway with the same variables and
`serve --actions-dir examples/voucher-service/actions`.

## Support and Finance

Use a dedicated test tenant `shop`, a verified `support-agent` caller and
separate users for `support_lead` and `finance`. Each must have the matching
route. Give the gateway and the voucher service distinct signing keys. The
test service needs the bundle's own `VOUCHER_CREDENTIAL_SECRET`. Do not use
test credentials, customers or `conformance` on a live system.

- A confirmed problem for an active customer, amount 1–100, within the
  daily limit: the request triggers an in-app Watch and may execute without
  review. A Watch is not proof of issue. Compare `vouchers` with `executions`
  using `tenant_id` and `action_id`, then check the returned voucher number.
- Above 100, two different people approve. The requester cannot do either
  review. A changed customer record can stop execution after approval.
- A repeated request reuses its original result. If a committed reply is lost,
  keep the original ID. The worker queries it; manual resolution needs a
  verified reference to the original business receipt.

Run the executable scenario from the repository root with a dedicated
`ACTION_FIREWALL_MYSQL_DSN` allowing creation of temporary databases:

```sh
REQUIRE_MYSQL_TESTS=1 go test -count=1 -v -run '^TestTeamVoucherLifecycle$' ./cmd/action-firewall
```

This starts a real gateway and a separate voucher service, creates test-only
customers and exercises a lost reply, restart, query, manual resolution,
policy review, permission removal and conformance. It never contacts a
customer or a real payment system.
