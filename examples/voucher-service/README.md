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
INSERT INTO customers (tenant_id, id, active, problems) VALUES ('shop', 'cust_1', TRUE, '["late_delivery"]');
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
