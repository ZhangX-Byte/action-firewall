package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ZhangX-Byte/action-firewall/sdk"
)

// The two endpoints of a service that applies actions.
func ExampleExecutor() {
	keys, err := sdk.NewKeys(os.Getenv("VOUCHER_CREDENTIAL_SECRET"), os.Getenv("VOUCHER_CREDENTIAL_SECRET_PREVIOUS"))
	if err != nil {
		log.Fatal(err)
	}
	execute, query, err := sdk.Executor{
		Keys:   keys,
		Ledger: sdk.NewMemoryLedger(), // a real service has it in its database
		Execute: func(ctx context.Context, e sdk.Execution) (any, error) {
			var arguments struct {
				Amount int `json:"amount"`
			}
			if err := json.Unmarshal(e.Arguments, &arguments); err != nil {
				return nil, sdk.Refuse("the arguments are unreadable")
			}
			if e.Target.ID == "cust_blocked" {
				return nil, sdk.Refuse("the customer is blocked")
			}
			// Send the voucher here.
			return map[string]any{"voucher": "V-1", "amount": arguments.Amount}, nil
		},
	}.Handlers()
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/execute", execute)
	http.Handle("/query", query)
	log.Fatal(http.ListenAndServe("127.0.0.1:9100", nil))
}

// The endpoint that tells the rules what the model must not decide.
func ExampleFactProvider() {
	facts, err := sdk.FactProvider{
		Token: os.Getenv("VOUCHER_FACT_TOKEN"),
		Lookup: func(ctx context.Context, q sdk.FactsRequest) (sdk.Facts, error) {
			if q.Target.ID != "cust_1" {
				return sdk.Facts{}, sdk.ErrNotFound
			}
			return sdk.Facts{Version: "42", Values: map[string]any{"customer_active": true}}, nil
		},
	}.Handler()
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/facts", facts)
	log.Fatal(http.ListenAndServe("127.0.0.1:9100", nil))
}

// The receiver of ACTION_FIREWALL_RESULT_WEBHOOK_URL.
func ExampleWebhookReceiver() {
	keys, err := sdk.NewKeys(os.Getenv("WEBHOOK_SECRET"), os.Getenv("WEBHOOK_SECRET_PREVIOUS"))
	if err != nil {
		log.Fatal(err)
	}
	results, err := sdk.WebhookReceiver{Keys: keys, Receive: func(ctx context.Context, m sdk.Message) error {
		var result sdk.ResultMessage
		if err := json.Unmarshal(m.Body, &result); err != nil {
			return err
		}
		// Store it by m.EventID, which may come again.
		log.Printf("%s is %s", result.ActionID, result.State)
		return nil
	}}.Handler()
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/results", results)
	log.Fatal(http.ListenAndServe("127.0.0.1:9100", nil))
}

// A caller submits an action and waits for what becomes of it.
func ExampleClient() {
	client, err := sdk.NewClient("https://firewall.example.com", os.Getenv("FIREWALL_TOKEN"), nil)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	status, err := client.Submit(ctx, sdk.Action{
		Tool:      sdk.Tool{Name: "send_voucher"},
		Target:    sdk.Target{Type: "customer", ID: "cust_1"},
		Arguments: map[string]any{"amount": 80, "reason": "late_delivery"},
	})
	if err != nil {
		log.Fatal(err)
	}
	if !status.Terminal {
		status, err = client.Wait(ctx, status.ActionID)
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		fmt.Println("no result yet:", status.State, status.ApprovalRoutes)
	case err != nil:
		log.Fatal(err)
	case status.State == sdk.StateSucceeded:
		fmt.Printf("done: %s\n", status.Result)
	default:
		fmt.Println("not done:", status.State, status.Reason)
	}
}

func ExampleRefuse() {
	err := sdk.Refuse("the customer is blocked")
	fmt.Println(err)
	// Output: refused: the customer is blocked
}
