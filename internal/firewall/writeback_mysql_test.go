package firewall

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"

	driver "github.com/go-sql-driver/mysql"
)

// cuttingProxy forwards to MySQL and, once armed with n, closes the connection
// instead of delivering the n-th answer after that. The statement behind that
// answer has run by then.
func cuttingProxy(t *testing.T, upstream string) (addr string, countdown *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	countdown = &atomic.Int64{}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = client.Close()
				continue
			}
			go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
			go func() {
				defer client.Close()
				defer server.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := server.Read(buf)
					if err != nil || (countdown.Load() > 0 && countdown.Add(-1) == 0) {
						return
					}
					if _, err := client.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), countdown
}

// The connection breaks between the commit of the result and its answer. The
// retry must recognize its own write in the row that MySQL really stored.
func TestWriteBackAfterALostAnswerFromMySQL(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		state staging.State
	}{
		{"succeeded", nil, staging.Succeeded},
		{"rejected", executor.ErrRejected, staging.Failed},
		{"unknown", executor.ErrUnknownResult, staging.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn := mysqltest.Database(t, "../../migrations")
			direct := openMySQL(t, dsn)
			cfg, err := driver.ParseDSN(dsn)
			if err != nil {
				t.Fatal(err)
			}
			addr, countdown := cuttingProxy(t, cfg.Addr)
			cfg.Net, cfg.Addr = "tcp", addr
			db, err := mysql.Open(context.Background(), cfg.FormatDSN())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			sent := 0
			r := newRig(t, execFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
				sent++
				countdown.Store(2) // 1: statement prepared, 2: statement executed
				return json.RawMessage(`{"status":"SUCCEEDED"}`), tc.err
			}), nil, nil)
			r.svc.store = mysql.New(db)
			sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
			if err != nil {
				t.Fatal(err)
			}
			if countdown.Load() != 0 {
				t.Fatal("the connection was never cut")
			}
			stored, err := direct.GetIntent(context.Background(), "acme", "act_db1")
			if err != nil {
				t.Fatal(err)
			}
			if stored.State != tc.state || stored.Version != 3 || sub.Intent.State != tc.state || sent != 1 {
				t.Fatalf("stored=%s version=%d returned=%s sent=%d", stored.State, stored.Version, sub.Intent.State, sent)
			}
			if len(r.events("action.executed")) != 1 || len(r.events("action.late_result")) != 0 {
				t.Fatal("the stored result is audited as lost")
			}
		})
	}
}
