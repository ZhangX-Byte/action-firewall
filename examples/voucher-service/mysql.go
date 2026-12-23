package main

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/ZhangX-Byte/action-firewall/sdk"
)

//go:embed schema.sql
var schema string

type mysqlStore struct{ db *sql.DB }

func openMySQL(ctx context.Context, dsn string) (*mysqlStore, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, errors.New("VOUCHER_DSN is no data source name of MySQL") // the cause may repeat the password
	}
	cfg.ParseTime, cfg.Loc = true, time.UTC
	cfg.ClientFoundRows = false // changed tells by the number of changed rows who was first
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	s := &mysqlStore{sql.OpenDB(connector)}
	for statement := range strings.SplitSeq(schema, ";\n") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return nil, errors.Join(err, s.db.Close())
		}
	}
	return s, nil
}

func (s *mysqlStore) customer(ctx context.Context, tenant, id string) (customer, error) {
	var c customer
	var version int64
	var problems []byte
	err := s.db.QueryRowContext(ctx, `SELECT version, active, problems FROM customers WHERE tenant_id = ? AND id = ?`, tenant, id).
		Scan(&version, &c.active, &problems)
	if errors.Is(err, sql.ErrNoRows) {
		return customer{}, sdk.ErrNotFound
	} else if err != nil {
		return customer{}, err
	}
	c.version = strconv.FormatInt(version, 10)
	return c, json.Unmarshal(problems, &c.problems)
}

// send is where the effect and its receipt become one: either both are committed or
// neither, whatever crashes.
func (s *mysqlStore) send(ctx context.Context, e sdk.Execution, amount int, reason string) (map[string]any, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// What the rules have seen has to be true still.
	var version int64
	err = tx.QueryRowContext(ctx, `SELECT version FROM customers WHERE tenant_id = ? AND id = ? FOR UPDATE`, e.TenantID, e.Target.ID).Scan(&version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err != nil || strconv.FormatInt(version, 10) != e.FactVersion {
		return nil, sdk.ErrVersionConflict
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO vouchers (tenant_id, customer_id, amount, reason, action_id) VALUES (?, ?, ?, ?, ?)`,
		e.TenantID, e.Target.ID, amount, reason, e.ActionID)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	result := map[string]any{"voucher": fmt.Sprintf("V-%d", id)}
	detail, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	n, err := changed(tx.ExecContext(ctx, `UPDATE executions SET state = ?, detail = ? WHERE tenant_id = ? AND idempotency_key = ? AND attempt_id = ? AND state = ?`,
		sdk.Applied, string(detail), e.TenantID, e.IdempotencyKey, e.AttemptID, sdk.InProgress))
	if err != nil {
		return nil, err
	}
	if n != 1 { // abandoned has closed it, so this must not happen any more
		return nil, sdk.Refuse("it took too long")
	}
	// If the commit fails nobody knows whether it has happened, and its error says so.
	return result, tx.Commit()
}

const duplicateEntry = 1062

func (s *mysqlStore) Begin(ctx context.Context, r sdk.Record) (sdk.Record, bool, error) {
	_, err := s.db.ExecContext(ctx, `INSERT INTO executions (tenant_id, idempotency_key, attempt_id, action_id, action_hash, expires_at, state) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.IdempotencyKey, r.AttemptID, r.ActionID, r.ActionHash, r.ExpiresAt.UTC(), sdk.InProgress)
	if err == nil {
		return r, true, nil
	}
	if failed := new(mysql.MySQLError); !errors.As(err, &failed) || failed.Number != duplicateEntry {
		return sdk.Record{}, false, err
	}
	if err := s.abandoned(ctx, r.TenantID, r.IdempotencyKey); err != nil {
		return sdk.Record{}, false, err
	}
	n, err := changed(s.db.ExecContext(ctx, `UPDATE executions SET attempt_id = ?, action_id = ?, action_hash = ?, expires_at = ?, state = ?, reason = '', detail = NULL
		WHERE tenant_id = ? AND idempotency_key = ? AND state = ? AND attempt_id <> ? AND expires_at < ?`,
		r.AttemptID, r.ActionID, r.ActionHash, r.ExpiresAt.UTC(), sdk.InProgress, r.TenantID, r.IdempotencyKey, sdk.Refused, r.AttemptID, r.ExpiresAt.UTC()))
	if err != nil {
		return sdk.Record{}, false, err
	}
	if n == 1 {
		return r, true, nil
	}
	current, found, err := s.find(ctx, r.TenantID, r.IdempotencyKey)
	if err == nil && !found {
		err = errors.New("the record of an execution has disappeared")
	}
	return current, false, err
}

func (s *mysqlStore) Finish(ctx context.Context, r sdk.Record) error {
	var detail any
	if len(r.Detail) > 0 {
		detail = string(r.Detail)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE executions SET state = ?, reason = ?, detail = ? WHERE tenant_id = ? AND idempotency_key = ? AND attempt_id = ? AND state = ?`,
		r.State, r.Reason, detail, r.TenantID, r.IdempotencyKey, r.AttemptID, sdk.InProgress)
	return err
}

func (s *mysqlStore) Find(ctx context.Context, tenantID, idempotencyKey string) (sdk.Record, bool, error) {
	if err := s.abandoned(ctx, tenantID, idempotencyKey); err != nil {
		return sdk.Record{}, false, err
	}
	return s.find(ctx, tenantID, idempotencyKey)
}

func (s *mysqlStore) find(ctx context.Context, tenantID, idempotencyKey string) (sdk.Record, bool, error) {
	r := sdk.Record{TenantID: tenantID, IdempotencyKey: idempotencyKey}
	var detail []byte
	err := s.db.QueryRowContext(ctx, `SELECT attempt_id, action_id, action_hash, expires_at, state, reason, detail FROM executions WHERE tenant_id = ? AND idempotency_key = ?`,
		tenantID, idempotencyKey).Scan(&r.AttemptID, &r.ActionID, &r.ActionHash, &r.ExpiresAt, &r.State, &r.Reason, &detail)
	if errors.Is(err, sql.ErrNoRows) {
		return sdk.Record{}, false, nil
	}
	r.Detail = detail
	return r, err == nil, err
}

// abandoned closes an execution that a crash has left behind, so that no person has to. This
// is right only because send commits the voucher together with the change of this row: if the
// row is still IN_PROGRESS there is no voucher, and after this change there will be none. A
// service with effects elsewhere cannot conclude that.
func (s *mysqlStore) abandoned(ctx context.Context, tenantID, idempotencyKey string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE executions SET state = ?, reason = 'abandoned' WHERE tenant_id = ? AND idempotency_key = ? AND state = ? AND expires_at < ?`,
		sdk.Refused, tenantID, idempotencyKey, sdk.InProgress, time.Now().Add(-time.Minute).UTC())
	return err
}

func changed(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
