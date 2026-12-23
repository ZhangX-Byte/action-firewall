package loadgen

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	driver "github.com/go-sql-driver/mysql"
)

// MySQLTools is a Copier that uses mysqldump, mysql and, for a point in time,
// mysqlbinlog, like docs/operations/backup-restore.md.
type MySQLTools struct {
	DSN         string
	Dir         string // for the dump
	PointInTime bool   // needs REPLICATION SLAVE, REPLICATION CLIENT and RELOAD

	from, to position
}

type position struct {
	file string
	at   uint64
}

// run starts a program with the address and the password of the DSN. The password goes
// through the environment, so that no list of processes shows it.
func (m *MySQLTools) run(ctx context.Context, in, out *os.File, program string, args ...string) error {
	cfg, err := driver.ParseDSN(m.DSN)
	if err != nil {
		return errors.New("the DSN cannot be read")
	}
	host, port, err := net.SplitHostPort(cfg.Addr)
	if cfg.Net != "tcp" || err != nil {
		return errors.New("the MySQL programs need a DSN with tcp(host:port)")
	}
	cmd := exec.CommandContext(ctx, program, append([]string{"--no-defaults", "--protocol=TCP", "--host=" + host, "--port=" + port, "--user=" + cfg.User}, args...)...)
	cmd.Env = append(os.Environ(), "MYSQL_PWD="+cfg.Passwd)
	var problem bytes.Buffer
	cmd.Stderr = &problem
	if in != nil {
		cmd.Stdin = in
	}
	if out != nil {
		cmd.Stdout = out
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", program, err, strings.TrimSpace(problem.String()))
	}
	return nil
}

func (m *MySQLTools) database() string {
	cfg, err := driver.ParseDSN(m.DSN)
	if err != nil {
		return ""
	}
	return cfg.DBName
}

func (m *MySQLTools) dump() string { return filepath.Join(m.Dir, "backup.sql") }

func (m *MySQLTools) Backup(ctx context.Context) error {
	out, err := os.OpenFile(m.dump(), os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	args := []string{"--single-transaction", "--quick", "--hex-blob", "--no-tablespaces", "--set-gtid-purged=OFF", "--default-character-set=utf8mb4"}
	if m.PointInTime {
		args = append(args, "--source-data=2")
	}
	if err := m.run(ctx, nil, out, "mysqldump", append(args, m.database())...); err != nil {
		return err
	}
	raw, err := os.ReadFile(m.dump())
	if err != nil {
		return err
	}
	// mysqldump ends with this line only if it got to the end.
	if !bytes.Contains(raw[max(0, len(raw)-200):], []byte("-- Dump completed")) {
		return errors.New("the dump is not complete")
	}
	if m.PointInTime {
		m.from, err = dumpPosition(raw)
	}
	return err
}

var sourceData = regexp.MustCompile(`(?m)^-- CHANGE (?:REPLICATION SOURCE TO SOURCE|MASTER TO MASTER)_LOG_FILE='([^']+)', (?:SOURCE|MASTER)_LOG_POS=(\d+);`)

func dumpPosition(dump []byte) (position, error) {
	found := sourceData.FindSubmatch(dump)
	if found == nil {
		return position{}, errors.New("the dump does not name a position of the binary log")
	}
	at, err := strconv.ParseUint(string(found[2]), 10, 64)
	return position{string(found[1]), at}, err
}

func (m *MySQLTools) Point(ctx context.Context) error {
	db, err := server(ctx, m.DSN)
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SHOW BINARY LOG STATUS")
	if err != nil { // before 8.4
		rows, err = db.QueryContext(ctx, "SHOW MASTER STATUS")
	}
	if err != nil {
		return err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	if len(columns) < 2 || !rows.Next() {
		return errors.Join(errors.New("the server writes no binary log"), rows.Err())
	}
	into := []any{&m.to.file, &m.to.at}
	for range columns[2:] {
		into = append(into, new(sql.RawBytes))
	}
	return rows.Scan(into...)
}

// logFiles are those from the backup to the point in time.
func (m *MySQLTools) logFiles(ctx context.Context) (files []string, err error) {
	db, err := server(ctx, m.DSN)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SHOW BINARY LOGS")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		into := []any{&name}
		for range columns[1:] {
			into = append(into, new(sql.RawBytes))
		}
		if err := rows.Scan(into...); err != nil {
			return nil, err
		}
		if name == m.from.file || len(files) > 0 && files[len(files)-1] != m.to.file {
			files = append(files, name)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(files) == 0 || files[len(files)-1] != m.to.file {
		return nil, fmt.Errorf("the binary logs from %s to %s are not all there", m.from.file, m.to.file)
	}
	return files, nil
}

func (m *MySQLTools) Restore(ctx context.Context) error {
	if err := m.load(ctx, m.dump()); err != nil || !m.PointInTime {
		return err
	}
	files, err := m.logFiles(ctx)
	if err != nil {
		return err
	}
	name := filepath.Join(m.Dir, "changes.sql")
	out, err := os.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = m.run(ctx, nil, out, "mysqlbinlog", append([]string{"--read-from-remote-server", "--skip-gtids", "--database=" + m.database(),
		fmt.Sprintf("--start-position=%d", m.from.at), fmt.Sprintf("--stop-position=%d", m.to.at)}, files...)...)
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	return m.load(ctx, name)
}

func (m *MySQLTools) load(ctx context.Context, file string) error {
	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	return m.run(ctx, in, nil, "mysql", "--binary-mode", "--default-character-set=utf8mb4", m.database())
}
