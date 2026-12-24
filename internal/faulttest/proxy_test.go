package faulttest

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	driver "github.com/go-sql-driver/mysql"
)

// proxy stands between one process and MySQL. It reads the commands of the client,
// so it can break the connection at an exact point of a transaction.
type proxy struct {
	target string
	ln     net.Listener
	closed chan struct{}
	all    sync.WaitGroup

	mu     sync.Mutex
	faults []*fault
	wrong  []string // breaches of the lock order
	hung   bool     // whatever comes is lost
	conns  map[net.Conn]bool
	inside map[net.Conn]bool // those in a transaction that MySQL knows of
}

// fault happens once, at the first command that contains at in a transaction that
// has sent all the texts of sent, the command itself included.
type fault struct {
	sent []string
	at   string
	// nth, if not 0, asks for the nth statement of the transaction instead of a text.
	nth int
	// skip lets that many such commands pass first.
	skip int
	// wait only delays the command, until it is closed. Nothing breaks then.
	wait <-chan struct{}
	// after lets MySQL carry the command out. Only its answer is lost.
	after bool
	// freeze keeps the connection open but silent, until the process is killed. The
	// default is to cut it.
	freeze bool
	// vanish does not even tell MySQL that the process is gone, as if its host had
	// lost power.
	vanish bool
	hit    chan struct{} // closed when it happens
	// statements are those of the transaction until then, for whoever has seen hit.
	statements []string
}

func newProxy(t *testing.T, dsn string) *proxy {
	t.Helper()
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{target: cfg.Addr, ln: ln, closed: make(chan struct{}), conns: map[net.Conn]bool{}, inside: map[net.Conn]bool{}}
	p.all.Go(func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			p.all.Go(func() { p.serve(client) })
		}
	})
	t.Cleanup(func() {
		close(p.closed)
		_ = ln.Close()
		p.cutAll()
		p.all.Wait()
		for _, statement := range p.wrong {
			t.Errorf("locked after an action, against the lock order: %s", statement)
		}
	})
	return p
}

// dsn is the given one, but through the proxy.
func (p *proxy) dsn(t *testing.T, dsn string) string {
	t.Helper()
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Addr = p.ln.Addr().String()
	return cfg.FormatDSN()
}

func (p *proxy) add(f fault) *fault {
	f.hit = make(chan struct{})
	p.mu.Lock()
	defer p.mu.Unlock()
	p.faults = append(p.faults, &f)
	return &f
}

func (p *proxy) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.faults = nil
}

func (p *proxy) take(command []byte, tx *transaction) *fault {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, f := range p.faults {
		at := bytes.Contains(command, []byte(f.at))
		switch {
		case f.nth > 0:
			at = tx.open && executes(command) && len(tx.statements) == f.nth
		case f.at == "COMMIT": // not READ COMMITTED
			at = string(command[1:]) == f.at
		}
		if !at || slices.ContainsFunc(f.sent, func(s string) bool { return !bytes.Contains(tx.sent, []byte(s)) }) {
			continue
		}
		if f.skip > 0 {
			f.skip--
			continue
		}
		p.faults = slices.Delete(p.faults, i, i+1)
		f.statements = slices.Clone(tx.statements)
		return f
	}
	return nil
}

// hang loses every command and every new connection until resume is called. Nobody gets an
// answer to them, also not later.
func (p *proxy) hang() (resume func()) {
	set := func(hung bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.hung = hung
	}
	set(true)
	return func() { set(false) }
}

// within says how many transactions are open that MySQL has got a statement of.
func (p *proxy) within() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.inside)
}

func (p *proxy) enters(c net.Conn, inside bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if inside {
		p.inside[c] = true
	} else {
		delete(p.inside, c)
	}
}

// loses reports whether the network has just lost something of this client.
func (p *proxy) loses(client net.Conn) bool {
	p.mu.Lock()
	hung := p.hung
	p.mu.Unlock()
	if hung {
		_, _ = io.Copy(io.Discard, client) // until it gives up
	}
	return hung
}

// cutAll closes every connection, wherever it is.
func (p *proxy) cutAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns {
		_ = c.Close()
	}
}

func (p *proxy) track(c net.Conn) (untrack func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.closed:
		_ = c.Close()
	default:
	}
	p.conns[c] = true
	return func() {
		_ = c.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.conns, c)
	}
}

func (p *proxy) serve(client net.Conn) {
	defer p.track(client)()
	if p.loses(client) {
		return
	}
	server, err := net.Dial("tcp", p.target)
	if err != nil {
		return
	}
	defer p.track(server)()

	var lost atomic.Pointer[fault] // whose answer must not arrive
	answers := make(chan struct{})
	defer func() { <-answers }()
	defer server.Close()
	go func() {
		defer close(answers)
		buf := make([]byte, 32<<10)
		for {
			n, err := server.Read(buf)
			if f := lost.Load(); f != nil {
				close(f.hit)
				if !f.freeze {
					_ = client.Close()
				}
				return
			}
			if n > 0 {
				if _, err := client.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				_ = client.Close()
				return
			}
		}
	}()

	defer p.enters(client, false)
	var tx transaction
	for {
		packet, err := readPacket(client)
		if err != nil {
			if f := lost.Load(); f != nil && f.vanish {
				<-p.closed
			}
			return
		}
		if command := packet[4:]; packet[3] == 0 { // the packets of the login have other numbers
			if tx.follow(command) {
				p.mu.Lock()
				p.wrong = append(p.wrong, string(command[1:]))
				p.mu.Unlock()
			}
			switch f := p.take(command, &tx); {
			case f == nil:
			case f.wait != nil:
				close(f.hit)
				select {
				case <-f.wait:
				case <-p.closed:
				}
			case f.after:
				lost.Store(f)
			default:
				close(f.hit)
				if f.freeze {
					_, _ = io.Copy(io.Discard, client)
				}
				if f.vanish {
					<-p.closed
				}
				return
			}
		}
		if p.loses(client) {
			return
		}
		p.enters(client, tx.open && !tx.over && len(tx.statements) > 0)
		if _, err := server.Write(packet); err != nil {
			return
		}
	}
}

// The commands of the protocol that matter here.
const (
	comQuery   = 0x03
	comPrepare = 0x16
	comExecute = 0x17
)

func executes(command []byte) bool {
	return len(command) > 0 && (command[0] == comQuery || command[0] == comExecute)
}

// transaction is what the client has sent since START TRANSACTION.
type transaction struct {
	open, over bool // over: by the last command
	sent       []byte
	statements []string // that were executed, without START TRANSACTION
	prepared   string
	lockOrder
}

// follow adds a command. It reports a lock against the lock order.
func (t *transaction) follow(command []byte) (wrong bool) {
	if len(command) == 0 {
		return false
	}
	text := string(command[1:])
	t.open = t.open && !t.over
	switch {
	case command[0] == comPrepare:
		t.prepared = text
	case !executes(command):
	case strings.HasSuffix(text, "START TRANSACTION"):
		*t = transaction{open: true}
	case t.open:
		if command[0] == comExecute {
			text = t.prepared
		}
		t.statements = append(t.statements, text)
		t.over = text == "COMMIT" || text == "ROLLBACK"
	}
	t.sent = append(append(t.sent, command...), '\n')
	return (command[0] == comQuery || command[0] == comPrepare) && t.breaks(text)
}

// lockOrder follows one transaction. A policy head, a slot or a row of the ledger that
// is locked after something that comes later (ADR 0001 section 6) only leads to
// transactions that MySQL has to repeat, so nothing else would tell.
type lockOrder struct{ any, action bool }

func (l *lockOrder) breaks(statement string) bool {
	if !strings.Contains(statement, "FOR UPDATE") && !strings.Contains(statement, "FOR SHARE") {
		return false
	}
	from := func(table string) bool { return strings.Contains(statement, "FROM "+table) }
	switch {
	case from("policy_heads"):
		return l.any
	case from("action_intents"):
		l.any, l.action = true, true
	case from("usage_ledger"), from("idempotency_slots"):
		l.any = true
		return l.action
	}
	return false
}

func readPacket(r io.Reader) ([]byte, error) {
	packet := make([]byte, 4)
	if _, err := io.ReadFull(r, packet); err != nil {
		return nil, err
	}
	size := int(binary.LittleEndian.Uint32([]byte{packet[0], packet[1], packet[2], 0}))
	packet = append(packet, make([]byte, size)...)
	_, err := io.ReadFull(r, packet[4:])
	return packet, err
}
