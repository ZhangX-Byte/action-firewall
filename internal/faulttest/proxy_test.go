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
	conns  map[net.Conn]bool
}

// fault happens once, at the first command that contains at in a transaction that
// has sent all the texts of sent, the command itself included.
type fault struct {
	sent []string
	at   string
	// after lets MySQL carry the command out. Only its answer is lost.
	after bool
	// freeze keeps the connection open but silent, until the process is killed. The
	// default is to cut it.
	freeze bool
	// vanish does not even tell MySQL that the process is gone, as if its host had
	// lost power.
	vanish bool
	hit    chan struct{} // closed when it happens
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
	p := &proxy{target: cfg.Addr, ln: ln, closed: make(chan struct{}), conns: map[net.Conn]bool{}}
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

func (p *proxy) take(command, sent []byte) *fault {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, f := range p.faults {
		at := bytes.Contains(command, []byte(f.at))
		if f.at == "COMMIT" { // not READ COMMITTED
			at = string(command[1:]) == f.at
		}
		if at && !slices.ContainsFunc(f.sent, func(s string) bool { return !bytes.Contains(sent, []byte(s)) }) {
			p.faults = slices.Delete(p.faults, i, i+1)
			return f
		}
	}
	return nil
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

	var sent []byte // by the current transaction
	var ordered lockOrder
	for {
		packet, err := readPacket(client)
		if err != nil {
			if f := lost.Load(); f != nil && f.vanish {
				<-p.closed
			}
			return
		}
		command := packet[4:]
		if packet[3] == 0 { // the packets of the login have other numbers
			if strings.HasSuffix(string(command), "START TRANSACTION") {
				sent, ordered = nil, lockOrder{}
			}
			if ordered.breaks(command) {
				p.mu.Lock()
				p.wrong = append(p.wrong, string(command[1:]))
				p.mu.Unlock()
			}
			sent = append(append(sent, command...), '\n')
			if f := p.take(command, sent); f != nil {
				if !f.after {
					close(f.hit)
					if f.freeze {
						_, _ = io.Copy(io.Discard, client)
					}
					if f.vanish {
						<-p.closed
					}
					return
				}
				lost.Store(f)
			}
		}
		if _, err := server.Write(packet); err != nil {
			return
		}
	}
}

// lockOrder follows one transaction. A row of the ledger, or a slot, that is locked
// after an action (ADR 0001 section 6) only leads to transactions that MySQL has to
// repeat, so nothing else would tell.
type lockOrder struct{ action bool }

func (l *lockOrder) breaks(command []byte) bool {
	const query, prepare = 0x03, 0x16
	if len(command) == 0 || command[0] != query && command[0] != prepare || !bytes.Contains(command, []byte("FOR UPDATE")) {
		return false
	}
	if bytes.Contains(command, []byte("FROM action_intents")) {
		l.action = true
		return false
	}
	return l.action && (bytes.Contains(command, []byte("FROM usage_ledger")) || bytes.Contains(command, []byte("FROM idempotency_slots")))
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
