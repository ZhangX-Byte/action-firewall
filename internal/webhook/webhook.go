// Package webhook delivers signed messages to endpoints of the operator and lets
// receivers verify them (ADR 0001 section 8). It sends once: the outbox decides
// about another try.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

const (
	HeaderEventID   = "X-AF-Event-Id"
	HeaderTimestamp = "X-AF-Timestamp"
	HeaderSignature = "X-AF-Signature"

	MinSecretBytes = keys.MinSecretBytes
	MaxBodyBytes   = 1 << 20
	// DefaultTimeout covers one delivery including the answer.
	DefaultTimeout = 10 * time.Second
	// DefaultTolerance is how far the timestamp of a received message may be off.
	DefaultTolerance = 5 * time.Minute

	signatureVersion = "v1="
	maxAnswerBytes   = 4 << 10
)

var (
	ErrSignature = errors.New("webhook signature is not valid")
	ErrTimestamp = errors.New("webhook timestamp is outside the accepted window")
	ErrEventID   = errors.New("webhook event id does not match the signed body")
)

// Error is a failed delivery. It never contains the URL, which may be a secret.
type Error struct {
	Reason    string // safe code, for example "timeout" or "http_status_503"
	Status    int    // HTTP status, 0 without an answer
	Permanent bool   // another try would end the same way
}

func (e *Error) Error() string { return "webhook delivery failed: " + e.Reason }

// IsPermanent reports whether a failed delivery should not be repeated.
func IsPermanent(err error) bool {
	var failed *Error
	return errors.As(err, &failed) && failed.Permanent
}

type Config struct {
	URL string
	// Either Keys, whose current secret signs, or a single Secret.
	Keys    *keys.Ring
	Secret  []byte
	Client  *http.Client     // optional; its redirect policy is ignored
	Timeout time.Duration    // DefaultTimeout if zero
	Now     func() time.Time // time.Now if nil
}

// Sender delivers to one endpoint. It is safe for concurrent use.
type Sender struct {
	cfg Config
}

func New(cfg Config) (*Sender, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("webhook url is not a valid http(s) url")
	}
	switch {
	case cfg.Keys == nil:
		if cfg.Keys, err = keys.NewRing(cfg.Secret, nil); err != nil {
			return nil, fmt.Errorf("webhook secret must have at least %d bytes", MinSecretBytes)
		}
		cfg.Secret = nil
	case len(cfg.Secret) > 0:
		return nil, errors.New("webhook needs either a secret or a key ring, not both")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Sender{cfg: cfg}, nil
}

// Send delivers body once. The body is a JSON object whose event_id is eventID:
// receivers drop duplicates by that id, and the signature does not cover the
// header. Every error is an *Error.
func (s *Sender) Send(ctx context.Context, eventID string, body []byte) error {
	if len(body) > MaxBodyBytes {
		return &Error{Reason: "body_too_large", Permanent: true}
	}
	if eventID == "" || bodyEventID(body) != eventID {
		return &Error{Reason: "event_id_mismatch", Permanent: true}
	}
	timestamp := strconv.FormatInt(s.cfg.Now().Unix(), 10)
	header := http.Header{}
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set(HeaderEventID, eventID)
	header.Set(HeaderTimestamp, timestamp)
	key := s.cfg.Keys.Current()
	header.Set(keys.Header, key.ID())
	header.Set(HeaderSignature, signatureVersion+sign(key.Secret(), timestamp, body))
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	_, _, err := Post(ctx, s.cfg.Client, s.cfg.URL, header, body)
	return err
}

// Post sends one request without following redirects and classifies the answer.
// Success is any 2xx. A 4xx is permanent, except 408, 425 and 429. It returns the
// status and the start of the answer. Every error is an *Error. The caller limits
// the time with ctx.
func Post(ctx context.Context, client *http.Client, url string, header http.Header, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, &Error{Reason: "request_build_failed", Permanent: true}
	}
	req.Header = header
	var c http.Client
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		var timeout interface{ Timeout() bool }
		if errors.As(err, &timeout) && timeout.Timeout() {
			return 0, nil, &Error{Reason: "timeout"}
		}
		return 0, nil, &Error{Reason: "request_failed"}
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(res.Body, maxAnswerBytes))
	switch status := res.StatusCode; {
	case status/100 == 2:
		return status, answer, nil
	case status/100 == 3:
		return status, answer, &Error{Reason: "redirect_blocked", Status: status}
	default:
		again := status/100 != 4 || status == http.StatusRequestTimeout || status == http.StatusTooEarly || status == http.StatusTooManyRequests
		return status, answer, &Error{Reason: fmt.Sprintf("http_status_%d", status), Status: status, Permanent: !again}
	}
}

// Verify is VerifyWith for a receiver that has a single secret.
func Verify(secret []byte, header http.Header, body []byte, now time.Time, tolerance time.Duration) (string, error) {
	ring, err := keys.NewRing(secret, nil)
	if err != nil {
		return "", ErrSignature
	}
	return VerifyWith(ring, header, body, now, tolerance)
}

// VerifyWith checks a received message and returns its event id, by which the
// receiver must drop duplicates. body is the raw request body. now may differ from
// the timestamp by up to tolerance, or DefaultTolerance if that is zero. To rotate the
// secret, give the receiver a ring with the new and the old one before the gateway.
func VerifyWith(ring *keys.Ring, header http.Header, body []byte, now time.Time, tolerance time.Duration) (string, error) {
	timestamp := header.Get(HeaderTimestamp)
	signed := false
	for _, k := range ring.ForHeader(header) {
		want := signatureVersion + sign(k.Secret(), timestamp, body)
		signed = signed || hmac.Equal([]byte(header.Get(HeaderSignature)), []byte(want))
	}
	if !signed {
		return "", ErrSignature
	}
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	sentAt, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || now.Sub(time.Unix(sentAt, 0)).Abs() > tolerance {
		return "", ErrTimestamp
	}
	id := bodyEventID(body)
	if id == "" || id != header.Get(HeaderEventID) {
		return "", ErrEventID
	}
	return id, nil
}

func sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func bodyEventID(body []byte) string {
	var signed struct {
		EventID string `json:"event_id"`
	}
	if json.Unmarshal(body, &signed) != nil {
		return ""
	}
	return signed.EventID
}
