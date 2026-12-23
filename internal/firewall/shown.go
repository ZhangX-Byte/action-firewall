package firewall

import (
	"bytes"
	"encoding/json"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ShownAction is what somebody sees of an action before deciding about it (ADR 0001 section
// 9). The target and the arguments are what will be executed, so nothing is left out of them:
// the patterns of redact.Text would let a caller write a text whose live part looks like a
// secret, and people would permit what nobody has shown them. Only an argument whose name is
// that of a secret is hidden, always and as a whole. What is not executed is redacted. It
// returns nil if the payload is unreadable.
func ShownAction(it staging.Intent) json.RawMessage {
	var env envelope.ActionEnvelope
	if json.Unmarshal(it.ActionPayload, &env) != nil {
		return nil
	}
	a := env.Action
	var args map[string]any
	dec := json.NewDecoder(bytes.NewReader(a.Arguments))
	dec.UseNumber() // every digit of an amount
	if dec.Decode(&args) != nil {
		return nil
	}
	for name, v := range args {
		if redact.IsSensitiveKey(name) {
			args[name] = redact.Marker
		} else if text, ok := v.(string); ok { // schemas have no lists or objects
			args[name] = redact.Visible(text)
		}
	}
	var err error
	if a.Arguments, err = json.Marshal(args); err != nil {
		return nil
	}
	a.IntentSummary = redact.Visible(redact.Text(a.IntentSummary))
	for i, ref := range a.EvidenceRefs {
		a.EvidenceRefs[i] = redact.Text(ref)
	}
	out, err := json.Marshal(a)
	if err != nil {
		return nil
	}
	return out
}
