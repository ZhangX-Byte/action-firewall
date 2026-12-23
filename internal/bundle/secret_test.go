package bundle

import (
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

const (
	ownSecret      = "own-secret-0123456789-0123456789"
	formerSecret   = "former-secret-0123456789-0123456"
	shortSecret    = "hunter2-short-secret-0123456789"
	templateSecret = "replace-with-at-least-32-random-bytes"
)

func environment() map[string]string {
	return map[string]string{
		"OWN_SECRET": ownSecret, "ROTATED_SECRET": ownSecret, "ROTATED_SECRET_PREVIOUS": formerSecret,
		"SHORT_SECRET": shortSecret, "TEMPLATE_SECRET": templateSecret,
		"BAD_ROTATION": ownSecret, "BAD_ROTATION_PREVIOUS": shortSecret, "OLD_TEMPLATE": ownSecret, "OLD_TEMPLATE_PREVIOUS": templateSecret,
		"UNCHANGED": ownSecret, "UNCHANGED_PREVIOUS": ownSecret, "ONLY_OLD_PREVIOUS": formerSecret,
	}
}

func checkSecret(variable string) error {
	env := environment()
	_, err := CredentialKeys(variable, func(name string) string { return env[name] }, func(secret string) error {
		if strings.HasPrefix(secret, "replace-with-") {
			return errors.New("is a placeholder")
		}
		return nil
	})
	return err
}

// ownKey adds a line to the executor of a full bundle.
func ownKey(line string) string {
	return strings.Replace(bundleYAML, "  timeout: 10s\n", "  timeout: 10s\n  "+line+"\n", 1)
}

func TestSecretEnv(t *testing.T) {
	const own = inBundle + "executor.secret_env: "
	for line, want := range map[string]string{
		"secret_env: OWN_SECRET":      "",
		"secret_env: ROTATED_SECRET":  "",
		"secret_env: UNSET_SECRET":    own + "UNSET_SECRET: is not set",
		"secret_env: SHORT_SECRET":    own + "SHORT_SECRET: an HMAC secret needs at least 32 bytes",
		"secret_env: TEMPLATE_SECRET": own + "TEMPLATE_SECRET: is a placeholder",
		"secret_env: BAD_ROTATION":    own + "BAD_ROTATION_PREVIOUS: an HMAC secret needs at least 32 bytes",
		"secret_env: OLD_TEMPLATE":    own + "OLD_TEMPLATE_PREVIOUS: is a placeholder",
		"secret_env: UNCHANGED":       own + "UNCHANGED_PREVIOUS: the previous secret is the same as the current one",
		"secret_env: ONLY_OLD":        own + "ONLY_OLD: is not set, but ONLY_OLD_PREVIOUS is",
		// The old secret would stay in use after the rotation.
		"secret_env: ROTATED_SECRET_PREVIOUS":           own + "must name the current secret; the previous one is found by the ending _PREVIOUS",
		"secret_env: ACTION_FIREWALL_CREDENTIAL_SECRET": own + "ACTION_FIREWALL_CREDENTIAL_SECRET belongs to the gateway",
		"secret_env: ACTION_FIREWALL_FACT_TOKEN":        own + "ACTION_FIREWALL_FACT_TOKEN belongs to the gateway",
		"secret_env: " + shortSecret:                    own + "must be the name of an environment variable in capital letters",
		// The global secret would be used without a word.
		`secret_env: ""`:                own + "must be the name of an environment variable in capital letters",
		"secret_env:":                   own + "line 17: has no value",
		"secret_env: ORDERS_FACT_TOKEN": own + "ORDERS_FACT_TOKEN is the token of " + inBundle + "facts.token_env and is sent to its endpoint",
	} {
		f := full()
		f["orders/bundle.yaml"] = ownKey(line)
		root := f.write(t)
		opts := options()
		opts.CheckSecret = checkSecret
		bundles, err := Load(root, opts)
		if want == "" {
			if err != nil || bundles[0].Executor.SecretEnv != strings.TrimPrefix(line, "secret_env: ") {
				t.Errorf("%s: %v", line, err)
			}
			continue
		}
		if err == nil || bundles != nil {
			t.Errorf("%s: loaded", line)
			continue
		}
		text := filepath.ToSlash(strings.ReplaceAll(err.Error(), root+string(filepath.Separator), ""))
		if !strings.Contains(text, want) || strings.Count(text, "\n") != strings.Count(want, "has no value") { // then the rules are not checked
			t.Errorf("%s:\n%s\nwant\n%s", line, text, want)
		}
		for _, secret := range []string{"hunter2", ownSecret, formerSecret, templateSecret} {
			if strings.Contains(text, secret) {
				t.Errorf("%s: a secret is repeated: %s", line, text)
			}
		}
	}
}

// Whoever writes one bundle must not get the secret of another one as a fact token.
func TestSecretOfAnotherBundle(t *testing.T) {
	for name, tc := range map[string]struct{ token, secret, want string }{
		"current":  {"SHARED", "SHARED", "SHARED"},
		"previous": {"SHARED_PREVIOUS", "SHARED", "SHARED_PREVIOUS"},
		"apart":    {"SHARED_TOKEN", "SHARED", ""},
	} {
		for _, dir := range []string{"another", "small"} { // before and after "orders"
			f := full()
			maps.Copy(f, small(dir))
			f["orders/bundle.yaml"] = strings.Replace(bundleYAML, "ORDERS_FACT_TOKEN", tc.token, 1)
			f[dir+"/bundle.yaml"] = strings.Replace(smallBundle, "exec/v1,", "exec/v1, secret_env: "+tc.secret+",", 1)
			opts := options()
			opts.CheckToken = nil
			opts.CheckSecret = func(string) error { return nil }
			_, err := Load(f.write(t), opts)
			if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want+" is the ") {
				t.Errorf("%s, %s: %v", name, dir, err)
			}
		}
	}
	// Two tools of one service may have the same secret.
	f := small("one")
	maps.Copy(f, small("two"))
	for _, dir := range []string{"one", "two"} {
		f[dir+"/bundle.yaml"] = strings.Replace(smallBundle, "exec/v1,", "exec/v1, secret_env: SHARED,", 1)
	}
	f["two/definition.yaml"] = strings.Replace(smallDefinition, "ping", "pong", 1)
	f["two/policy.yaml"] = strings.Replace(smallPolicy, "ping", "pong", 1)
	opts := options()
	opts.CheckSecret = func(string) error { return nil }
	if _, err := Load(f.write(t), opts); err != nil {
		t.Error(err)
	}
}

// A program that does not know the key must not send credentials of the global secret.
func TestSecretEnvNeedsAProgramThatUsesIt(t *testing.T) {
	f := full()
	f["orders/bundle.yaml"] = ownKey("secret_env: OWN_SECRET")
	if _, err := Load(f.write(t), options()); err == nil || !strings.Contains(err.Error(), "executor.secret_env: is not supported by this program") {
		t.Error(err)
	}
}

func TestCredentialKeys(t *testing.T) {
	env := environment()
	value := func(name string) string { return env[name] }
	ring, err := CredentialKeys("ROTATED_SECRET", value, nil)
	if err != nil {
		t.Fatal(err)
	}
	if previous, ok := ring.Previous(); ring.Current().ID() != keys.ID([]byte(ownSecret)) || !ok || previous.ID() != keys.ID([]byte(formerSecret)) {
		t.Errorf("ring = %v", ring)
	}
	if ring, err = CredentialKeys("OWN_SECRET", value, nil); err != nil || len(ring.Keys()) != 1 {
		t.Errorf("ring = %v, %v", ring, err)
	}
	// Only this error may be a note of "bundle check".
	for name, unset := range map[string]bool{"UNSET_SECRET": true, "ONLY_OLD": false, "SHORT_SECRET": false, "UNCHANGED": false} {
		if ring, err := CredentialKeys(name, value, nil); ring != nil || err == nil || errors.Is(err, ErrSecretNotSet) != unset {
			t.Errorf("%s: %v, %v", name, ring, err)
		}
	}
}
