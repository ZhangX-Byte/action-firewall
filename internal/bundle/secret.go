package bundle

import (
	"errors"
	"fmt"

	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

// PreviousSuffix makes the variable of the secret that is being replaced out of the one
// of the current secret.
const PreviousSuffix = "_PREVIOUS"

// ErrSecretNotSet means that neither the variable nor that of the previous secret is
// set. Without a running gateway that is no mistake.
var ErrSecretNotSet = errors.New("is not set")

// CredentialKeys makes the key ring of Executor.SecretEnv out of the values of two
// variables, given by value exactly as they are. refuse, which may be nil, says what
// else is wrong with a secret, for example that it is a placeholder, without repeating
// it. Every error names the variable it is about.
func CredentialKeys(variable string, value func(variable string) string, refuse func(secret string) error) (*keys.Ring, error) {
	former := variable + PreviousSuffix
	current, previous := value(variable), value(former)
	switch {
	case current == "" && previous == "":
		return nil, fmt.Errorf("%s: %w", variable, ErrSecretNotSet)
	case current == "":
		return nil, fmt.Errorf("%s: is not set, but %s is", variable, former)
	}
	check := func(name, secret string) error {
		_, err := keys.NewRing([]byte(secret), nil)
		if err == nil && refuse != nil {
			err = refuse(secret)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	if err := check(variable, current); err != nil {
		return nil, err
	}
	if previous != "" {
		if err := check(former, previous); err != nil {
			return nil, err
		}
	}
	ring, err := keys.NewRing([]byte(current), []byte(previous))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", former, err)
	}
	return ring, nil
}
