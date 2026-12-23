package bundle

import (
	"errors"
	"fmt"
	"os"
)

// LoadDir reads the bundle in dir itself, for a command that tries a single policy. It
// is as strict as Load, but knows nothing of other bundles.
func LoadDir(dir string, opts Options) (Bundle, error) {
	if info, err := os.Stat(dir); err != nil {
		return Bundle{}, fmt.Errorf("bundle: %w", err)
	} else if !info.IsDir() {
		return Bundle{}, fmt.Errorf("%s is not a directory", dir)
	}
	seen := names{tools: map[string]string{}, tokens: map[string]string{}, secrets: map[string]string{}}
	for _, name := range opts.Reserved {
		seen.tools[name] = "the gateway itself"
	}
	b, errs := loadOne(dir, opts, seen)
	if len(errs) > 0 {
		return Bundle{}, errors.Join(errs...)
	}
	if b == nil {
		return Bundle{}, fmt.Errorf("no bundle: %s has no %s", dir, File)
	}
	return *b, nil
}
