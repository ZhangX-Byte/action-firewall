// Package bundle reads action bundles: directories that hold everything one tool
// needs (ADR 0001 section 10). It checks them completely and compiles their policies,
// but it opens no connection and reads no secret. Endpoints and token variables are
// only described: the command turns them into fact providers and executors.
package bundle

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"action-firewall/internal/inspect"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
)

const (
	// File is what makes a directory a bundle.
	File       = "bundle.yaml"
	APIVersion = "actionfirewall/v1"
	Kind       = "ActionBundle"

	// ExecutorV1 is executor.HTTPExecutor, without a query endpoint. The other
	// protocol is executor.ProtocolV2.
	ExecutorV1 = "exec/v1"

	DefaultFactMaxAge = 2 * time.Minute
)

// Bundle is one tool. Everything in it has been checked.
type Bundle struct {
	Path string // of its bundle.yaml, for messages
	// Engine has the limits, the inspector and the definition of the tool, in which
	// ApprovalTTL is the one that applies, wherever it was written.
	Engine     *policy.Engine
	PolicyPath string
	PolicyYAML []byte
	Access     Access
	Facts      *Facts // nil if the definition requests none
	Executor   Executor
	Approval   Approval
}

// Facts describes a fact provider.
type Facts struct {
	Protocol string `yaml:"protocol"` // facts.ProtocolV1 or facts.ProtocolV2
	Endpoint string `yaml:"endpoint"`
	// TokenEnv is the environment variable with the bearer token.
	TokenEnv string        `yaml:"token_env"`
	MaxAge   time.Duration `yaml:"-"`
	// SendArguments is empty with facts.ProtocolV1.
	SendArguments []string `yaml:"send_arguments"`
}

// Executor describes a downstream.
type Executor struct {
	Protocol      string `yaml:"protocol"` // ExecutorV1 or executor.ProtocolV2
	Endpoint      string `yaml:"endpoint"`
	QueryEndpoint string `yaml:"query_endpoint"` // set exactly with executor.ProtocolV2
	// Timeout is 0 if the one of the process applies.
	Timeout            time.Duration `yaml:"-"`
	VerifiesCredential bool          `yaml:"verifies_credential"`
}

// Approval holds what a bundle adds to the approve rules of its policy.
type Approval struct {
	DistinctApprovers bool `yaml:"distinct_approvers"`
	// AllowSelfApproval leaves it to the policy whether a requester may approve. If
	// it is false nobody may approve an own action, whatever the policy says.
	AllowSelfApproval bool `yaml:"allow_self_approval"`
}

// Options are what the files cannot know.
type Options struct {
	// Inspectors makes the parsers that this program has, by inspect.Config.Kind.
	Inspectors map[string]func(inspect.Config) inspect.Inspector
	// Reserved are the names of tools that exist already.
	Reserved []string
	// Warn is told about directories that are ignored. It may be nil.
	Warn func(string)
	// CheckToken says what is wrong with a token variable, for example that it is not
	// set. Without it, variables are not looked at.
	CheckToken func(variable string) error
	// CheckTimeout says whether an execution timeout fits to the settings of the
	// process (firewall.CheckTiming). Without it, only the range is checked.
	CheckTimeout func(time.Duration) error
}

// Load reads every dir/*/bundle.yaml, in the order of the directory names. Any
// mistake makes all of them unusable. The error lists what was found in all bundles,
// each with its file and key.
func Load(dir string, opts Options) ([]Bundle, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("actions directory: %w", err)
	}
	var bundles []Bundle
	var errs []error
	tools := map[string]string{}
	for _, name := range opts.Reserved {
		tools[name] = "the gateway itself"
	}
	for _, entry := range entries {
		b, failed := loadOne(filepath.Join(dir, entry.Name()), opts, tools)
		if b != nil {
			bundles = append(bundles, *b)
		}
		errs = append(errs, failed...)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(bundles) == 0 {
		return nil, fmt.Errorf("no bundle: %s has no directory with a %s", dir, File)
	}
	return bundles, nil
}

// loadOne returns nothing for a path that is no bundle and does not look like one.
func loadOne(dir string, opts Options, tools map[string]string) (*Bundle, []error) {
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		if filepath.Base(dir) == File {
			return nil, []error{fmt.Errorf("%s: has to be in a directory of its own", dir)}
		}
		return nil, nil
	}
	// A Root follows no path and no link out of the directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", dir, err)}
	}
	defer root.Close()
	// Not Stat: a link that leads nowhere is a mistake.
	if _, err := root.Lstat(File); errors.Is(err, fs.ErrNotExist) {
		return nil, noBundle(dir, root.FS(), opts.Warn)
	}
	r := reader{opts: opts, dir: dir, root: root, tools: tools}
	b := r.bundle()
	if len(r.errs) > 0 {
		return nil, r.errs
	}
	return b, nil
}

// noBundle refuses a directory without a bundle.yaml if it has other YAML files: the
// file has the wrong name or is one level too deep, and a tool would be missing without
// a word. Kubernetes keeps the files of a volume in directories that start with a dot.
func noBundle(dir string, files fs.FS, warn func(string)) []error {
	if strings.HasPrefix(filepath.Base(dir), ".") {
		return nil
	}
	found := false
	err := fs.WalkDir(files, ".", func(name string, _ fs.DirEntry, err error) error {
		if ext := strings.ToLower(path.Ext(name)); ext == ".yaml" || ext == ".yml" {
			found = true
			return fs.SkipAll
		}
		return err
	})
	switch {
	case err != nil:
		return []error{fmt.Errorf("%s: %w", dir, err)}
	case found:
		return []error{fmt.Errorf("%s: has YAML files but no %s", dir, File)}
	case warn != nil:
		warn(fmt.Sprintf("%s has no %s and is ignored", dir, File))
	}
	return nil
}

// document is bundle.yaml. The durations are pointers because "0s" is a mistake and
// not the default.
type document struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Definition string `yaml:"definition"`
	Policy     string `yaml:"policy"`
	Access     Access `yaml:"access"`
	Facts      *struct {
		Facts  `yaml:",inline"`
		MaxAge *time.Duration `yaml:"max_age"`
	} `yaml:"facts"`
	Executor *struct {
		Executor `yaml:",inline"`
		Timeout  *time.Duration `yaml:"timeout"`
	} `yaml:"executor"`
	Inspect  *inspect.Config `yaml:"inspect"`
	Limits   []staging.Limit `yaml:"limits"`
	Approval struct {
		Approval `yaml:",inline"`
		TTL      *time.Duration `yaml:"ttl"`
	} `yaml:"approval"`
}
