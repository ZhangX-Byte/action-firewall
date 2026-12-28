package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/setup"
)

const setupUsage = `Usage:
  action-firewall inspect [--dir DIR] [--json]
  action-firewall plan|validate --file FILE [--dir DIR] [--json]
  action-firewall apply --file FILE --confirm DIGEST [--dir DIR] [--json]

Offline by default. FILE is a complete version 1 plan, or - for stdin.
Use the revision from inspect. Local apply saves DIR/plan.json (default .action-firewall).
This never routes traffic, changes permissions, sends alerts or deploys rules.

  action-firewall inspect --online [--tool NAME [--kind watch]]
  action-firewall plan|validate|apply --online --kind KIND --file FILE [--tool NAME] [--add-rule] [--cases JSONL] [--confirm DIGEST]

Online uses AF_CONSOLE_URL and AF_CONSOLE_TOKEN only. For each change run plan first.
scenario and gate accept JSON. rename needs --tool, name and revision.
policy and watch take --tool and full candidate YAML, or --add-rule and a single JSON
rule to append to the active configuration. Policy apply creates an inactive
draft. Watches support validation and replay only. Review and publish in the console.
--json emits compact JSON. Read the embedded skill for shapes and examples.`

func runSetup(args []string, in io.Reader, out io.Writer) error {
	req := setup.Request{Command: args[0]}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	online := f.Bool("online", false, "")
	compact := f.Bool("json", false, "")
	dir := f.String("dir", ".action-firewall", "")
	file := f.String("file", "", "")
	cases := f.String("cases", "", "")
	f.StringVar(&req.Tool, "tool", "", "")
	f.StringVar(&req.Kind, "kind", "", "")
	f.StringVar(&req.Confirm, "confirm", "", "")
	f.BoolVar(&req.AddRule, "add-rule", false, "")
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, setupUsage)
		return nil
	} else if err != nil || f.NArg() != 0 {
		return errors.New(setupUsage)
	}
	inspect := req.Command == "inspect"
	if inspect != (*file == "") || inspect && (req.AddRule || *cases != "") ||
		req.AddRule && (!*online || req.Kind != "policy" && req.Kind != "watch") ||
		(req.Command == "apply") != (req.Confirm != "") || *online && givenFlags(f)["dir"] ||
		!*online && (req.Tool != "" || req.Kind != "" || *cases != "") || strings.TrimSpace(*dir) == "" || *cases == "-" && *file == "-" {
		return errors.New(setupUsage)
	}
	read := func(name string) ([]byte, error) {
		if name == "-" {
			return setup.Read(in)
		}
		file, err := os.Open(name)
		if err != nil {
			return nil, errors.New("cannot open input file")
		}
		defer file.Close()
		fi, err := file.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return nil, errors.New("expected a regular file")
		}
		return setup.Read(file)
	}
	var result any
	var err error
	if *file != "" {
		req.Input, err = read(*file)
		if err != nil {
			return err
		}
	}
	if *cases != "" {
		req.Cases, err = read(*cases)
		if err != nil {
			return err
		}
	}
	if *online {
		result, err = setup.Online(req)
	} else {
		result, err = setup.Local(req.Command, *dir, req.Input, req.Confirm)
	}
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	if !*compact {
		enc.SetIndent("", "  ")
	}
	if *online {
		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return enc.Encode(redact.JSON(data))
	}
	return enc.Encode(result)
}
