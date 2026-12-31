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
  action-firewall handoff --action ID --out NEW.json [--dir DIR] [--items 1,3] [--confirm DIGEST]
  action-firewall handoff --file EXPORTED.json

Offline by default. FILE is a complete version 1 plan, or - for stdin.
Use the revision from inspect. Local apply saves DIR/plan.json (default .action-firewall).
This never routes traffic, changes permissions, sends alerts or deploys rules.

  action-firewall inspect --online [--tool NAME [--kind watch]]
  action-firewall plan|validate|apply --online --kind KIND --file FILE [--tool NAME] [--add-rule] [--cases JSONL] [--confirm DIGEST]
  action-firewall plan|validate --online --kind policy|watch --tool NAME --from-record ACTION_ID --file CHANGE.json
  action-firewall plan|validate|apply --online --kind policy|watch --tool NAME --handoff EXPORTED.json --item N --file MAPPING.json [--confirm VALUE]
  action-firewall inspect --online --tool NAME --receipt RELEASE_ID

Online uses AF_CONSOLE_URL and AF_CONSOLE_TOKEN only. For each change run plan first.
scenario and gate accept JSON. rename needs --tool, name and revision.
policy and watch take --tool and full candidate YAML, or --add-rule and a single JSON
rule to append to the active configuration. Policy apply creates an inactive
draft. Watches support validation and replay only. Review and publish in the console.
--from-record appends one structured condition and previews workspace history.
--handoff sends one new target mapping, never the file. Number items from 1.
Do not set id or name. For recording only, inspect the target without creating a rule.
For policy only, repeat with apply --confirm VALUE within ten minutes to save a draft.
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
	action := f.String("action", "", "")
	dest := f.String("out", "", "")
	items := f.String("items", "", "")
	importFile := f.String("handoff", "", "")
	item := f.Int("item", 0, "")
	f.StringVar(&req.Receipt, "receipt", "", "")
	f.StringVar(&req.Tool, "tool", "", "")
	f.StringVar(&req.Kind, "kind", "", "")
	f.StringVar(&req.Confirm, "confirm", "", "")
	f.StringVar(&req.FromRecord, "from-record", "", "")
	f.BoolVar(&req.AddRule, "add-rule", false, "")
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, setupUsage)
		return nil
	} else if err != nil || f.NArg() != 0 {
		return errors.New(setupUsage)
	}
	flags := givenFlags(f)
	if req.Command == "handoff" {
		for k := range flags {
			switch k {
			case "dir", "action", "out", "items", "confirm", "json", "file":
			default:
				return errors.New(setupUsage)
			}
		}
		var v any
		var err error
		if flags["file"] {
			if flags["dir"] || flags["action"] || flags["out"] || flags["items"] || flags["confirm"] {
				return errors.New(setupUsage)
			}
			v, err = setup.ReadHandoffFile(*file)
		} else {
			v, err = setup.ExportHandoff(*dir, *action, *items, *dest, req.Confirm)
		}
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		if !*compact {
			enc.SetIndent("", "  ")
		}
		return enc.Encode(v)
	}
	if flags["action"] || flags["out"] || flags["items"] || flags["receipt"] && (!*online || req.Receipt == "") {
		return errors.New(setupUsage)
	}
	if flags["handoff"] || flags["item"] {
		if !*online || *item < 1 || *importFile == "" || flags["from-record"] || flags["cases"] || flags["add-rule"] {
			return errors.New(setupUsage)
		}
		h, err := setup.ReadHandoffFile(*importFile)
		if err != nil || *item > len(h.Items) {
			return errors.New("invalid handoff file or item number")
		}
		req.Handoff = &h.Items[*item-1]
	}
	inspect := req.Command == "inspect"
	if inspect != (*file == "") || inspect && (req.AddRule || *cases != "") ||
		givenFlags(f)["from-record"] && (!*online || req.FromRecord == "" || inspect || req.AddRule || *cases != "") ||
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
