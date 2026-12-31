// Package ruleyaml edits the loaded source, not a lossy summary of its rules.
package ruleyaml

import (
	"bytes"
	"errors"
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Append keeps the original mapping, comments and scalar styles. File-mandatory
// watches are inherited separately and must not appear in a tenant draft.
func Append[T any](source, key string, rule T, keep func(T) bool) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
		return nil, err
	}
	seq, last := sequence(&doc, key)
	if seq == nil {
		return nil, errors.New("missing rule sequence")
	}
	var before []T
	if err := seq.Decode(&before); err != nil {
		return nil, err
	}
	nodes := seq.Content[:0]
	expected := make([]T, 0, len(before)+1)
	for i, r := range before {
		if keep == nil || keep(r) {
			nodes = append(nodes, seq.Content[i])
			expected = append(expected, r)
		}
	}
	expected = append(expected, rule)
	var out bytes.Buffer
	if last && seq.Style == 0 && len(nodes) == len(before) && seq.Column > 0 &&
		!strings.Contains("\n"+source, "\n...") {
		// Common case: preserve even the exact spelling of the old document.
		add, err := yaml.Marshal([]T{rule})
		if err != nil {
			return nil, err
		}
		out.WriteString(source)
		if !strings.HasSuffix(source, "\n") {
			out.WriteByte('\n')
		}
		prefix := strings.Repeat(" ", seq.Column-1)
		for line := range strings.SplitAfterSeq(string(add), "\n") {
			if line != "" {
				out.WriteString(prefix)
				out.WriteString(line)
			}
		}
	} else {
		var added yaml.Node
		if err := added.Encode(rule); err != nil {
			return nil, err
		}
		seq.Content = append(nodes, &added)
		if len(nodes) == 0 {
			seq.Style = 0
		}
		enc := yaml.NewEncoder(&out)
		enc.SetIndent(2)
		if err := enc.Encode(&doc); err != nil {
			return nil, err
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
	}
	var check yaml.Node
	if err := yaml.Unmarshal(out.Bytes(), &check); err != nil {
		return nil, err
	}
	updated, _ := sequence(&check, key)
	var after []T
	if updated == nil || updated.Decode(&after) != nil || !reflect.DeepEqual(expected, after) {
		return nil, errors.New("rule merge changed the document")
	}
	return out.Bytes(), nil
}

func sequence(doc *yaml.Node, key string) (*yaml.Node, bool) {
	if len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		pairs := doc.Content[0].Content
		for i := 0; i < len(pairs); i += 2 {
			if pairs[i].Value == key && pairs[i+1].Kind == yaml.SequenceNode {
				return pairs[i+1], i+2 == len(pairs)
			}
		}
	}
	return nil, false
}
