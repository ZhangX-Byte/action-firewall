//go:build js

package main

import (
	"errors"
	"io"
)

func runLocal([]string, io.Writer) error {
	return errors.New("local mode is not available in WebAssembly")
}

func runHooks([]string, io.Reader, io.Writer) error {
	return errors.New("hooks commands are not available in WebAssembly")
}
