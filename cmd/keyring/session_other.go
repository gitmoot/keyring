//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

func serveSession(context.Context, string, int, string, string, io.Writer) error {
	return errors.New("session-worker requires Linux peer credentials")
}
