//go:build !linux

package main

import (
	"context"
	"errors"
	"io"

	"github.com/gitmoot/keyring/internal/evm"
)

func serveSession(context.Context, string, int, string, string, *evm.Polygon, io.Writer) error {
	return errors.New("session-worker requires Linux peer credentials")
}
