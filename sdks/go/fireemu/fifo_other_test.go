//go:build !unix

package fireemu

import "errors"

func mkfifo(string) error { return errors.New("no named pipes") }
