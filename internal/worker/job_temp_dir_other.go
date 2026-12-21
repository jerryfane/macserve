//go:build !darwin

package worker

import (
	"context"
	"errors"
)

func resolveRawJobTempDir(context.Context, uint32, uint32) (string, error) {
	return "", errors.New("job temporary directory resolution requires macOS")
}
