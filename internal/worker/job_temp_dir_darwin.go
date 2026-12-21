//go:build darwin

package worker

import (
	"context"
	"syscall"
)

func resolveRawJobTempDir(ctx context.Context, jobUID, jobGID uint32) (string, error) {
	out, _, err := inspectCommand(ctx, &syscall.Credential{Uid: jobUID, Gid: jobGID, Groups: []uint32{}}, "/usr/bin/getconf", "DARWIN_USER_TEMP_DIR")
	if err != nil {
		return "", err
	}
	return out, nil
}
