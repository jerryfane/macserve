package worker

import (
	"context"
	"errors"
	"fmt"
	"path"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// checkWarmUp fails unless a shard's warm-up executed its test and no test
// failed: xcodebuild can exit 0 when -only-testing matches nothing. Any other
// prepare command passes unchecked. The simulator stays up for the shard, so
// unlike testEvidence it stops no job process.
func (x *execution) checkWarmUp(ctx context.Context, command model.Command) error {
	selector, ok := profiles.WarmUpSelector(command)
	if !ok {
		return nil
	}
	tool, err := x.resultTool()
	if err != nil {
		return err
	}
	raw, err := x.extractTests(ctx, tool, path.Base(profiles.WarmUpBundle))
	if err == nil {
		var summary evidence.Summary
		summary, err = evidence.ParseTests(raw, []string{selector}, 0)
		if err == nil && summary.Failed > 0 {
			err = errors.New("the test failed")
		}
	}
	if err != nil {
		return fmt.Errorf("warm_up test %s: %w", selector, err)
	}
	return nil
}
