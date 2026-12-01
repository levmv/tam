//go:build integration && tamtestpolicy

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/node"
)

var policyTestPause = os.Getenv("TAM_TEST_PAUSE_POLICY")

func pauseBeforePolicySave(records node.Records) {
	if records.PolicyPending {
		pausePolicyTest(records.Target.Version, "before-target-save")
	}
}

func pauseAfterPolicySave(records node.Records) {
	stage := "marker-cleared"
	if records.PolicyPending {
		stage = "target-saved"
	}
	pausePolicyTest(records.Target.Version, stage)
}

// Stop all workers at the chosen boundary until the test kills the process.
// The dedicated test build accepts a selector such as "2:filters-applied".
func pausePolicyTest(revision uint64, stage string) {
	if policyTestPause == "" || policyTestPause != strconv.FormatUint(revision, 10)+":"+stage {
		return
	}
	fmt.Fprintln(os.Stderr, "policy checkpoint", stage)
	if err := unix.Kill(os.Getpid(), unix.SIGSTOP); err != nil {
		panic(err)
	}
	// The group stop is asynchronous. Park this worker so it cannot
	// report completion before the test observes the stop and kills us.
	select {}
}

// The gate only stalls the route worker. The test can exercise the running
// packet path, fail the edit, then remove the gate to let it retry.
func routeStageTest(ctx context.Context) error {
	path := os.Getenv("TAM_TEST_ROUTE_GATE")
	if path == "" {
		return nil
	}
	if err := os.WriteFile(path+".ready", nil, 0600); err != nil {
		return err
	}
	wait := time.NewTicker(10 * time.Millisecond)
	defer wait.Stop()
	for {
		value, err := os.ReadFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil
		case err != nil:
			return err
		case string(value) == "fail":
			return errors.New("test: route application failed")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait.C:
		}
	}
}
