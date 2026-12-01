//go:build !integration || !tamtestpolicy

package daemon

import (
	"context"

	"tam/internal/node"
)

func pauseBeforePolicySave(node.Records) {}

func pauseAfterPolicySave(node.Records) {}

func pausePolicyTest(uint64, string) {}

func routeStageTest(context.Context) error { return nil }
