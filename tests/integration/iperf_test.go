//go:build linux && integration

package integration

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

func checkIperf3(t *testing.T, hosts [2]*testHost, address netip.Addr) {
	iperf, err := exec.LookPath("iperf3")
	if err != nil {
		t.Skipf("cannot run the iperf3 integration test (%v)", err)
	}
	for _, port := range []string{"4242", "4243"} {
		t.Run(port, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			server := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(hosts[1].command.Process.Pid), "-n",
				iperf, "-s", "-1", "-B", address.String(), "-p", port)
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = server.Process.Kill()
				_ = server.Wait()
			}()
			// Inspect the listening socket so a readiness probe does not consume the one-shot server.
			for hostOutput(t, hosts[1], "ss", "-Hlnt", "sport", "=", ":"+port) == "" {
				if ctx.Err() != nil {
					t.Fatal("iperf3 server did not start")
				}
				time.Sleep(10 * time.Millisecond)
			}
			client := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(hosts[0].command.Process.Pid), "-n",
				iperf, "-c", address.String(), "-p", port, "-t", "1", "--connect-timeout", "500", "-J")
			client.Env = append(os.Environ(), "LC_ALL=C")
			out, runErr := client.CombinedOutput()
			if port == "4243" {
				if runErr == nil || !bytes.Contains(out, []byte("Connection timed out")) {
					t.Fatalf("expected an iperf3 connection timeout on the ungranted port: %v\n%s", runErr, out)
				}
				return
			}
			var result struct {
				End struct {
					SumReceived struct {
						Bytes uint64 `json:"bytes"`
					} `json:"sum_received"`
				} `json:"end"`
			}
			if err := json.Unmarshal(out, &result); runErr != nil || err != nil || result.End.SumReceived.Bytes == 0 {
				t.Fatalf("expected received iperf3 data on the granted port: %v, %v\n%s", runErr, err, out)
			}
			t.Logf("iperf3 received %d bytes", result.End.SumReceived.Bytes)
		})
	}
}
