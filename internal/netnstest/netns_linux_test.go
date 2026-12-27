package netnstest

import "testing"

func TestSkippedTestNames(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"--- SKIP: TestExit (0.01s)\n", "TestExit"},
		{"    --- SKIP: TestBridge/IPv6Forwarding (0.00s)\n", "TestBridge/IPv6Forwarding"},
		{"--- PASS: TestBridge (1.42s)\n", ""},
		{"    bridge_test.go:42: --- SKIP: TestBridge (1.42s)\n", ""},
		{"--- SKIP: TestExit", ""},
	} {
		name, ok := skippedTest([]byte(tc.line))
		if ok != (tc.want != "") || ok && name != tc.want {
			t.Errorf("skippedTest(%q) = %q, %t, want %q", tc.line, name, ok, tc.want)
		}
	}
}
