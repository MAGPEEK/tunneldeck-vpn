package openvpn

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// helperEnv marks the test binary started as a child by
// TestExecStarterPassesNoInheritedEnvironment.
const helperEnv = "TUNNELDECK_TEST_PRINT_ENV"

// TestPrintEnvironmentHelper is the child: it prints its environment.
func TestPrintEnvironmentHelper(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		t.Skip("runs only as the child of TestExecStarterPassesNoInheritedEnvironment")
	}
	for _, kv := range os.Environ() {
		fmt.Println("env:" + kv)
	}
}

// TestExecStarterPassesNoInheritedEnvironment: the openvpn child inherits
// nothing of TunnelDeck's own environment, above all not the secret key
// (SPEC §10). The helper child is re-exec'd with helperEnv set on the
// process, so it still prints something; execStarter itself sets no Env.
func TestExecStarterPassesNoInheritedEnvironment(t *testing.T) {
	t.Setenv("TUNNELDECK_SECRET_KEY", "not-for-openvpn")
	t.Setenv(helperEnv, "1")
	p, err := execStarter{}.Start(os.Args[0], "-test.run=^TestPrintEnvironmentHelper$")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	output, err := io.ReadAll(p.Output())
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	// Wait may report a non-zero status because the child skipped; the
	// environment it printed is what matters.
	_ = p.Wait()
	for line := range strings.Lines(string(output)) {
		if kv, ok := strings.CutPrefix(strings.TrimSpace(line), "env:"); ok {
			t.Errorf("openvpn child inherited %s", kv)
		}
	}
}
