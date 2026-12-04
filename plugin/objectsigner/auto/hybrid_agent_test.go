package auto_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hiddeco/sshsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh/agent"

	"github.com/go-git/x/plugin/objectsigner/auto"
)

// envRealAgent opts in to TestFromConfigSSHHybridRealAgent.
const envRealAgent = "GOGIT_X_TEST_REAL_SSH_AGENT"

// TestFromConfigSSHHybridRealAgent signs through a real ssh-agent holding an
// ssh-mldsa44-ed25519 key and verifies the result with ssh-keygen -Y verify.
//
// It is opt-in (set GOGIT_X_TEST_REAL_SSH_AGENT=1) and needs OpenSSH 10.6 or
// newer and Go 1.27, whose crypto/mldsa sshsig uses to handle hybrid keys.
// It skips on an OpenSSH or Go too old for the key type, and fails if the
// OpenSSH binaries are missing.
func TestFromConfigSSHHybridRealAgent(t *testing.T) {
	t.Parallel()

	if os.Getenv(envRealAgent) != "1" {
		t.Skipf("set %s=1 to run against a real ssh-agent", envRealAgent)
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id")
	pubLine := newHybridKeyOrSkip(t, keyPath)
	conn := startAgentWithKey(t, dir, keyPath)

	signer, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + strings.TrimSpace(pubLine),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   agent.NewClient(conn),
	})
	require.NoError(t, err)

	message := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\ncommit\n")

	sig, err := signer.Sign(t.Context(), bytes.NewReader(message))
	if err != nil {
		require.ErrorIs(t, err, sshsig.ErrUnsupportedKeyType)
		t.Skipf("sshsig does not support hybrid keys on this Go version: %v", err)
	}

	out, err := sshKeygenVerify(t, dir, pubLine, sig, message)
	require.NoError(t, err, "ssh-keygen -Y verify: %s", out)
	assert.Contains(t, out, `Good "git" signature`)
}

// newHybridKeyOrSkip generates an ssh-mldsa44-ed25519 key at keyPath and
// returns its public key line. It skips the test when ssh-keygen cannot.
func newHybridKeyOrSkip(t *testing.T, keyPath string) string {
	t.Helper()

	for _, bin := range []string{"ssh-keygen", "ssh-agent", "ssh-add"} {
		_, err := exec.LookPath(bin)
		if err != nil {
			t.Fatalf("%s not found, which the opted-in test needs", bin)
		}
	}

	//nolint:gosec // G204: fixed binary; the arguments are test-controlled paths.
	out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "mldsa44-ed25519",
		"-N", "", "-C", "test", "-f", keyPath).CombinedOutput()
	if err != nil {
		t.Skipf("ssh-keygen cannot make mldsa44-ed25519 keys (OpenSSH 10.6 needed): %v: %s", err, out)
	}

	//nolint:gosec // G304: a test-controlled path.
	pub, err := os.ReadFile(keyPath + ".pub")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(pub), hybridKeyType+" "))

	return string(pub)
}

// startAgentWithKey runs ssh-agent on a socket in dir, loads the key at
// keyPath and returns a connection to it.
func startAgentWithKey(t *testing.T, dir, keyPath string) net.Conn {
	t.Helper()

	sock := filepath.Join(dir, "agent.sock")

	ctx, cancel := context.WithCancel(t.Context())
	//nolint:gosec // G204: fixed binary; the argument is a test-controlled path.
	agentCmd := exec.CommandContext(ctx, "ssh-agent", "-D", "-a", sock)
	require.NoError(t, agentCmd.Start())

	t.Cleanup(func() {
		cancel()

		_ = agentCmd.Wait()
	})

	var (
		conn   net.Conn
		dialer net.Dialer
	)

	require.Eventually(t, func() bool {
		var err error

		conn, err = dialer.DialContext(t.Context(), "unix", sock)

		return err == nil
	}, 5*time.Second, 20*time.Millisecond, "ssh-agent did not start")
	t.Cleanup(func() { _ = conn.Close() })

	//nolint:gosec // G204: fixed binary; the argument is a test-controlled path.
	add := exec.CommandContext(t.Context(), "ssh-add", keyPath)

	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)

	out, err := add.CombinedOutput()
	require.NoError(t, err, "ssh-add: %s", out)

	return conn
}

// sshKeygenVerify checks sig over message against pubLine with ssh-keygen -Y
// verify and returns its output.
func sshKeygenVerify(t *testing.T, dir, pubLine string, sig, message []byte) (string, error) {
	t.Helper()

	sigPath := filepath.Join(dir, "msg.sig")
	require.NoError(t, os.WriteFile(sigPath, sig, 0o600))

	allowed := filepath.Join(dir, "allowed_signers")
	require.NoError(t, os.WriteFile(allowed, []byte(`signer@example.com namespaces="git" `+pubLine), 0o600))

	//nolint:gosec // G204: fixed binary; the arguments are test-controlled paths.
	verify := exec.CommandContext(t.Context(), "ssh-keygen", "-Y", "verify",
		"-f", allowed, "-I", "signer@example.com", "-n", "git", "-s", sigPath)
	verify.Stdin = bytes.NewReader(message)

	out, err := verify.CombinedOutput()

	return string(out), err
}
