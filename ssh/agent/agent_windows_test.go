//go:build windows

//nolint:testpackage // tests dial test pipes through the unexported dialPipe helper.
package agent

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"

	"github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPipeName(t *testing.T) string {
	t.Helper()

	b := make([]byte, 8)
	_, err := rand.Read(b)
	require.NoError(t, err)

	return `\\.\pipe\go-git-x-ssh-agent-test-` + hex.EncodeToString(b)
}

func newTestAgent(t *testing.T) (*Agent, *fakeAgent) {
	t.Helper()

	name := testPipeName(t)
	listener, err := winio.ListenPipe(name, nil)
	require.NoError(t, err)

	fake := serveFakeAgent(t, listener)

	client, err := dialPipe(name)
	require.NoError(t, err)

	return client, fake
}

func TestDialPipeNotFound(t *testing.T) {
	t.Parallel()

	client, err := dialPipe(testPipeName(t))
	require.ErrorIs(t, err, ErrAgentNotFound)
	assert.Nil(t, client)
}

func TestPageantClose(t *testing.T) {
	t.Parallel()

	conn := new(pageantConn)
	client := newAgent(conn, conn)

	require.NoError(t, client.Close())
	require.NoError(t, client.Close())

	_, err := conn.Write([]byte{0, 0, 0, 1, 11})
	require.ErrorIs(t, err, os.ErrClosed)

	_, err = client.Signers()
	require.ErrorContains(t, err, os.ErrClosed.Error())
}

func TestQueryShortMessage(t *testing.T) {
	t.Parallel()

	_, err := query([]byte{0, 0})
	require.ErrorIs(t, err, errInvalidMessageFormat)
}
