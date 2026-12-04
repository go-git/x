package auto_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-billy/v6/osfs"
	"github.com/hiddeco/sshsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/go-git/x/plugin/objectsigner/auto"
)

// hybridKeyType is the OpenSSH 10.6 hybrid ML-DSA-44 and Ed25519 key type,
// which golang.org/x/crypto/ssh cannot parse.
const hybridKeyType = "ssh-mldsa44-ed25519"

// errDecodingKeyData is part of the error for key data that is not base64.
const errDecodingKeyData = "decoding key data"

// errOpaqueAgent is returned for every operation opaqueAgent lacks.
var errOpaqueAgent = errors.New("opaqueAgent: operation not supported")

// opaqueAgent is an agent.Agent that lists keys as opaque blobs, as an agent
// holding keys of a type unknown to golang.org/x/crypto/ssh would.
type opaqueAgent struct {
	keys []*agent.Key
}

var _ agent.Agent = (*opaqueAgent)(nil)

func (a *opaqueAgent) List() ([]*agent.Key, error) { return a.keys, nil }

// Sign always fails: signing through an opaque key needs sshsig support for
// the type, which only TestFromConfigSSHHybridRealAgent covers, against a
// real agent.
func (a *opaqueAgent) Sign(gossh.PublicKey, []byte) (*gossh.Signature, error) {
	return nil, errOpaqueAgent
}

func (a *opaqueAgent) Add(agent.AddedKey) error { return errOpaqueAgent }
func (a *opaqueAgent) Remove(gossh.PublicKey) error {
	return errOpaqueAgent
}
func (a *opaqueAgent) RemoveAll() error    { return errOpaqueAgent }
func (a *opaqueAgent) Lock([]byte) error   { return errOpaqueAgent }
func (a *opaqueAgent) Unlock([]byte) error { return errOpaqueAgent }
func (a *opaqueAgent) Signers() ([]gossh.Signer, error) {
	return nil, errOpaqueAgent
}

// hybridBlob returns a public-key blob of the given type: the type name
// followed by filler key material of the given seed. It is well-formed on the
// wire but is not a key golang.org/x/crypto/ssh can parse.
func hybridBlob(keyType string, seed byte) []byte {
	return gossh.Marshal(struct {
		Name string
		Key  []byte
	}{keyType, bytes.Repeat([]byte{seed}, 64)})
}

// authorizedLine renders blob as an authorized_keys line of declared type.
func authorizedLine(declared string, blob []byte, comment string) string {
	line := declared + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}

	return line
}

// serveAgent exposes impl through a real golang.org/x/crypto/ssh/agent client,
// so the tests exercise how that client lists keys it cannot parse.
//
//nolint:ireturn // agent.ExtendedAgent is the client's own interface.
func serveAgent(t *testing.T, impl agent.Agent) agent.ExtendedAgent {
	t.Helper()

	server, client := net.Pipe()

	go func() { _ = agent.ServeAgent(impl, server) }()

	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	return agent.NewClient(client)
}

func keyIDOf(t *testing.T, s auto.Signer) string {
	t.Helper()

	k, ok := s.(interface{ KeyID() string })
	require.True(t, ok, "signer does not expose KeyID")

	return k.KeyID()
}

func blobFingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)

	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// agentWithKeys returns a served agent listing the target hybrid blob between
// two decoy hybrid blobs of the same type.
//
//nolint:ireturn // agent.ExtendedAgent is the client's own interface.
func agentWithKeys(t *testing.T, target []byte) agent.ExtendedAgent {
	t.Helper()

	return serveAgent(t, &opaqueAgent{keys: []*agent.Key{
		{Format: hybridKeyType, Blob: hybridBlob(hybridKeyType, 1), Comment: "decoy"},
		{Format: hybridKeyType, Blob: target, Comment: "target"},
		{Format: hybridKeyType, Blob: hybridBlob(hybridKeyType, 3), Comment: "decoy"},
	}})
}

// keyringWithHybrid returns a key of a known type from a new keyring, and the
// keys that agent lists followed by an opaque entry for the hybrid blob.
//
//nolint:ireturn // gossh.PublicKey is an external interface; no concrete type is accessible.
func keyringWithHybrid(t *testing.T, hybrid []byte) (gossh.PublicKey, []*agent.Key) {
	t.Helper()

	keyring := agent.NewKeyring()
	known := addAgentKey(t, keyring, "")

	keys, err := keyring.List()
	require.NoError(t, err)

	return known, append(keys, &agent.Key{Format: hybridKeyType, Blob: hybrid, Comment: ""})
}

func TestFromConfigSSHHybridKeyLiteral(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)

	// Sanity check the premise: x/crypto cannot parse this key.
	//nolint:dogsled // API returns 5 values; only err is needed.
	_, _, _, _, err := gossh.ParseAuthorizedKey([]byte(authorizedLine(hybridKeyType, target, "")))
	require.Error(t, err)

	for name, literal := range map[string]string{
		"key:: literal":                 "key::" + authorizedLine(hybridKeyType, target, ""),
		"key:: literal with comment":    "key::" + authorizedLine(hybridKeyType, target, "me@example.com"),
		"key:: literal, tab separators": "key::" + hybridKeyType + "\t" + base64.StdEncoding.EncodeToString(target),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			signer, err := auto.FromConfig(auto.Config{
				SigningKey: literal,
				Format:     auto.FormatSSH,
				FS:         nil,
				SSHAgent:   agentWithKeys(t, target),
			})
			require.NoError(t, err)
			assert.Equal(t, blobFingerprint(target), keyIDOf(t, signer))
		})
	}
}

func TestFromConfigSSHHybridPubFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := hybridBlob(hybridKeyType, 2)

	require.NoError(t, os.WriteFile(
		filepath.Join(dir, sshPubKeyFile),
		[]byte(authorizedLine(hybridKeyType, target, "me@example.com")+"\n"),
		0o600,
	))

	signer, err := auto.FromConfig(auto.Config{
		SigningKey: sshPubKeyFile,
		Format:     auto.FormatSSH,
		FS:         osfs.New(dir),
		SSHAgent:   agentWithKeys(t, target),
	})
	require.NoError(t, err)
	assert.Equal(t, blobFingerprint(target), keyIDOf(t, signer))
}

// A key of an unparsable type that the agent does not hold is an error, and
// the private key file next to it is not consulted. Only the .pub subtest can
// detect such a fallback, as a literal cannot name a path.
func TestFromConfigSSHHybridNotInAgent(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := hybridBlob(hybridKeyType, 9)
	present := hybridBlob(hybridKeyType, 2)

	// A parsable private key next to the .pub file must not be used.
	writeSSHKey(t, filepath.Join(dir, sshKeyFile))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, sshPubKeyFile),
		[]byte(authorizedLine(hybridKeyType, missing, "")+"\n"),
		0o600,
	))

	for name, key := range map[string]string{
		"key:: literal": "key::" + authorizedLine(hybridKeyType, missing, ""),
		".pub path":     sshPubKeyFile,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := auto.FromConfig(auto.Config{
				SigningKey: key,
				Format:     auto.FormatSSH,
				FS:         osfs.New(dir),
				SSHAgent:   agentWithKeys(t, present),
			})
			require.ErrorIs(t, err, auto.ErrNoPrivateKey)
			assert.Contains(t, err.Error(), "no keys found matching signingKey")
		})
	}
}

// Keys of a type x/crypto can parse keep the old path: a malformed one is a
// parse error, not "no keys found", even though the blob is well-formed on
// the wire.
func TestFromConfigSSHKnownTypeStillParsed(t *testing.T) {
	t.Parallel()

	// Well-formed on the wire, but not a valid ed25519 key (wrong length).
	bad := hybridBlob(gossh.KeyAlgoED25519, 1)
	listed := &opaqueAgent{keys: []*agent.Key{{Format: gossh.KeyAlgoED25519, Blob: bad, Comment: ""}}}

	_, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + authorizedLine(gossh.KeyAlgoED25519, bad, ""),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   serveAgent(t, listed),
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, auto.ErrNoPrivateKey)
	assert.Contains(t, err.Error(), "parsing SSH public key")
}

// A hybrid key and keys of a known type can share an agent: each literal
// selects its own key.
func TestFromConfigSSHHybridAlongsideKnownKey(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)
	known, keys := keyringWithHybrid(t, target)

	served := serveAgent(t, &opaqueAgent{keys: keys})

	signer, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + strings.TrimSpace(string(gossh.MarshalAuthorizedKey(known))),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   served,
	})
	require.NoError(t, err)
	assert.Equal(t, gossh.FingerprintSHA256(known), keyIDOf(t, signer))

	signer, err = auto.FromConfig(auto.Config{
		SigningKey: "key::" + authorizedLine(hybridKeyType, target, ""),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   served,
	})
	require.NoError(t, err)
	assert.Equal(t, blobFingerprint(target), keyIDOf(t, signer))
}

// A .pub file may hold several entries and comments. The first entry decides
// the key, also when it is of a type x/crypto cannot parse and a later one is
// not.
func TestFromConfigSSHHybridPubFileFirstEntryWins(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)
	known, keys := keyringWithHybrid(t, target)

	knownLine := string(gossh.MarshalAuthorizedKey(known))
	hybridLine := authorizedLine(hybridKeyType, target, "me@example.com") + "\n"

	for name, content := range map[string]string{
		"hybrid then known":              hybridLine + knownLine,
		"comment lines then hybrid":      "# my keys\n\n" + hybridLine + knownLine,
		"hybrid with CRLF then known":    strings.Replace(hybridLine, "\n", "\r\n", 1) + knownLine,
		"hybrid only, no trailing break": strings.TrimSuffix(hybridLine, "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, sshPubKeyFile), []byte(content), 0o600))

			signer, err := auto.FromConfig(auto.Config{
				SigningKey: sshPubKeyFile,
				Format:     auto.FormatSSH,
				FS:         osfs.New(dir),
				SSHAgent:   serveAgent(t, &opaqueAgent{keys: keys}),
			})
			require.NoError(t, err)
			assert.Equal(t, blobFingerprint(target), keyIDOf(t, signer))
		})
	}
}

// A .pub file without an entry is an error, with the message x/crypto gives.
func TestFromConfigSSHPubFileWithoutEntry(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]string{
		"empty":         "",
		"comments only": "# nothing here\n\n# still nothing\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, sshPubKeyFile), []byte(content), 0o600))

			_, err := auto.FromConfig(auto.Config{
				SigningKey: sshPubKeyFile,
				Format:     auto.FormatSSH,
				FS:         osfs.New(dir),
				SSHAgent:   agent.NewKeyring(),
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "parsing SSH public key")
			assert.Contains(t, err.Error(), "no key found")
		})
	}
}

// ssh-mldsa-44 is a type x/crypto knows, but only parses with Go 1.27. Where
// it does not, the key is still selected by its bytes.
func TestFromConfigSSHMLDSAKeyWithoutGoSupport(t *testing.T) {
	t.Parallel()

	const keyType = "ssh-mldsa-44"

	blob := hybridBlob(keyType, 4)

	_, probeErr := gossh.ParsePublicKey(blob)
	require.Error(t, probeErr, "the filler is not a valid ML-DSA key")

	_, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + authorizedLine(keyType, blob, ""),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   serveAgent(t, &opaqueAgent{keys: []*agent.Key{{Format: keyType, Blob: blob, Comment: ""}}}),
	})

	if errors.Is(probeErr, errors.ErrUnsupported) {
		require.NoError(t, err)

		return
	}

	// With support, the filler is an invalid key and rejected as one.
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parsing SSH public key")
}

// Malformed literals are rejected rather than matched against the agent.
func TestFromConfigSSHHybridMalformedLiteral(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)
	b64 := base64.StdEncoding.EncodeToString(target)
	emptyBody := gossh.Marshal(struct{ Name string }{hybridKeyType})

	for name, tcase := range map[string]struct{ literal, want string }{
		"declared type differs from blob type": {"key::ssh-mldsa44-other " + b64, "does not match"},
		"invalid base64":                       {"key::" + hybridKeyType + " !!!not-base64!!!", errDecodingKeyData},
		"blob is truncated":                    {"key::" + authorizedLine(hybridKeyType, target[:6], ""), "reading key type"},
		"no blob":                              {"key::" + hybridKeyType, "no key data"},
		"key data has a type name and no key":  {"key::" + authorizedLine(hybridKeyType, emptyBody, ""), "no key"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := auto.FromConfig(auto.Config{
				SigningKey: tcase.literal,
				Format:     auto.FormatSSH,
				FS:         nil,
				SSHAgent:   agentWithKeys(t, target),
			})
			require.Error(t, err)
			require.NotErrorIs(t, err, auto.ErrNoPrivateKey)
			assert.Contains(t, err.Error(), "parsing SSH public key")
			assert.Contains(t, err.Error(), tcase.want)
		})
	}
}

// A key:: literal may carry more fields than the type and the key; they are
// ignored.
func TestFromConfigSSHHybridLiteralTrailingFields(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)

	signer, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + authorizedLine(hybridKeyType, target, "work laptop 2026"),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   agentWithKeys(t, target),
	})
	require.NoError(t, err)
	assert.Equal(t, blobFingerprint(target), keyIDOf(t, signer))
}

// A .pub file whose first entry names a key type x/crypto cannot parse, but is
// damaged, is an error: a later entry must not be selected in its place.
func TestFromConfigSSHHybridPubFileDamagedFirstEntry(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)
	known, keys := keyringWithHybrid(t, target)

	knownLine := string(gossh.MarshalAuthorizedKey(known))
	b64 := base64.StdEncoding.EncodeToString(target)
	emptyBody := gossh.Marshal(struct{ Name string }{hybridKeyType})

	for name, tcase := range map[string]struct{ first, want string }{
		"declared type differs from blob type": {"ssh-mldsa44-other " + b64, "does not match"},
		"empty key body":                       {authorizedLine(hybridKeyType, emptyBody, ""), "no key"},
		"invalid base64":                       {hybridKeyType + " !!!not-base64!!!", errDecodingKeyData},
		"truncated blob":                       {authorizedLine(hybridKeyType, target[:6], ""), "reading key type"},
		"known type name in place of the key":  {hybridKeyType + " ssh-ed25519", errDecodingKeyData},
		"type with no key data":                {hybridKeyType, "no key data"},
		"unknown sk- type, damaged":            {"sk-unknown@example.com !!!not-base64!!!", errDecodingKeyData},
		"unknown ecdsa- type, damaged":         {"ecdsa-sha2-unknown !!!not-base64!!!", errDecodingKeyData},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, sshPubKeyFile), []byte(tcase.first+"\n"+knownLine), 0o600))

			_, err := auto.FromConfig(auto.Config{
				SigningKey: sshPubKeyFile,
				Format:     auto.FormatSSH,
				FS:         osfs.New(dir),
				SSHAgent:   serveAgent(t, &opaqueAgent{keys: keys}),
			})
			require.Error(t, err)
			require.NotErrorIs(t, err, auto.ErrNoPrivateKey)
			assert.Contains(t, err.Error(), "parsing SSH public key")
			assert.Contains(t, err.Error(), tcase.want)
		})
	}
}

// An options prefix before a key of a type x/crypto cannot parse is not
// understood: the line is not an entry, so it is skipped like any other, and
// without a later entry there is no key.
func TestFromConfigSSHHybridPubFileOptionsUnsupported(t *testing.T) {
	t.Parallel()

	target := hybridBlob(hybridKeyType, 2)
	entry := authorizedLine(hybridKeyType, target, "")

	for name, line := range map[string]string{
		"single option":          "restrict " + entry,
		"quoted option":          `command="x" ` + entry,
		"quoted option, spaces":  `from="1.2.3.4, 5.6.7.8" ` + entry,
		"junk before the entry":  "foo bar baz\n" + entry,
		"junk line only, 1 word": "junk",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, sshPubKeyFile), []byte(line+"\n"), 0o600))

			_, err := auto.FromConfig(auto.Config{
				SigningKey: sshPubKeyFile,
				Format:     auto.FormatSSH,
				FS:         osfs.New(dir),
				SSHAgent:   agentWithKeys(t, target),
			})
			require.Error(t, err)
			require.NotErrorIs(t, err, auto.ErrNoPrivateKey)
			assert.Contains(t, err.Error(), "parsing SSH public key")
		})
	}
}

// An entry of a type x/crypto can parse keeps the old path: options are
// understood, quoted or not, and lines that are not entries are skipped.
func TestFromConfigSSHKnownTypePubFileUnchanged(t *testing.T) {
	t.Parallel()

	keyring := agent.NewKeyring()
	known := addAgentKey(t, keyring, "")
	knownLine := string(gossh.MarshalAuthorizedKey(known))

	for name, content := range map[string]string{
		"plain":                           knownLine,
		"options prefix":                  `command="x",restrict ` + knownLine,
		"single-token option prefix":      "restrict " + knownLine,
		"quoted option with a space":      `command="a b" ` + knownLine,
		"quoted options, spaces, several": `from="1.2.3.4, 5.6.7.8",restrict ` + knownLine,
		"option naming a key type":        `command="ssh-ed25519 foo" ` + knownLine,
		"garbage line, then entry":        "garbage\n" + knownLine,
		"junk line of several words":      "foo bar baz\n" + knownLine,
		"prose line, then entry":          "Host example\n" + knownLine,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, sshPubKeyFile), []byte(content), 0o600))

			signer, err := auto.FromConfig(auto.Config{
				SigningKey: sshPubKeyFile,
				Format:     auto.FormatSSH,
				FS:         osfs.New(dir),
				SSHAgent:   keyring,
			})
			require.NoError(t, err)
			assert.Equal(t, gossh.FingerprintSHA256(known), keyIDOf(t, signer))
		})
	}
}

// ssh-dss is not parsed by x/crypto, so such an agent key is selected by its
// bytes. sshsig does not support the type, so signing with it fails.
func TestFromConfigSSHDSSKeyFailsToSign(t *testing.T) {
	t.Parallel()

	const keyType = "ssh-dss"

	blob := hybridBlob(keyType, 5)

	signer, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + authorizedLine(keyType, blob, ""),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   serveAgent(t, &opaqueAgent{keys: []*agent.Key{{Format: keyType, Blob: blob, Comment: ""}}}),
	})
	require.NoError(t, err)

	_, err = signer.Sign(t.Context(), strings.NewReader("hello\n"))
	require.ErrorIs(t, err, sshsig.ErrUnsupportedKeyType)
}

// The detection of keys x/crypto cannot parse rests on how it reports them,
// as it has no typed error. This pins what the detection relies on.
func TestCryptoReportsUnparsableKeyTypes(t *testing.T) {
	t.Parallel()

	_, err := gossh.ParsePublicKey(hybridBlob(hybridKeyType, 1))
	require.ErrorContains(t, err, "unknown key algorithm")

	_, err = gossh.ParsePublicKey(gossh.Marshal(struct{ Name string }{gossh.KeyAlgoED25519}))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "unknown key algorithm")
}

// An error does not repeat an unbounded key type name from the input.
func TestFromConfigSSHHybridLongTypeNameInError(t *testing.T) {
	t.Parallel()

	declared := "ssh-" + strings.Repeat("x", 500)
	blob := hybridBlob("ssh-"+strings.Repeat("y", 500), 1)

	_, err := auto.FromConfig(auto.Config{
		SigningKey: "key::" + authorizedLine(declared, blob, ""),
		Format:     auto.FormatSSH,
		FS:         nil,
		SSHAgent:   agent.NewKeyring(),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match")
	assert.Less(t, len(err.Error()), 500)
}
