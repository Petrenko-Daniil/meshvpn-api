package commands

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"go.laravel.com/console"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
)

// ImportSigner seals and stores a delegated Ed25519 signer key in
// network_signers after verifying against the pinned authority's chain state
// that the key is active, matches the declared delegated role (admin/service),
// is neither root nor recovery, carries no chain:* scope, never carries
// users:write on a service key (ADR-0041 addendum), and holds at least one
// supported write scope (res:lease, users:create, or admin users:write).
//
// The raw private key seed is read only from stdin or an interactive secret
// prompt, never from CLI flags or arguments, and is never logged.
type ImportSigner struct {
	networkID   string
	role        string
	peersJSON   string
	peersFile   string
	incarnation uint64
	lastSeq     uint64
	prevOpHash  string
	keyStdin    bool
	rotate      bool

	// Stdin overrides os.Stdin in tests when reading a piped private key seed.
	Stdin io.Reader
}

// Name returns the console command name.
func (*ImportSigner) Name() string { return "signer:import" }

// Description returns a short description of the command.
func (*ImportSigner) Description() string {
	return "Import and seal a delegated signer key after verifying it against a pinned authority"
}

// Flags registers command-line flags for ImportSigner.
func (cmd *ImportSigner) Flags(flags *flag.FlagSet) {
	flags.StringVar(&cmd.networkID, "network", "", "Network ID (64 lowercase hex chars)")
	flags.StringVar(&cmd.role, "role", "", "Delegated key role ('admin' or 'service'; never 'root' or 'recovery')")
	flags.StringVar(&cmd.peersJSON, "peers", "", "JSON array of pinned authority peers (prefer --peers-file to avoid exposing secret base paths in argv/sudo logs)")
	flags.StringVar(&cmd.peersFile, "peers-file", "", "Path to a mode-0600 JSON file containing pinned authority peers")
	flags.Uint64Var(&cmd.incarnation, "incarnation", 1, "Author incarnation (>= 1)")
	flags.Uint64Var(&cmd.lastSeq, "last-seq", 0, "Last committed author sequence number (default 0)")
	flags.StringVar(&cmd.prevOpHash, "prev-op-hash", "", "64 lowercase hex hash of last-seq op (required iff --last-seq > 0)")
	flags.BoolVar(&cmd.keyStdin, "key-stdin", false, "Read the 32-byte Ed25519 private key seed (64 hex chars) from stdin")
	flags.BoolVar(&cmd.rotate, "rotate", false, "Explicitly replace an existing signer row (fails if state changed or an op is pending)")
}

// Run executes the signer:import console command.
func (cmd *ImportSigner) Run(ctx context.Context, c *console.Console) error {
	netHex := strings.TrimSpace(cmd.networkID)
	netID, err := signerresolver.ParseHash32Hex(netHex)
	if err != nil {
		return console.Usagef("--network must be 64 lowercase hex characters")
	}

	role := strings.TrimSpace(cmd.role)
	if _, err := signerresolver.ParseRole(role); err != nil {
		return fmt.Errorf("rejected key role: %w", err)
	}

	if cmd.incarnation < 1 {
		return console.Usagef("--incarnation must be >= 1")
	}

	prevHex := strings.TrimSpace(cmd.prevOpHash)
	if cmd.lastSeq == 0 {
		if prevHex != "" {
			return console.Usagef("--prev-op-hash must be empty when --last-seq is 0")
		}
	} else {
		if _, err := signerresolver.ParseHash32Hex(prevHex); err != nil {
			return console.Usagef("--prev-op-hash must be 64 lowercase hex characters when --last-seq > 0")
		}
	}

	rawPeers, err := cmd.readPeersJSON()
	if err != nil {
		return err
	}
	var peers []controlplane.AuthorityPeer
	if err := json.Unmarshal([]byte(rawPeers), &peers); err != nil {
		return console.Usagef("authority peers must be a valid JSON array")
	}
	clientPeers, err := signerresolver.ToClientPeers(peers)
	if err != nil {
		return fmt.Errorf("invalid authority peers: %w", err)
	}

	svcs := services.From(ctx)
	if svcs == nil || svcs.Signers == nil {
		return signerresolver.ErrMissingMasterKey
	}

	seedHex, err := cmd.readKeySeedHex(ctx, c)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(seedHex))
	if err != nil || len(seed) != meshcrypto.SeedSize {
		clear(seed)
		return errors.New("private key seed must be 64 hex characters (32 bytes)")
	}
	defer clear(seed)

	priv, err := meshcrypto.NewKeyFromSeed(seed)
	if err != nil {
		return errors.New("invalid Ed25519 private key seed")
	}
	pub := priv.Public()
	keyID := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])

	// Fail closed immediately if SIGNER_MASTER_KEY is absent or invalid before
	// contacting any authority peer.
	sealed, err := svcs.Signers.SealPrivateKey(rand.Reader, netID, keyID, priv)
	if err != nil {
		return err
	}

	store := dbstore.SignerStore{}
	var existing controlplane.SignerState
	if cmd.rotate {
		existing, err = store.GetSigner(ctx, netHex)
		if err != nil {
			return err
		}
		if existing.PendingOp != nil {
			return controlplane.ErrPendingOpExists
		}
	}

	authClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: priv,
		Peers:     clientPeers,
	})
	if err != nil {
		return fmt.Errorf("invalid authority client configuration: %w", err)
	}
	defer authClient.Close()

	state, head, err := signerresolver.LoadChainState(ctx, authClient, netID)
	if err != nil {
		return err
	}
	del, err := signerresolver.ValidateDelegatedSigner(state, netID, head, priv, role, cmd.incarnation)
	if err != nil {
		if errors.Is(err, signing.ErrForbiddenRole) || errors.Is(err, signing.ErrForbiddenScope) {
			return fmt.Errorf("key rejected by delegated signing policy: %w", err)
		}
		return err
	}
	if del.KeyID() != keyID {
		return controlplane.ErrKeyIDMismatch
	}

	now := time.Now().UTC()
	st := controlplane.SignerState{
		NetworkID:           netHex,
		KeyID:               hex.EncodeToString(keyID[:]),
		KeyRole:             role,
		Incarnation:         cmd.incarnation,
		LastSeq:             cmd.lastSeq,
		PrevOpHash:          prevHex,
		EncryptedPrivateKey: sealed,
		AuthorityPeers:      peers,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if cmd.rotate {
		if err := store.ReplaceSigner(ctx, existing, st); err != nil {
			return err
		}
	} else {
		if err := store.SaveSigner(ctx, st); err != nil {
			return err
		}
	}

	c.Successf(
		"Imported delegated %s signer key %s for network %s (incarnation=%d, peers=%d).",
		st.KeyRole, st.KeyID, st.NetworkID, st.Incarnation, len(clientPeers),
	)
	return nil
}

func (cmd *ImportSigner) readKeySeedHex(ctx context.Context, c *console.Console) (string, error) {
	if cmd.keyStdin || c.Input == nil {
		r := cmd.Stdin
		if r == nil {
			r = os.Stdin
		}
		reader := bufio.NewReader(r)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read private key seed from stdin: %w", err)
		}
		seedHex := strings.TrimRight(line, "\r\n")
		if seedHex == "" {
			return "", errors.New("private key seed read from stdin is empty")
		}
		return seedHex, nil
	}

	seedHex, err := c.Secret(ctx, "Delegated Ed25519 private key seed (64 hex chars)", console.Required())
	if err != nil {
		return "", err
	}
	return seedHex, nil
}

const maxPeersFileBytes = 64 << 10

func (cmd *ImportSigner) readPeersJSON() (string, error) {
	inline := strings.TrimSpace(cmd.peersJSON)
	filePath := strings.TrimSpace(cmd.peersFile)
	if inline != "" && filePath != "" {
		return "", console.Usagef("--peers and --peers-file are mutually exclusive")
	}
	if inline != "" {
		return inline, nil
	}
	if filePath == "" {
		return "", console.Usagef("--peers-file (or --peers) is required")
	}
	f, err := os.Open(filePath) //nolint:gosec // the operator names the file
	if err != nil {
		return "", fmt.Errorf("open --peers-file: %w", err)
	}
	defer f.Close() //nolint:errcheck // read-only file

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat --peers-file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("--peers-file must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("--peers-file permissions %04o are too open; require 0600 or stricter", info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPeersFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read --peers-file: %w", err)
	}
	if len(data) > maxPeersFileBytes {
		return "", fmt.Errorf("--peers-file exceeds maximum size of %d bytes", maxPeersFileBytes)
	}
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return "", console.Usagef("--peers-file is empty")
	}
	return raw, nil
}
