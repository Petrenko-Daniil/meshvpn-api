package commands

import (
	"context"
	"flag"
	"strings"
	"time"

	"go.laravel.com/console"

	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/core/oplog"
)

// RecoverSigner inspects the pending operation without contacting an authority.
// Retirement explicitly abandons delivery and never certifies a rejection.
type RecoverSigner struct {
	networkID, expected, operator string
	retire                        bool
}

// Name returns the command name.
func (*RecoverSigner) Name() string { return "signer:recover" }

// Description describes the command.
func (*RecoverSigner) Description() string {
	return "Inspect a pending signer operation or retire its incarnation while retaining reservations"
}

// Flags declares the command flags.
func (cmd *RecoverSigner) Flags(flags *flag.FlagSet) {
	flags.StringVar(&cmd.networkID, "network", "", "Network ID (64 lowercase hex characters)")
	flags.BoolVar(&cmd.retire, "retire", false, "Stop retries and start a fresh signer incarnation. The old operation may still take effect.")
	flags.StringVar(&cmd.expected, "expect-op", "", "Full pending operation hash from inspection, required with --retire")
	flags.StringVar(&cmd.operator, "operator", "", "Active network owner handle for the console audit record, required with --retire")
}

// Run executes the recovery.
func (cmd *RecoverSigner) Run(ctx context.Context, c *console.Console) error {
	if _, err := signerresolver.ParseHash32Hex(cmd.networkID); err != nil {
		return console.Usagef("--network must be 64 lowercase hex characters")
	}
	if cmd.retire {
		if _, err := signerresolver.ParseHash32Hex(cmd.expected); err != nil || strings.TrimSpace(cmd.operator) == "" {
			return console.Usagef("--retire requires --expect-op and --operator")
		}
	} else if cmd.expected != "" || cmd.operator != "" {
		return console.Usagef("omit --expect-op and --operator for inspection")
	}
	store := dbstore.SignerStore{}
	st, err := store.GetSigner(ctx, cmd.networkID)
	if err != nil {
		return err
	}
	if st.PendingOp == nil && !cmd.retire {
		c.Line("No pending signer operation.")
		return nil
	}
	op, err := st.PendingOperation()
	if err != nil {
		return err
	}
	p := st.PendingOp
	c.Linef("network=%s key=%s incarnation=%d seq=%d created=%s op_hash=%s", st.NetworkID, st.KeyID, p.Incarnation, p.Seq, p.CreatedAt.UTC().Format(time.RFC3339), p.OpHash)
	c.Linef("entity_type=%d entity_id=%x action=%d", op.Body.Entity.Type, op.Body.Entity.ID, op.Body.Action)
	if op.Body.Entity.Type == oplog.EntitySeatLease {
		c.Warn("Seat lease operation. Retirement keeps the seat reserved until the result is verified.")
	}
	if !cmd.retire {
		c.Warn("Inspect all authority peers and quiesce writers before retirement. The operation may still take effect.")
		return nil
	}
	if p.OpHash != cmd.expected {
		return controlplane.ErrChainConflict
	}
	if err := store.RetirePendingOp(ctx, st, strings.TrimSpace(cmd.operator)); err != nil {
		return err
	}
	c.Successf("Started signer incarnation %d. Existing reservations remain in place.", st.Incarnation+1)
	return nil
}
