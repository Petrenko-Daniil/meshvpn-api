package commands

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"go.laravel.com/console"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/services"
)

// DisableOperator disables an admin operator account.
type DisableOperator struct {
	handle string
}

// Name returns the console command name.
func (*DisableOperator) Name() string { return "operator:disable" }

// Description returns a short description of the command.
func (*DisableOperator) Description() string {
	return "Disable an admin operator account and revoke its sessions and known browsers"
}

// Flags registers command-line flags for DisableOperator.
func (cmd *DisableOperator) Flags(flags *flag.FlagSet) {
	flags.StringVar(&cmd.handle, "handle", "", "Operator handle")
}

// Run executes the operator:disable console command.
func (cmd *DisableOperator) Run(ctx context.Context, c *console.Console) error {
	handle := strings.TrimSpace(cmd.handle)
	if handle == "" {
		return console.Usagef("`--handle` is required")
	}
	op, err := services.From(ctx).Auth.DisableOperator(ctx, handle)
	if errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("operator %q not found", handle)
	}
	if err != nil {
		return err
	}
	c.Successf("Disabled operator %q (id=%d).", op.Handle, op.ID)
	return nil
}
