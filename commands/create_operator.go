package commands

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"go.laravel.com/console"

	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/services"
)

// CreateOperator creates an admin operator account. The password is always read
// from an interactive prompt or standard input, never from CLI flags or args.
type CreateOperator struct {
	handle        string
	role          string
	networkID     string
	passwordStdin bool

	// Stdin overrides os.Stdin in tests when reading a piped password.
	Stdin io.Reader
}

// Name returns the console command name.
func (*CreateOperator) Name() string { return "operator:create" }

// Description returns a short description of the command.
func (*CreateOperator) Description() string {
	return "Create an admin operator account (reads password from prompt or stdin)"
}

// Flags registers command-line flags for CreateOperator.
func (cmd *CreateOperator) Flags(flags *flag.FlagSet) {
	flags.StringVar(&cmd.handle, "handle", "", "Operator handle (2-64 ASCII chars)")
	flags.StringVar(&cmd.role, "role", string(authz.RoleOwner), "Operator role (currently only 'owner')")
	flags.StringVar(&cmd.networkID, "network", "", "Optional network ID to grant access to")
	flags.BoolVar(&cmd.passwordStdin, "password-stdin", false, "Read the operator password from standard input")
}

// Run executes the operator:create console command.
func (cmd *CreateOperator) Run(ctx context.Context, c *console.Console) error {
	handle := strings.TrimSpace(cmd.handle)
	if handle == "" {
		if c.Input == nil {
			return console.Usagef("`--handle` is required when running non-interactively")
		}
		var err error
		handle, err = c.Ask(ctx, "Operator handle", console.Required())
		if err != nil {
			return err
		}
	}

	password, err := cmd.readPassword(ctx, c)
	if err != nil {
		return err
	}

	op, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
		Handle:         handle,
		Role:           authz.Role(strings.TrimSpace(cmd.role)),
		Password:       password,
		GrantNetworkID: strings.TrimSpace(cmd.networkID),
		ActorHandle:    "cli",
	})
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrConflict):
			return fmt.Errorf("operator %q already exists", handle)
		case errors.Is(err, domain.ErrNotFound):
			return fmt.Errorf("network %q not found", strings.TrimSpace(cmd.networkID))
		default:
			return err
		}
	}

	c.Successf("Created operator %q (id=%d, role=%s).", op.Handle, op.ID, op.Role)
	return nil
}

func (cmd *CreateOperator) readPassword(ctx context.Context, c *console.Console) (string, error) {
	// Piped / redirected stdin (or explicit --password-stdin): read one line
	// directly from stdin without echoing.
	if cmd.passwordStdin || c.Input == nil {
		r := cmd.Stdin
		if r == nil {
			r = os.Stdin
		}
		reader := bufio.NewReader(r)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		password := strings.TrimRight(line, "\r\n")
		if password == "" {
			return "", errors.New("password read from stdin is empty")
		}
		return password, nil
	}

	// Interactive terminal or scripted laraveltest.Answer prompt.
	password, err := c.Secret(ctx, "Password", console.Required())
	if err != nil {
		return "", err
	}
	confirm, err := c.Secret(ctx, "Confirm password", console.Required())
	if err != nil {
		return "", err
	}
	if password != confirm {
		return "", errors.New("passwords do not match")
	}
	return password, nil
}
