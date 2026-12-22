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
	"meshvpn.local/admin-api/services"
)

// ChangeOperatorPassword changes an admin operator's password and revokes all of
// its sessions and known browsers. Both passwords are read from an interactive
// prompt or from standard input (current password line, then new password
// line), never from CLI flags or args.
type ChangeOperatorPassword struct {
	handle        string
	passwordStdin bool

	// Stdin overrides os.Stdin in tests when reading piped passwords.
	Stdin io.Reader
}

// Name returns the console command name.
func (*ChangeOperatorPassword) Name() string { return "operator:password" }

// Description returns a short description of the command.
func (*ChangeOperatorPassword) Description() string {
	return "Change an admin operator's password and revoke its sessions and known browsers (reads passwords from prompt or stdin)"
}

// Flags registers command-line flags for ChangeOperatorPassword.
func (cmd *ChangeOperatorPassword) Flags(flags *flag.FlagSet) {
	flags.StringVar(&cmd.handle, "handle", "", "Operator handle")
	flags.BoolVar(&cmd.passwordStdin, "password-stdin", false, "Read the current and new passwords from standard input, one per line")
}

// Run executes the operator:password console command.
func (cmd *ChangeOperatorPassword) Run(ctx context.Context, c *console.Console) error {
	handle := strings.TrimSpace(cmd.handle)
	if handle == "" {
		return console.Usagef("`--handle` is required")
	}
	current, next, err := cmd.readPasswords(ctx, c)
	if err != nil {
		return err
	}

	svc := services.From(ctx).Auth
	op, err := svc.OperatorByHandle(ctx, handle)
	if errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("operator %q not found", handle)
	}
	if err != nil {
		return err
	}
	err = svc.ChangePassword(ctx, domainauth.ChangePasswordInput{
		OperatorID: op.ID,
		Current:    current,
		New:        next,
	})
	if errors.Is(err, domain.ErrInvalidCredentials) {
		return fmt.Errorf("current password for operator %q is incorrect", handle)
	}
	if err != nil {
		return err
	}
	c.Successf("Changed password of operator %q (id=%d) and revoked its sessions and known browsers.", op.Handle, op.ID)
	return nil
}

func (cmd *ChangeOperatorPassword) readPasswords(ctx context.Context, c *console.Console) (string, string, error) {
	// Piped / redirected stdin (or explicit --password-stdin): read two lines
	// directly from stdin without echoing.
	if cmd.passwordStdin || c.Input == nil {
		r := cmd.Stdin
		if r == nil {
			r = os.Stdin
		}
		reader := bufio.NewReader(r)
		current, err := readPasswordLine(reader)
		if err != nil {
			return "", "", fmt.Errorf("read current password from stdin: %w", err)
		}
		next, err := readPasswordLine(reader)
		if err != nil {
			return "", "", fmt.Errorf("read new password from stdin: %w", err)
		}
		return current, next, nil
	}

	// Interactive terminal or scripted laraveltest.Answer prompt.
	current, err := c.Secret(ctx, "Current password", console.Required())
	if err != nil {
		return "", "", err
	}
	next, err := c.Secret(ctx, "New password", console.Required())
	if err != nil {
		return "", "", err
	}
	confirm, err := c.Secret(ctx, "Confirm new password", console.Required())
	if err != nil {
		return "", "", err
	}
	if next != confirm {
		return "", "", errors.New("passwords do not match")
	}
	return current, next, nil
}

func readPasswordLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		return "", errors.New("password is empty")
	}
	return password, nil
}
