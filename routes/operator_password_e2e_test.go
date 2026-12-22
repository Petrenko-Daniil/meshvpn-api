package routes_test

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
	"time"

	"go.laravel.com/console"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/commands"
	authhandler "meshvpn.local/admin-api/handlers/auth"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain/auth"
)

const devNewPassword = "fake-test-password-789"

// runOperatorPassword runs operator:password with the given flags and piped
// stdin (current password line, then new password line).
func runOperatorPassword(t *testing.T, client *laraveltest.Client, stdin string, args ...string) error {
	t.Helper()
	cmd := &commands.ChangeOperatorPassword{Stdin: strings.NewReader(stdin)}
	fs := flag.NewFlagSet("operator:password", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cmd.Flags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var out bytes.Buffer
	c := console.New(nil, &out, &out)
	err := cmd.Run(client.Context(), c)
	if strings.Contains(out.String(), devNewPassword) || strings.Contains(out.String(), devPassword) {
		t.Fatal("operator:password output leaked a password")
	}
	return err
}

func TestOperatorPasswordCommandRevokesSessionsAndDevices(t *testing.T) {
	client := newDeviceClient(t, nil)
	ctx := client.Context()
	first := client.NewBrowser().WithIP("192.0.2.60").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	c := setCookie(first.Header, authhandler.DeviceCookieName)

	op, err := dbstore.AuthStore{}.FindOperatorByHandle(ctx, devHandle)
	if err != nil {
		t.Fatal(err)
	}
	if err := runOperatorPassword(t, client, devPassword+"\n"+devNewPassword+"\n", "--handle="+devHandle); err != nil {
		t.Fatal(err)
	}
	dev, err := dbstore.AuthStore{}.FindDeviceByTokenHash(ctx, auth.HashToken(c.Value))
	if err != nil || dev.RevokedAt == nil {
		t.Fatalf("device not revoked by operator:password: %+v, %v", dev, err)
	}
	if sessions, err := (dbstore.AuthStore{}).ListActiveOperatorSessions(ctx, op.ID, time.Now(), 10); err != nil || len(sessions) != 0 {
		t.Fatalf("operator:password left active sessions: %+v, %v", sessions, err)
	}
	client.NewBrowser().WithIP("192.0.2.61").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(401)
	client.NewBrowser().WithIP("192.0.2.61").PostJSON("/api/v1/auth/login", loginBody(devNewPassword)).AssertStatus(200)
}

func TestOperatorPasswordCommandRejectsWrongCurrentPassword(t *testing.T) {
	client := newDeviceClient(t, nil)
	ctx := client.Context()
	op, err := dbstore.AuthStore{}.FindOperatorByHandle(ctx, devHandle)
	if err != nil {
		t.Fatal(err)
	}
	if err := runOperatorPassword(t, client, "wrong-test-password\n"+devNewPassword+"\n", "--handle="+devHandle); err == nil {
		t.Fatal("wrong current password accepted")
	}
	if err := runOperatorPassword(t, client, devPassword+"\nshort\n", "--handle="+devHandle); err == nil {
		t.Fatal("short new password accepted")
	}
	if err := runOperatorPassword(t, client, devPassword+"\n"+devNewPassword+"\n", "--handle=nobody-here"); err == nil {
		t.Fatal("unknown handle accepted")
	}
	if _, err := (dbstore.AuthStore{}).FindOperatorByHandle(ctx, devHandle); err != nil || op.PasswordHash == "" {
		t.Fatalf("operator changed unexpectedly: %v", err)
	}
	client.NewBrowser().WithIP("192.0.2.62").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
}
