package controller

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/matthewgall/key-daemon/internal/authkeys"
	"github.com/matthewgall/key-daemon/internal/config"
	"github.com/matthewgall/key-daemon/internal/discovery"
	"github.com/matthewgall/key-daemon/internal/logger"
	"github.com/matthewgall/key-daemon/internal/sysinfo"
	"github.com/matthewgall/key-daemon/internal/user"
	"golang.org/x/crypto/ssh"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// newTestController creates a Controller configured for root-mode tests.
// This avoids single-user filtering so tests can manage arbitrary users.
func newTestController(t *testing.T, path string, log *logger.Logger) *Controller {
	t.Helper()
	ctrl := New(path, log, "test")
	ctrl.isRootFn = func() bool { return true }
	ctrl.currentUserFn = func() (string, error) { return "testuser", nil }
	return ctrl
}

func TestRestore(t *testing.T) {
	log := logger.New(logger.ErrorLevel)
	ctrl := newTestController(t, writeConfig(t, ""), log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.manager = &mockManager{}

	if err := ctrl.Restore(context.Background(), "testuser"); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if !ctrl.manager.(*mockManager).restoreCalled {
		t.Error("expected RestoreLatestBackup to be called")
	}
}

func TestRestoreRequiresUsernameAsRoot(t *testing.T) {
	log := logger.New(logger.ErrorLevel)
	ctrl := New(writeConfig(t, ""), log, "test")
	ctrl.isRootFn = func() bool { return true }

	err := ctrl.Restore(context.Background(), "")
	if err == nil {
		t.Fatal("expected error when username is empty as root")
	}
	if !strings.Contains(err.Error(), "username is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRestoreDefaultsToCurrentUserWhenNotRoot(t *testing.T) {
	log := logger.New(logger.ErrorLevel)
	ctrl := New(writeConfig(t, ""), log, "test")
	ctrl.isRootFn = func() bool { return false }
	ctrl.currentUserFn = func() (string, error) { return "testuser", nil }
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.manager = &mockManager{}

	if err := ctrl.Restore(context.Background(), ""); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if !ctrl.manager.(*mockManager).restoreCalled {
		t.Error("expected RestoreLatestBackup to be called")
	}
}

func TestWriteAndReadStatus(t *testing.T) {
	log := logger.New(logger.ErrorLevel)
	ctrl := newTestController(t, writeConfig(t, ""), log)
	statusPath := filepath.Join(t.TempDir(), "status.json")
	ctrl.statusPath = statusPath

	cfg, err := config.Load(writeConfig(t, `
users:
  - name: root
    sources:
      - github:coder
`))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	if err := ctrl.writeStatus(cfg, true, 3, 7); err != nil {
		t.Fatalf("write status: %v", err)
	}
	if _, err := os.Stat(statusPath); err != nil {
		t.Errorf("status file not created: %v", err)
	}

	status, err := ctrl.Status()
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status.Users != 3 || status.Keys != 7 || !status.LastSyncOK {
		t.Errorf("unexpected status: %+v", status)
	}
}

func TestSyncHappyPath(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	logBuf := &strings.Builder{}
	log := logger.New(logger.DebugLevel)
	log.SetOutput(logBuf)

	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	if !ctrl.manager.(*mockManager).syncCalled {
		t.Error("manager.Sync was not called")
	}
}

func TestSyncSkipsMissingUsers(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: nobody
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return nil, errors.New("user not found")
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}

	err := ctrl.Sync(context.Background())
	if err == nil {
		t.Fatal("expected Sync to report error for missing user")
	}
	if !strings.Contains(err.Error(), "nobody") {
		t.Errorf("error should mention user: %v", err)
	}
}

func TestSyncFailOpenOnFetchError(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{err: errors.New("network down")}
	ctrl.manager = &mockManager{}

	err := ctrl.Sync(context.Background())
	if err != nil {
		t.Fatalf("expected fail-open, got error: %v", err)
	}
	if ctrl.manager.(*mockManager).syncCalled {
		t.Error("manager.Sync should not be called when fetch fails")
	}
}

func TestSyncFailOpenOnInvalidKeys(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "<!DOCTYPE html><html>bad</html>"}
	ctrl.manager = &mockManager{}

	err := ctrl.Sync(context.Background())
	if err != nil {
		t.Fatalf("expected fail-open on invalid keys, got error: %v", err)
	}
	if ctrl.manager.(*mockManager).syncCalled {
		t.Error("manager.Sync should not be called when keys are invalid")
	}
}

func TestRunHonoursContextCancellation(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}
	ctrl.interval = 1 * time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}

func TestRunSIGHUPReloads(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}
	ctrl.interval = 1 * time.Hour

	sigCh := make(chan os.Signal, 1)
	ctrl.testSignalCh = sigCh

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	// Wait for initial sync, then trigger SIGHUP.
	time.Sleep(50 * time.Millisecond)
	sigCh <- syscall.SIGHUP

	// Wait for reload sync, then stop.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}

	m := ctrl.manager.(*mockManager)
	if m.syncCount < 2 {
		t.Errorf("expected at least 2 syncs (initial + SIGHUP), got %d", m.syncCount)
	}
}

func TestSyncDiscoversAndAugmentsUsers(t *testing.T) {
	path := writeConfig(t, `
discover_user_configs: true
allowed_user_sources:
  - github
users:
  - name: globaluser
    sources:
      - github:globaluser
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}

	// Inject a discoverer that returns one new user and augments an existing one.
	ctrl.discoverer = &mockDiscoverer{
		users: []discovery.User{
			{
				Name:    "globaluser",
				HomeDir: t.TempDir(),
				UID:     1000,
				Sources: []config.Source{{Type: "github", Value: "extra"}},
			},
			{
				Name:    "discovereduser",
				HomeDir: t.TempDir(),
				UID:     1001,
				Sources: []config.Source{{Type: "github", Value: "discovered"}},
			},
		},
	}

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	if ctrl.manager.(*mockManager).syncCount != 2 {
		t.Errorf("expected 2 syncs, got %d", ctrl.manager.(*mockManager).syncCount)
	}
}

func TestSyncSingleUserMode(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - github:matthewgall
  - name: coder
    sources:
      - github:coder
`)

	log := logger.New(logger.DebugLevel)
	ctrl := New(path, log, "test")
	ctrl.isRootFn = func() bool { return false }
	ctrl.currentUserFn = func() (string, error) { return "coder", nil }
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 104, GID: 111, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	m := ctrl.manager.(*mockManager)
	if m.syncCount != 1 {
		t.Errorf("expected 1 sync for current user, got %d", m.syncCount)
	}
}

func TestSyncSingleUserModeMissingGlobalConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.yaml")

	log := logger.New(logger.DebugLevel)
	ctrl := New(path, log, "test")
	ctrl.isRootFn = func() bool { return false }
	ctrl.currentUserFn = func() (string, error) { return "coder", nil }
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 104, GID: 111, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}
	ctrl.discoverer = &mockDiscoverer{
		users: []discovery.User{
			{Name: "coder", HomeDir: t.TempDir(), UID: 104, Sources: []config.Source{{Type: "github", Value: "coder"}}},
		},
	}

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	m := ctrl.manager.(*mockManager)
	if m.syncCount != 1 {
		t.Errorf("expected 1 sync for discovered current user, got %d", m.syncCount)
	}
}

func TestSyncDiscoveryError(t *testing.T) {
	path := writeConfig(t, `
discover_user_configs: true
allowed_user_sources:
  - github
users:
  - name: root
    sources:
      - github:matthewgall
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.discoverer = &mockDiscoverer{err: errors.New("discovery failed")}

	if err := ctrl.Sync(context.Background()); err == nil {
		t.Fatal("expected error from discovery")
	}
}

func TestRunSIGTERMShutsDown(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyMaterialHere test@example.com"}
	ctrl.manager = &mockManager{}
	ctrl.interval = 1 * time.Hour

	sigCh := make(chan os.Signal, 1)
	ctrl.testSignalCh = sigCh

	ctx := context.Background()
	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	time.Sleep(50 * time.Millisecond)
	sigCh <- syscall.SIGTERM

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after SIGTERM")
	}
}

// mockProvider is a test double for keyProvider.
type mockProvider struct {
	keys string
	err  error
}

func (m *mockProvider) FetchAll(ctx context.Context, sources []config.Source) (string, error) {
	return m.keys, m.err
}

// mockManager is a test double for keyManager.
type mockManager struct {
	syncCalled    bool
	syncCount     int
	restoreCalled bool
	err           error
}

func (m *mockManager) Sync(u *user.Info, managedKeys string, validate authkeys.ValidateFunc) (bool, error) {
	m.syncCalled = true
	m.syncCount++
	return true, m.err
}

func (m *mockManager) Preview(u *user.Info, managedKeys string, validate authkeys.ValidateFunc) (string, bool, error) {
	return managedKeys, true, m.err
}

func (m *mockManager) RestoreLatestBackup(u *user.Info) error {
	m.restoreCalled = true
	return m.err
}

// mockDiscoverer is a test double for userDiscoverer.
type mockDiscoverer struct {
	users []discovery.User
	err   error
}

func (m *mockDiscoverer) Discover() ([]discovery.User, error) {
	return m.users, m.err
}

var _ keyProvider = (*mockProvider)(nil)
var _ keyManager = (*mockManager)(nil)
var _ userDiscoverer = (*mockDiscoverer)(nil)

func TestBuildUserListPublicIPTargeting(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
external_ip_url: https://ipinfo.io/ip
users:
  - name: root
    sources:
      - github:everywhere
  - name: public-host
    sources:
      - github:public-admins
    when:
      public_ip: 203.0.113.0/24
`))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	ctrl := New("", logger.New(logger.ErrorLevel), "dev")
	ctrl.externalIPFn = func(ctx context.Context, client *http.Client, url string) (net.IP, error) {
		return net.ParseIP("203.0.113.42"), nil
	}
	if err := ctrl.refreshExternalIP(context.Background(), cfg); err != nil {
		t.Fatalf("refreshExternalIP: %v", err)
	}

	users, err := ctrl.buildUserList(cfg)
	if err != nil {
		t.Fatalf("buildUserList: %v", err)
	}

	names := make([]string, len(users))
	for i, u := range users {
		names[i] = u.Name
	}
	want := "root,public-host"
	got := strings.Join(names, ",")
	if got != want {
		t.Errorf("got users %q, want %q", got, want)
	}

	// Now fail the external IP lookup; public-host should be skipped.
	ctrl.externalIPFn = func(ctx context.Context, client *http.Client, url string) (net.IP, error) {
		return nil, errors.New("network down")
	}
	ctrl.sysInfo.ExternalIP = nil
	_ = ctrl.refreshExternalIP(context.Background(), cfg)

	users, err = ctrl.buildUserList(cfg)
	if err != nil {
		t.Fatalf("buildUserList: %v", err)
	}
	names = make([]string, len(users))
	for i, u := range users {
		names[i] = u.Name
	}
	want = "root"
	got = strings.Join(names, ",")
	if got != want {
		t.Errorf("after external IP failure got users %q, want %q", got, want)
	}
}

func TestBuildUserListTargeting(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
users:
  - name: root
    sources:
      - github:everywhere
  - name: ubuntu-web
    sources:
      - github:ubuntuweb
    when:
      os: ubuntu
      hostname: "web-*"
  - name: db-only
    sources:
      - github:dbonly
    when:
      hostname: "db-*"
`))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	ctrl := New("", logger.New(logger.ErrorLevel), "dev")
	ctrl.sysInfo = sysinfo.Info{
		Hostname: "web-eu-01",
		OSID:     "ubuntu",
	}

	users, err := ctrl.buildUserList(cfg)
	if err != nil {
		t.Fatalf("buildUserList: %v", err)
	}

	names := make([]string, len(users))
	for i, u := range users {
		names[i] = u.Name
	}
	want := "root,ubuntu-web"
	got := strings.Join(names, ",")
	if got != want {
		t.Errorf("got users %q, want %q", got, want)
	}
}

func authLine(t *testing.T, priv any) string {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func TestSyncRejectsWeakKeys(t *testing.T) {
	weakRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	strongRSA, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}

	path := writeConfig(t, `
key_strength:
  rsa_min_bits: 3072
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	logBuf := &strings.Builder{}
	log := logger.New(logger.DebugLevel)
	log.SetOutput(logBuf)

	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: authLine(t, weakRSA) + "\n" + authLine(t, strongRSA)}
	mgr := &mockManager{}
	ctrl.manager = mgr

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if !mgr.syncCalled {
		t.Error("strong key should still install alongside a rejected weak key")
	}

	if !strings.Contains(logBuf.String(), "rejected keys below configured strength") {
		t.Errorf("expected strength rejection log, got: %s", logBuf.String())
	}
}

func TestSyncAllWeakKeysRetainsExisting(t *testing.T) {
	weakRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	path := writeConfig(t, `
key_strength:
  rsa_min_bits: 3072
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	logBuf := &strings.Builder{}
	log := logger.New(logger.DebugLevel)
	log.SetOutput(logBuf)

	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: authLine(t, weakRSA)}
	mgr := &mockManager{}
	ctrl.manager = mgr

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync should fail open, got error: %v", err)
	}
	if mgr.syncCalled {
		t.Error("manager must not be called when every key is rejected")
	}
	if !strings.Contains(logBuf.String(), "retaining existing managed keys") {
		t.Errorf("expected retain-existing log, got: %s", logBuf.String())
	}
}

func TestSyncStrengthDisabledByDefault(t *testing.T) {
	weakRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	log := logger.New(logger.DebugLevel)
	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: authLine(t, weakRSA)}
	mgr := &mockManager{}
	ctrl.manager = mgr

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if !mgr.syncCalled {
		t.Error("weak keys must install when key_strength is not configured")
	}
}

// syntheticPQLine builds an authorized_keys line for an algorithm key-daemon has
// never heard of, standing in for a future post-quantum key type.
func syntheticPQLine(algo string) string {
	body := append([]byte{0x00, 0x00, 0x00, byte(len(algo))}, []byte(algo)...)
	payload := append(body, 0, 0, 0, 4)
	payload = append(payload, bytes.Repeat([]byte{0x5a}, 4)...)
	return algo + " " + base64.StdEncoding.EncodeToString(payload)
}

func TestSyncDropsUnknownKeyTypesByDefault(t *testing.T) {
	path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	logBuf := &strings.Builder{}
	log := logger.New(logger.DebugLevel)
	log.SetOutput(logBuf)

	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: syntheticPQLine("ml-dsa-65")}
	mgr := &mockManager{}
	ctrl.manager = mgr

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !strings.Contains(logBuf.String(), "unrecognised algorithms") {
		t.Errorf("expected drop warning, got: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "unknown_key_types: accept") {
		t.Errorf("expected remediation hint in log, got: %s", logBuf.String())
	}
}

func TestSyncPreservesUnknownKeyTypesWhenAccepted(t *testing.T) {
	path := writeConfig(t, `
unknown_key_types: accept
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	logBuf := &strings.Builder{}
	log := logger.New(logger.DebugLevel)
	log.SetOutput(logBuf)

	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})
	ctrl.provider = &mockProvider{keys: syntheticPQLine("ml-dsa-65")}
	mgr := &mockManager{}
	ctrl.manager = mgr

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !mgr.syncCalled {
		t.Error("unknown algorithm keys must be installed when unknown_key_types is accept")
	}
	if strings.Contains(logBuf.String(), "unrecognised algorithms") {
		t.Errorf("should not warn about dropped keys when accepting: %s", logBuf.String())
	}
}

// TestSyncUnknownKeysSurviveStrengthFloor covers the interaction that would
// otherwise make unknown_key_types: accept useless: a configured key_strength
// floor must not quietly strip algorithms it cannot measure.
func TestSyncUnknownKeysSurviveStrengthFloor(t *testing.T) {
	path := writeConfig(t, `
unknown_key_types: accept
key_strength:
  rsa_min_bits: 3072
  ec_min_bits: 384
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

	logBuf := &strings.Builder{}
	log := logger.New(logger.DebugLevel)
	log.SetOutput(logBuf)

	ctrl := newTestController(t, path, log)
	ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
		return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
	})

	weakRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.provider = &mockProvider{keys: authLine(t, weakRSA) + "\n" + syntheticPQLine("ml-dsa-65")}
	mgr := &mockManager{}
	ctrl.manager = mgr

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !mgr.syncCalled {
		t.Fatal("the PQ key alone should still be installed")
	}
	if !strings.Contains(logBuf.String(), "could not be measured") {
		t.Errorf("expected unchecked-key notice, got: %s", logBuf.String())
	}
}

// TestSyncBlocksOptionInjection drives the real sync path with a key source that
// tries to smuggle a login-time command, which is the escalation this guard
// exists to prevent.
func TestSyncBlocksOptionInjection(t *testing.T) {
	const material = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDExampleKeyMaterialHere1234567890abcdefghij"

	cases := []struct {
		name    string
		prefix  string
		wantErr bool
	}{
		{"plain command", `command="id" `, true},
		{"comma hidden command", `from="1.2.3.4",command="id" `, true},
		{"env injection", `environment="LD_PRELOAD=/tmp/x.so" `, true},
		{"cert authority", `cert-authority `, true},
		{"restrictive only", `from="1.2.3.4" `, false},
		{"no options", ``, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, `
users:
  - name: root
    sources:
      - url:https://example.com/keys
`)

			logBuf := &strings.Builder{}
			log := logger.New(logger.DebugLevel)
			log.SetOutput(logBuf)

			ctrl := newTestController(t, path, log)
			ctrl.resolver = resolverFunc(func(name string) (*user.Info, error) {
				return &user.Info{Name: name, UID: 0, GID: 0, HomeDir: t.TempDir()}, nil
			})
			ctrl.provider = &mockProvider{keys: tc.prefix + "ssh-rsa " + material}

			mgr := &captureManager{}
			ctrl.manager = mgr

			if err := ctrl.Sync(context.Background()); err != nil {
				t.Fatalf("Sync should fail open, got %v", err)
			}

			wrote := strings.Contains(mgr.managed, "command=") ||
				strings.Contains(mgr.managed, "environment=") ||
				strings.Contains(mgr.managed, "cert-authority")
			if tc.wantErr && wrote {
				t.Errorf("dangerous option reached authorized_keys: %q", mgr.managed)
			}
			if !tc.wantErr && !mgr.syncCalled {
				t.Error("expected the key to be installed")
			}
		})
	}
}

// captureManager records the managed payload handed to the writer.
type captureManager struct {
	mockManager
	managed string
}

func (m *captureManager) Sync(u *user.Info, managedKeys string, validate authkeys.ValidateFunc) (bool, error) {
	m.syncCalled = true
	m.managed = managedKeys
	return true, nil
}
