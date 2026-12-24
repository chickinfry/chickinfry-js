package invitations_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chickinfry/chickinfry/adapters/database/postgresql"
	"github.com/chickinfry/chickinfry/auth/migration"
	"github.com/chickinfry/chickinfry/contract"
	"github.com/jackc/pgx/v5"
)

// The PostgreSQL adapter is internal, so the suites that drive it live beside it.
func scriptDirectory(script string) string {
	switch script {
	case "verify-sessions.js", "verify-invites.js", "verify-postgres.js":
		return filepath.Join("internal", "database", "test")
	}
	return "test"
}

func TestInvitationsWithPostgreSQL(t *testing.T) {
	root := os.Getenv("CHIK_JS_RUNTIME_ROOT")
	if root == "" {
		t.Fatal("CHIK_JS_RUNTIME_ROOT is required")
	}
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s failed: %v\n%s", name, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	container := "chik-invites-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "docker", "rm", "-f", "-v", container).CombinedOutput(); err != nil {
			t.Errorf("container cleanup failed: %v\n%s", err, out)
		}
	})
	// No --rm: a container that stops during startup has to keep its exit code and logs.
	run("docker", "run", "-d", "--name", container, "-e", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256", "-e", "POSTGRES_PASSWORD=disposable",
		"-e", "POSTGRES_USER=chik", "-e", "POSTGRES_DB=chik", "-p", "127.0.0.1::5432", "postgres:17-alpine")
	// Starting the database is not what this test checks, so it has a limit of its own.
	const startupLimit = 2 * time.Minute
	startup, cancelStartup := context.WithTimeout(t.Context(), startupLimit)
	defer cancelStartup()
	failStartup := func(reason string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		logs, err := exec.CommandContext(ctx, "docker", "logs", "--tail", "40", container).CombinedOutput()
		if err != nil {
			logs = []byte("unavailable: " + err.Error())
		}
		t.Fatalf("disposable PostgreSQL %s; last log lines:\n%s", reason, strings.ReplaceAll(string(logs), "disposable", "[redacted]"))
	}
	var connection string
	for {
		state, err := exec.CommandContext(startup, "docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", container).Output()
		switch status, exitCode, _ := strings.Cut(strings.TrimSpace(string(state)), " "); {
		case startup.Err() != nil:
		case err != nil:
			failStartup("could not be inspected: " + err.Error())
		case status != "running":
			failStartup("stopped during startup (" + status + ", exit code " + exitCode + ")")
		default:
			// The published port can be missing for a moment; the next round looks again.
			if address, err := exec.CommandContext(startup, "docker", "port", container, "5432/tcp").Output(); err == nil {
				connection = "postgresql://chik:disposable@" + strings.TrimSpace(string(address)) + "/chik?sslmode=disable"
			}
		}
		if connection != "" && postgresql.Probe(startup, connection) == nil {
			break
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-startup.Done():
			failStartup("did not become ready within " + startupLimit.String())
		}
	}
	cert, key := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
		"-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1")
	run("docker", "cp", cert, container+":/tmp/cert.pem")
	run("docker", "cp", key, container+":/tmp/key.pem")
	run("docker", "exec", "-u", "root", container, "chown", "postgres:postgres", "/tmp/cert.pem", "/tmp/key.pem")
	run("docker", "exec", "-u", "root", container, "chmod", "600", "/tmp/key.pem")
	for _, statement := range []string{
		"ALTER SYSTEM SET ssl='on'", "ALTER SYSTEM SET ssl_cert_file='/tmp/cert.pem'",
		"ALTER SYSTEM SET ssl_key_file='/tmp/key.pem'", "SELECT pg_reload_conf()",
	} {
		run("docker", "exec", "-u", "postgres", container, "psql", "-U", "chik", "-d", "chik", "-v", "ON_ERROR_STOP=1", "-c", statement)
	}
	module, err := migration.Load()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), connection)
	if err != nil {
		t.Fatal("cannot connect to the disposable authentication database")
	}
	defer conn.Close(context.Background())
	// Recreate the applied ledger before the authentication-time upgrade.
	features := slices.Sorted(maps.Keys(module.Features))
	for _, feature := range features {
		// Projects without Google or GitHub sign-in never get these tables; they are added below.
		if feature == "oauth" {
			continue
		}
		for _, step := range module.Features[feature] {
			if step.Name == "authenticated_at" {
				continue
			}
			tx, err := conn.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(t.Context(), string(step.SQL)); err != nil {
				tx.Rollback(t.Context())
				t.Fatalf("authentication module step %s/%d failed", feature, step.Version)
			}
			_, err = tx.Exec(
				t.Context(),
				`INSERT INTO public.app_auth_migrations(feature,version,name,digest,phase) VALUES($1,$2,$3,$4,$5)`,
				step.Feature,
				step.Version,
				step.Name,
				hex.EncodeToString(step.Digest[:]),
				string(step.Phase),
			)
			if err != nil {
				tx.Rollback(t.Context())
				t.Fatal("cannot record the authentication module step")
			}
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal("cannot commit the authentication module step")
			}
		}
	}
	if err := conn.Close(t.Context()); err != nil {
		t.Fatal("cannot close the authentication module setup connection")
	}
	// Bounded cleanup must not compete with expired sessions from earlier suites.
	run("docker", "exec", "-u", "postgres", container, "psql", "-U", "chik", "-d", "postgres",
		"-v", "ON_ERROR_STOP=1", "-c", "CREATE DATABASE chik_runtime TEMPLATE chik")
	runtimeURL, err := url.Parse(connection)
	if err != nil {
		t.Fatal("cannot parse the disposable authentication database address")
	}
	runtimeURL.Path = "/chik_runtime"
	runtimeConnection := runtimeURL.String()
	var legacyToken [32]byte
	rand.Read(legacyToken[:])
	legacyCredential := base64.RawURLEncoding.EncodeToString(legacyToken[:])
	legacyHash := sha256.Sum256([]byte(legacyCredential))
	var legacyRefreshToken [32]byte
	rand.Read(legacyRefreshToken[:])
	legacyRefreshHash := sha256.Sum256([]byte(base64.RawURLEncoding.EncodeToString(legacyRefreshToken[:])))
	legacy, err := pgx.Connect(t.Context(), runtimeConnection)
	if err != nil {
		t.Fatal("cannot connect to the disposable upgrade database")
	}
	t.Cleanup(func() { legacy.Close(context.Background()) })
	if _, err := legacy.Exec(t.Context(), `INSERT INTO app_auth_users(id,email)
		VALUES ('11111111-1111-4111-8111-111111111111','upgrade@example.test')`); err != nil {
		t.Fatal("cannot create the existing user")
	}
	if _, err := legacy.Exec(t.Context(), `INSERT INTO app_auth_sessions(id,user_id,token_hash,user_session_version,transport,expires_at)
		VALUES ('22222222-2222-4222-8222-222222222222','11111111-1111-4111-8111-111111111111',$1,1,'native',now()+interval '1 hour')`,
		hex.EncodeToString(legacyHash[:])); err != nil {
		t.Fatal("cannot create the existing session")
	}
	if _, err := legacy.Exec(t.Context(), `INSERT INTO app_auth_refresh_tokens(session_id,token_hash,expires_at)
		VALUES ('22222222-2222-4222-8222-222222222222',$1,now()+interval '1 hour')`,
		hex.EncodeToString(legacyRefreshHash[:])); err != nil {
		t.Fatal("cannot create the existing refresh token")
	}
	if _, err := legacy.Exec(t.Context(), `INSERT INTO app_auth_device_requests(device_code_hash,user_code_hash,status,user_id,expires_at,approved_at)
		VALUES ('fixture-device','fixture-user','approved','11111111-1111-4111-8111-111111111111',now()+interval '1 hour',now())`); err != nil {
		t.Fatal("cannot create the existing approved device request")
	}
	const ledgerRows = `SELECT jsonb_agg(to_jsonb(m) ORDER BY feature,version)::text FROM app_auth_migrations m WHERE name <> 'authenticated_at'`
	var priorLedger, upgradedLedger string
	if err := legacy.QueryRow(t.Context(), ledgerRows).Scan(&priorLedger); err != nil {
		t.Fatal("cannot read the original authentication ledger")
	}
	auth := contract.Auth{Core: true, MFA: true, Methods: []string{contract.AuthMethodDevice, contract.AuthMethodEmailPassword}}
	for _, database := range []string{runtimeConnection, connection} {
		schema := contract.Database{}.Schema
		plan, err := postgresql.PlanWithAuth(t.Context(), database, schema, auth)
		if err != nil {
			t.Fatal(err)
		}
		changes := plan.ReviewChanges()
		if !plan.Changed || plan.Destructive || len(changes) != 2 ||
			changes[0].Description != "Authentication migration core/2" ||
			changes[1].Description != "Authentication migration device_authorization/2" {
			t.Fatal("expected only the two additive authentication-time steps")
		}
		result, err := postgresql.ApplyWithAuth(t.Context(), database, schema, plan.Digest, auth)
		if err != nil || !result.Applied {
			t.Fatalf("authentication-time migration was not applied: %v", err)
		}
	}
	if err := legacy.QueryRow(t.Context(), ledgerRows).Scan(&upgradedLedger); err != nil || upgradedLedger != priorLedger {
		t.Fatal("authentication upgrade changed the existing ledger")
	}
	var preservedDevice bool
	if err := legacy.QueryRow(t.Context(), `SELECT authenticated_at IS NULL FROM app_auth_device_requests WHERE device_code_hash='fixture-device'`).Scan(&preservedDevice); err != nil || !preservedDevice {
		t.Fatal("existing device confirmation time did not remain unknown")
	}
	if replay, err := postgresql.PlanWithAuth(t.Context(), runtimeConnection, contract.Database{}.Schema, auth); err != nil || replay.Changed {
		t.Fatalf("authentication-time migration did not converge: %v", err)
	}
	oauthURL := *runtimeURL
	oauthURL.Path = "/chik_oauth"
	oauthConnection := oauthURL.String()
	runScript := func(script, connection string) {
		t.Run(script, func(t *testing.T) {
			command := exec.CommandContext(
				t.Context(),
				"node",
				"--test",
				"--test-reporter=tap",
				filepath.Join(root, scriptDirectory(script), script),
			)
			command.Dir = root
			command.Env = append(os.Environ(),
				"CHIK_TEST_DATABASE_URL="+connection,
				"CHIK_TEST_RUNTIME_DATABASE_URL="+runtimeConnection,
				"CHIK_TEST_OAUTH_DATABASE_URL="+oauthConnection,
				"CHIK_TEST_LEGACY_AUTH_SESSION="+legacyCredential,
				"CHIK_TEST_DATABASE_CA="+cert,
				"CHIK_TEST_DATABASE_KEY="+key,
				"CHIK_REQUIRE_URL_CORPUS=1",
			)
			out, err := command.CombinedOutput()
			summary := []string{}
			for line := range strings.SplitSeq(string(out), "\n") {
				if strings.HasPrefix(line, "# tests ") || strings.HasPrefix(line, "# pass ") ||
					strings.HasPrefix(line, "# fail ") || strings.HasPrefix(line, "# skipped ") {
					summary = append(summary, line)
				}
			}
			if err != nil {
				pattern := regexp.MustCompile(
					regexp.QuoteMeta(script) + `:[0-9]+:[0-9]+|ERR_[A-Z_]+|code: '[A-Z0-9]{5}'`,
				)
				summary = append(summary, pattern.FindAllString(string(out), -1)...)
			}
			t.Log(strings.Join(summary, ", "))
			if err != nil {
				t.Fatalf("%s failed: %v (raw output omitted to protect authentication values)", script, err)
			}
			if !slices.Contains(summary, "# skipped 0") {
				t.Fatalf("%s did not report zero skipped tests", script)
			}
		})
	}
	// The email suite spends about two minutes in the one-second response floor of accepted
	// requests, so it runs beside the other suites on its own copy of the database, where its
	// fake clock and cleanup passes cannot remove their rows.
	run("docker", "exec", "-u", "postgres", container, "psql", "-U", "chik", "-d", "postgres",
		"-v", "ON_ERROR_STOP=1", "-c", "CREATE DATABASE chik_email TEMPLATE chik")
	emailURL := *runtimeURL
	emailURL.Path = "/chik_email"
	email := make(chan struct{})
	go func() {
		defer close(email)
		runScript("verify-auth-email.js", emailURL.String())
	}()
	for _, script := range []string{
		"verify-sessions.js", "verify-invites.js", "verify-postgres.js", "verify-signup-hook.js",
		"verify-auth-runtime.js", "verify-auth-device.js", "verify-queue-runtime.js",
	} {
		runScript(script, connection)
	}
	<-email
	// Add Google and GitHub sign-in to the project above, and start another project with only those and passwords.
	run("docker", "exec", "-u", "postgres", container, "psql", "-U", "chik", "-d", "postgres",
		"-v", "ON_ERROR_STOP=1", "-c", "CREATE DATABASE chik_oauth")
	for database, auth := range map[string]contract.Auth{
		connection: {Core: true, MFA: true, Methods: []string{
			contract.AuthMethodDevice, contract.AuthMethodEmailPassword, contract.AuthMethodGitHub, contract.AuthMethodGoogle}},
		oauthConnection: {Core: true, Methods: []string{
			contract.AuthMethodEmailPassword, contract.AuthMethodGitHub, contract.AuthMethodGoogle}},
	} {
		plan, err := postgresql.PlanWithAuth(t.Context(), database, contract.Database{}.Schema, auth)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := postgresql.ApplyWithAuth(t.Context(), database, contract.Database{}.Schema, plan.Digest, auth); err != nil || !result.Applied {
			t.Fatalf("provider sign-in migration was not applied: %v", err)
		}
	}
	runScript("verify-auth-oauth.js", connection)
}
