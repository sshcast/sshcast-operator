package config

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"stingr.net/go/sshcast-proto/pkg/auth"
)

func TestConfigDefaultsAndEnvFallbacks(t *testing.T) {
	tmp := t.TempDir()
	sysconfigPath := filepath.Join(tmp, "sysconfig")
	if _, _, err := InitSysconfigFile(sysconfigPath); err != nil {
		t.Fatalf("InitSysconfigFile: %v", err)
	}

	t.Setenv("STATE_DIRECTORY", "")
	t.Setenv("SSHCAST_GITHUB_CLIENT_ID", "")
	t.Setenv("SSHCAST_GITHUB_CLIENT_SECRET", "")

	cfg, err := Load("", sysconfigPath)
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.DefaultExpiresDays != 7 {
		t.Fatalf("expected DefaultExpiresDays 7, got %d", cfg.DefaultExpiresDays)
	}
	if cfg.DBPath != "/var/lib/sshcast-operator/operator.db" {
		t.Fatalf("expected default DBPath /var/lib/sshcast-operator/operator.db, got %q", cfg.DBPath)
	}
	if !cfg.AllowLegacyEd25519 {
		t.Fatalf("expected default AllowLegacyEd25519 true during Phase 2 migration")
	}
	if !strings.HasPrefix(cfg.OperatorPubKeyToken(), "sc_op_pub2_") {
		t.Fatalf("expected InitSysconfigFile to generate v2 operator pubkey token, got %q", cfg.OperatorPubKeyToken())
	}
	if !cfg.AutoApprove {
		t.Fatalf("expected default AutoApprove true")
	}
	if cfg.MinGitHubAccountAgeDays != 30 {
		t.Fatalf("expected default MinGitHubAccountAgeDays 30, got %d", cfg.MinGitHubAccountAgeDays)
	}

	stateDir := filepath.Join(tmp, "state")
	t.Setenv("STATE_DIRECTORY", stateDir+":/ignored/second")
	t.Setenv("SSHCAST_GITHUB_CLIENT_ID", "env-client-id")
	t.Setenv("SSHCAST_GITHUB_CLIENT_SECRET", "env-client-secret")

	tomlPath := filepath.Join(tmp, "operator.toml")
	if err := os.WriteFile(tomlPath, []byte(`
public_url = "https://sshcast.example.com/"
auto_approve = false
allow_legacy_ed25519 = false
min_github_account_age_days = 14
`), 0600); err != nil {
		t.Fatalf("WriteFile operator.toml: %v", err)
	}

	cfg2, err := Load(tomlPath, sysconfigPath)
	if err != nil {
		t.Fatalf("Load with overrides: %v", err)
	}
	if cfg2.DBPath != filepath.Join(stateDir, "operator.db") {
		t.Fatalf("expected DBPath under STATE_DIRECTORY, got %q", cfg2.DBPath)
	}
	if cfg2.PublicURL != "https://sshcast.example.com" {
		t.Fatalf("expected trimmed PublicURL, got %q", cfg2.PublicURL)
	}
	if cfg2.AutoApprove {
		t.Fatalf("expected AutoApprove false from TOML")
	}
	if cfg2.AllowLegacyEd25519 {
		t.Fatalf("expected AllowLegacyEd25519 false from TOML")
	}
	if cfg2.MinGitHubAccountAgeDays != 14 {
		t.Fatalf("expected MinGitHubAccountAgeDays 14, got %d", cfg2.MinGitHubAccountAgeDays)
	}
	if cfg2.GitHubClientID != "env-client-id" || cfg2.GitHubClientSecret != "env-client-secret" {
		t.Fatalf("expected GitHub env fallbacks, got id=%q secret=%q", cfg2.GitHubClientID, cfg2.GitHubClientSecret)
	}
}

func TestOperatorKeysAndUserPubkeyParsingV1AndV2(t *testing.T) {
	privTok, pubTok, priv, pub, err := GenerateOperatorKeypair()
	if err != nil {
		t.Fatalf("GenerateOperatorKeypair: %v", err)
	}
	if !strings.HasPrefix(privTok, OperatorPrivPrefixV2) || !strings.HasPrefix(pubTok, OperatorPubPrefixV2) {
		t.Fatalf("expected v2 prefixes, got priv=%q pub=%q", privTok, pubTok)
	}
	parsedPriv, parsedPub, err := ParseOperatorPrivKey(privTok)
	if err != nil {
		t.Fatalf("ParseOperatorPrivKey(v2): %v", err)
	}
	if !bytes.Equal(parsedPub, pub) || !bytes.Equal(parsedPriv.SeedBytes(), priv.SeedBytes()) {
		t.Fatalf("v2 operator key roundtrip mismatch")
	}

	// Legacy v1 operator key + dual-CA loading via SSHCAST_OPERATOR_LEGACY_KEY
	legacyKey, err := auth.GenerateEd25519Key()
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	legacyTok := OperatorPrivPrefix + hex.EncodeToString(legacyKey.SeedBytes())
	tmp := t.TempDir()
	sysconfigPath := filepath.Join(tmp, "sysconfig")
	if err := os.WriteFile(sysconfigPath, []byte(
		"SSHCAST_OPERATOR_KEY=\""+privTok+"\"\n"+
			"SSHCAST_OPERATOR_LEGACY_KEY=\""+legacyTok+"\"\n",
	), 0600); err != nil {
		t.Fatalf("WriteFile sysconfig: %v", err)
	}
	t.Setenv("SSHCAST_OPERATOR_KEY", "")
	t.Setenv("SSHCAST_OPERATOR_LEGACY_KEY", "")
	cfg, err := Load("", sysconfigPath)
	if err != nil {
		t.Fatalf("Load dual-CA config: %v", err)
	}
	if cfg.OperatorPrivKey == nil || cfg.LegacyOperatorPrivKey == nil {
		t.Fatalf("expected both primary v2 and legacy operator keys loaded")
	}
	if !strings.HasPrefix(cfg.LegacyOperatorPubKeyToken(), OperatorPubPrefix) {
		t.Fatalf("expected legacy operator pubkey token, got %q", cfg.LegacyOperatorPubKeyToken())
	}

	// User pubkey parsing: accepts v2 and v1 user tokens, rejects operator tokens
	uV2, err := auth.GenerateHybridKey()
	if err != nil {
		t.Fatalf("GenerateHybridKey: %v", err)
	}
	uV2Tok, _ := auth.FormatUserPubKeyToken(uV2.PublicKeyBytes())
	uV2Parsed, err := ParseUserPubKey(uV2Tok)
	if err != nil || !bytes.Equal(uV2Parsed, uV2.PublicKeyBytes()) {
		t.Fatalf("ParseUserPubKey(v2): err=%v", err)
	}
	uV1Tok, _ := auth.FormatUserPubKeyToken(legacyKey.PublicKeyBytes())
	uV1Parsed, err := ParseUserPubKey(uV1Tok)
	if err != nil || !bytes.Equal(uV1Parsed, legacyKey.PublicKeyBytes()) {
		t.Fatalf("ParseUserPubKey(v1): err=%v", err)
	}
	if _, err := ParseUserPubKey(pubTok); err == nil {
		t.Fatalf("expected ParseUserPubKey to reject operator token")
	}
}
