package config

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/crypto/bcrypt"
	"stingr.net/go/sshcast-proto/pkg/auth"
)

const (
	OperatorPrivPrefix   = "sc_op_priv_"
	OperatorPrivPrefixV2 = "sc_op_priv2_"
	OperatorPubPrefix    = auth.OperatorPubKeyPrefixV1
	OperatorPubPrefixV2  = auth.OperatorPubKeyPrefixV2
	DefaultSysconfig     = "/etc/sysconfig/sshcast-operator"
)

type UserEntry struct {
	Username     string `toml:"username" json:"username"`
	PasswordHash string `toml:"password_hash" json:"password_hash"`
}

type Config struct {
	SysconfigPath          string            `toml:"-" name:"sysconfig" default:"/etc/sysconfig/sshcast-operator" help:"Path to /etc/sysconfig/sshcast-operator when SSHCAST_OPERATOR_KEY is not in env." placeholder:"PATH"`
	ListenAddr             string            `toml:"listen_addr" name:"listen_addr" aliases:"listen,listen-addr" default:"unix:/run/sshcast-operator/operator.sock" help:"Listen address override when not socket-activated (e.g. unix:/run/sshcast-operator/operator.sock or 127.0.0.1:8090)."`
	BasePath               string            `toml:"base_path" name:"base_path" aliases:"base-path" default:"/console" help:"Base URL path override (default: /console)."`
	DefaultExpiresDays     uint64            `toml:"default_expires_days" name:"default_expires_days" aliases:"default-expires-days" default:"7" help:"Default certificate validity period in days."`
	DBPath                 string            `toml:"db_path" name:"db_path" aliases:"db-path" help:"Path to SQLite state database (defaults to $STATE_DIRECTORY/operator.db or /var/lib/sshcast-operator/operator.db)."`
	PublicURL              string            `toml:"public_url" name:"public_url" aliases:"public-url" help:"External base URL for GitHub OAuth callbacks (e.g. https://sshcast.example.com)."`
	AutoApprove             bool              `toml:"auto_approve" name:"auto_approve" aliases:"auto-approve" negatable:"" default:"true" help:"Automatically approve new GitHub users meeting minimum account age."`
	AllowLegacyEd25519      bool              `toml:"allow_legacy_ed25519" name:"allow_legacy_ed25519" aliases:"allow-legacy-ed25519" negatable:"no-allow-legacy-ed25519" default:"true" help:"Accept legacy v1 Ed25519 user/node keys and X25519 pairing during Protocol v2 migration."`
	MinGitHubAccountAgeDays uint64            `toml:"min_github_account_age_days" name:"min_github_account_age_days" aliases:"min-github-account-age-days" default:"30" help:"Minimum GitHub account age in days for automatic approval."`
	GitHubClientID          string            `toml:"github_client_id" name:"github_client_id" aliases:"github-client-id" env:"SSHCAST_GITHUB_CLIENT_ID" help:"GitHub OAuth App Client ID (or SSHCAST_GITHUB_CLIENT_ID)."`
	GitHubClientSecret      string            `toml:"github_client_secret" name:"github_client_secret" aliases:"github-client-secret" env:"SSHCAST_GITHUB_CLIENT_SECRET" help:"GitHub OAuth App Client Secret (or SSHCAST_GITHUB_CLIENT_SECRET)."`
	Users                   []UserEntry       `toml:"users" json:"users" name:"users" hidden:""`
	UserPasswords           map[string]string `toml:"user_passwords" json:"user_passwords" name:"user_passwords" aliases:"user-passwords" hidden:""`

	OperatorPrivKey       *auth.PrivateKey  `toml:"-" kong:"-"`
	OperatorPubKey        []byte            `toml:"-" kong:"-"`
	LegacyOperatorPrivKey *auth.PrivateKey  `toml:"-" kong:"-"`
	LegacyOperatorPubKey  []byte            `toml:"-" kong:"-"`
	compiledUsers         map[string]string `toml:"-" kong:"-"`
}

// DefaultDBPath returns the default SQLite path, respecting systemd's STATE_DIRECTORY.
func DefaultDBPath() string {
	if stateDir := strings.TrimSpace(os.Getenv("STATE_DIRECTORY")); stateDir != "" {
		return filepath.Join(strings.Split(stateDir, ":")[0], "operator.db")
	}
	return "/var/lib/sshcast-operator/operator.db"
}

func Default() *Config {
	return &Config{
		SysconfigPath:           DefaultSysconfig,
		ListenAddr:              "unix:/run/sshcast-operator/operator.sock",
		BasePath:                "/console",
		DefaultExpiresDays:      7,
		DBPath:                  DefaultDBPath(),
		AutoApprove:             true,
		AllowLegacyEd25519:      true,
		MinGitHubAccountAgeDays: 30,
		compiledUsers:           make(map[string]string),
	}
}

// DefaultPaths returns default operator.toml search paths (such as $CONFIGURATION_DIRECTORY/operator.toml).
func DefaultPaths() []string {
	var paths []string
	if confDir := strings.TrimSpace(os.Getenv("CONFIGURATION_DIRECTORY")); confDir != "" {
		paths = append(paths, filepath.Join(strings.Split(confDir, ":")[0], "operator.toml"))
	}
	paths = append(paths, "/etc/sshcast/operator.toml")
	return paths
}

// AfterApply implements kong's post-apply hook to normalize paths and compile user credentials.
func (c *Config) AfterApply() error {
	c.Normalize()
	return nil
}

func Load(path string, sysconfigPath string) (*Config, error) {
	cfg := Default()
	if sysconfigPath != "" {
		cfg.SysconfigPath = sysconfigPath
	}
	if path == "" {
		for _, candidate := range DefaultPaths() {
			if _, err := os.Stat(candidate); err == nil {
				path = candidate
				break
			}
		}
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := toml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	cfg.Normalize()

	if err := cfg.LoadOperatorKey(cfg.SysconfigPath); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Normalize() {
	bp := strings.TrimSpace(c.BasePath)
	if bp == "" || bp == "/" {
		c.BasePath = "/console"
	} else {
		if !strings.HasPrefix(bp, "/") {
			bp = "/" + bp
		}
		c.BasePath = strings.TrimRight(bp, "/")
	}

	c.DBPath = strings.TrimSpace(c.DBPath)
	if c.DBPath == "" {
		c.DBPath = DefaultDBPath()
	}
	c.PublicURL = strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	c.GitHubClientID = strings.TrimSpace(c.GitHubClientID)
	if c.GitHubClientID == "" {
		c.GitHubClientID = strings.TrimSpace(os.Getenv("SSHCAST_GITHUB_CLIENT_ID"))
	}
	c.GitHubClientSecret = strings.TrimSpace(c.GitHubClientSecret)
	if c.GitHubClientSecret == "" {
		c.GitHubClientSecret = strings.TrimSpace(os.Getenv("SSHCAST_GITHUB_CLIENT_SECRET"))
	}

	c.compiledUsers = make(map[string]string)
	for k, v := range c.UserPasswords {
		u := strings.TrimSpace(k)
		h := strings.TrimSpace(v)
		if u != "" && h != "" {
			c.compiledUsers[u] = h
		}
	}
	for _, entry := range c.Users {
		u := strings.TrimSpace(entry.Username)
		h := strings.TrimSpace(entry.PasswordHash)
		if u != "" && h != "" {
			c.compiledUsers[u] = h
		}
	}
}

func (c *Config) UserCount() int {
	return len(c.compiledUsers)
}

func (c *Config) VerifyPassword(username, password string) bool {
	u := strings.TrimSpace(username)
	if u == "" || password == "" {
		return false
	}
	hashStr, ok := c.compiledUsers[u]
	if !ok || hashStr == "" {
		return false
	}
	return CheckPasswordHash(password, hashStr)
}

func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

func CheckPasswordHash(password, hashStr string) bool {
	h := strings.TrimSpace(hashStr)
	if strings.HasPrefix(h, "$2a$") || strings.HasPrefix(h, "$2b$") || strings.HasPrefix(h, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(h), []byte(password)) == nil
	}
	hexPart := strings.TrimPrefix(h, "sha256:")
	if len(hexPart) == 64 {
		if expected, err := hex.DecodeString(hexPart); err == nil && len(expected) == sha256.Size {
			sum := sha256.Sum256([]byte(password))
			return subtle.ConstantTimeCompare(sum[:], expected) == 1
		}
	}
	return false
}

func GenerateOperatorKeypair() (privToken string, pubToken string, priv *auth.PrivateKey, pub []byte, err error) {
	priv, err = auth.GenerateHybridKey()
	if err != nil {
		return "", "", nil, nil, err
	}
	pub = priv.PublicKeyBytes()
	privToken = OperatorPrivPrefixV2 + base64.RawURLEncoding.EncodeToString(priv.SeedBytes())
	pubToken, err = auth.FormatOperatorPubKeyToken(pub)
	if err != nil {
		return "", "", nil, nil, err
	}
	return privToken, pubToken, priv, pub, nil
}

func ParseOperatorPrivKey(raw string) (*auth.PrivateKey, []byte, error) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if strings.HasPrefix(s, OperatorPrivPrefixV2) {
		rest := strings.TrimSpace(strings.TrimPrefix(s, OperatorPrivPrefixV2))
		rest = strings.TrimRight(rest, "=")
		if rest == "" {
			return nil, nil, errors.New("v2 operator private key is empty")
		}
		for _, enc := range []*base64.Encoding{
			base64.RawURLEncoding,
			base64.URLEncoding,
			base64.RawStdEncoding,
			base64.StdEncoding,
		} {
			if b, err := enc.DecodeString(rest); err == nil {
				if len(b) == auth.V2SeedSize {
					if priv, err := auth.ParsePrivateKeySeed(b); err == nil {
						return priv, priv.PublicKeyBytes(), nil
					}
				} else if len(b) == auth.V2MasterSeedSize {
					if priv, err := auth.NewHybridPrivateKeyFromMasterSeed(b); err == nil {
						return priv, priv.PublicKeyBytes(), nil
					}
				}
			}
		}
		return nil, nil, errors.New("invalid v2 hybrid operator private key (expected sc_op_priv2_<base64url> 49-byte seed)")
	}

	s = strings.TrimPrefix(s, OperatorPrivPrefix)
	s = strings.TrimPrefix(s, "sc_priv_")
	if s == "" {
		return nil, nil, errors.New("operator private key is empty")
	}
	if b, err := hex.DecodeString(s); err == nil {
		if priv, err := auth.ParsePrivateKeySeed(b); err == nil {
			return priv, priv.PublicKeyBytes(), nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			if priv, err := auth.ParsePrivateKeySeed(b); err == nil {
				return priv, priv.PublicKeyBytes(), nil
			}
		}
	}
	return nil, nil, errors.New("invalid operator private key encoding (expected sc_op_priv2_<b64url> or legacy sc_op_priv_<64-hex-seed>)")
}

func ParseUserPubKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, OperatorPubPrefix) || strings.HasPrefix(trimmed, OperatorPubPrefixV2) {
		return nil, fmt.Errorf("expected user public key (sc_pub2_... or sc_pub_...), got operator key token")
	}
	return auth.ParsePubKeyToken(trimmed)
}

func readEnvOrSysconfigVar(sysconfigPath, varName string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(varName)); v != "" {
		return v, nil
	}
	if sysconfigPath == "" {
		sysconfigPath = DefaultSysconfig
	}
	data, err := os.ReadFile(sysconfigPath)
	if err != nil {
		return "", fmt.Errorf("%s is not set in environment and failed to read %s: %w", varName, sysconfigPath, err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		if k, v, ok := strings.Cut(line, "="); ok {
			if strings.TrimSpace(k) == varName {
				val := strings.Trim(strings.TrimSpace(v), `"'`)
				if val != "" {
					return val, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%s is empty in %s", varName, sysconfigPath)
}

func ReadOperatorKeyFromEnvOrFile(sysconfigPath string) (string, error) {
	val, err := readEnvOrSysconfigVar(sysconfigPath, "SSHCAST_OPERATOR_KEY")
	if err != nil {
		effPath := sysconfigPath
		if effPath == "" {
			effPath = DefaultSysconfig
		}
		if strings.Contains(err.Error(), "is empty in ") {
			return "", fmt.Errorf("SSHCAST_OPERATOR_KEY is empty in %s (run `sshcast-operator --keygen` or `sshcast-operator --init-sysconfig %s`)", effPath, effPath)
		}
		return "", err
	}
	return val, nil
}

func (c *Config) LoadOperatorKey(sysconfigPath string) error {
	rawKey, err := ReadOperatorKeyFromEnvOrFile(sysconfigPath)
	if err != nil {
		return err
	}
	priv, pub, err := ParseOperatorPrivKey(rawKey)
	if err != nil {
		return err
	}
	c.OperatorPrivKey = priv
	c.OperatorPubKey = pub

	if rawLegacy, err := readEnvOrSysconfigVar(sysconfigPath, "SSHCAST_OPERATOR_LEGACY_KEY"); err == nil && rawLegacy != "" {
		legacyPriv, legacyPub, err := ParseOperatorPrivKey(rawLegacy)
		if err != nil {
			return fmt.Errorf("invalid SSHCAST_OPERATOR_LEGACY_KEY: %w", err)
		}
		c.LegacyOperatorPrivKey = legacyPriv
		c.LegacyOperatorPubKey = legacyPub
	}
	return nil
}

func (c *Config) OperatorPubKeyToken() string {
	if len(c.OperatorPubKey) == 0 {
		return ""
	}
	tok, err := auth.FormatOperatorPubKeyToken(c.OperatorPubKey)
	if err != nil {
		return ""
	}
	return tok
}

func (c *Config) LegacyOperatorPubKeyToken() string {
	if len(c.LegacyOperatorPubKey) == 0 {
		return ""
	}
	tok, err := auth.FormatOperatorPubKeyToken(c.LegacyOperatorPubKey)
	if err != nil {
		return ""
	}
	return tok
}

// InitSysconfigFile ensures that sysconfigPath contains a valid non-empty SSHCAST_OPERATOR_KEY.
// If the file already defines a valid SSHCAST_OPERATOR_KEY, it leaves it untouched and returns (pubToken, false, nil).
// Otherwise, it generates a new Protocol v2 hybrid operator keypair, writes it with 0600 permissions, and returns (pubToken, true, nil).
func InitSysconfigFile(sysconfigPath string) (string, bool, error) {
	if sysconfigPath == "" {
		sysconfigPath = DefaultSysconfig
	}
	if existing, err := ReadOperatorKeyFromEnvOrFile(sysconfigPath); err == nil {
		if _, pub, err := ParseOperatorPrivKey(existing); err == nil {
			if tok, err := auth.FormatOperatorPubKeyToken(pub); err == nil {
				return tok, false, nil
			}
		}
	}
	privToken, pubToken, _, _, err := GenerateOperatorKeypair()
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(filepath.Dir(sysconfigPath), 0755); err != nil {
		return "", false, err
	}
	content := fmt.Sprintf(`# Sshcast Operator Environment Configuration (/etc/sysconfig/sshcast-operator)
# Loaded by sshcast-operator.service via systemd EnvironmentFile.
#
# Corresponding Operator Public Key for /etc/sshcast/server.toml:
#   trusted_operator_pubkeys = ["%s"]
SSHCAST_OPERATOR_KEY="%s"
`, pubToken, privToken)
	if err := os.WriteFile(sysconfigPath, []byte(content), 0600); err != nil {
		return "", false, err
	}
	return pubToken, true, nil
}
