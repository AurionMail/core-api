package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

type Config struct {
	Port            string
	Env             string
	DBConn          string
	JWTSecret       string
	LDAPURL         string
	LDAPBaseDN      string
	LDAPUserAttr    string
	AllowedOrigins  []string
	InternalSecret  string
	JMAPURL         string
	JMAPToken       string
	CryptPadDataDir string
	MailDomain      string
	SessionTime     string
	MaxDiskQuota    uint64
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	rawOrigins := getEnv("ALLOWED_ORIGINS", "http://localhost:3000")
	var origins []string
	for _, o := range strings.Split(rawOrigins, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	dbConn := fmt.Sprintf(
		"postgres://%s:%s@%s:%s/%s?sslmode=%s",
		getEnv("DB_USER", "aurion"),
		getEnv("DB_PASSWORD", "aurion_secret_pass"),
		getEnv("DB_HOST", "localhost"),
		getEnv("DB_PORT", "5432"),
		getEnv("DB_NAME", "aurion_db"),
		getEnv("DB_SSLMODE", "disable"),
	)

	return &Config{
		Port:            getEnv("PORT", "8080"),
		Env:             getEnv("ENV", "development"),
		DBConn:          dbConn,
		JWTSecret:       getEnv("JWT_SECRET", "super-secret-key-change-in-production"),
		LDAPURL:         getEnv("LDAP_URL", "ldap://localhost:389"),
		LDAPBaseDN:      getEnv("LDAP_BASE_DN", "ou=users,dc=aurion,dc=io"),
		LDAPUserAttr:    getEnv("LDAP_USER_ATTR", "mail"),
		AllowedOrigins:  origins,
		InternalSecret:  getEnv("INTERNAL_SECRET", "internal-secret-key-change-in-production"),
		JMAPURL:         getEnv("STALWART_JMAP_URL", ""),
		JMAPToken:       getEnv("STALWART_JMAP_TOKEN", ""),
		CryptPadDataDir: getEnv("CRYPTPAD_DATA_DIR", "/var/lib/cryptpad"),
		MailDomain:      getEnv("MAIL_DOMAIN", "example.org"),
		SessionTime:     getEnv("SESSION_TIME", "744"),     // Default to 31 days in hours
		MaxDiskQuota:    getEnvUint64("MAX_DISK_QUOTA", 0), // Default to disabled
	}, nil
}

func getEnv(key, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}
func getEnvUint64(key string, fallback uint64) uint64 {
	if value, exists := os.LookupEnv(key); exists {
		var parsed uint64
		_, err := fmt.Sscanf(value, "%d", &parsed)
		if err == nil {
			return parsed
		}
	}
	return fallback
}
