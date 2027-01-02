package cryptpad

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type ssoUserRecord struct {
	Seed  string `json:"seed"`
	Block string `json:"block"`
}

func (m *CryptPadManager) GetCryptPadInfo(pseudo string) (string, string, string, error) {
	if pseudo == "" {
		return "", "", "", errors.New("Pseudo cannot be empty")
	}

	seed, block, err := m.findSSOSeeed(pseudo)
	if err != nil {
		return "", "", "", err
	}

	publicKey, err := m.findUserRandomKey(pseudo)
	if err != nil {
		return "", "", "", err
	}

	return seed, publicKey, block, nil
}

func (m *CryptPadManager) findSSOSeeed(pseudo string) (string, string, error) {
	if len(pseudo) < 2 {
		return "", "", fmt.Errorf("Too short pseudo (%q)", pseudo)
	}

	ssoRoot := filepath.Join(m.baseDir, "data", "sso_user")
	providerDir, err := m.resolveSSOProviderDir(ssoRoot)
	if err != nil {
		return "", "", err
	}

	prefix := pseudo[:2]
	userJSONPath := filepath.Join(providerDir, prefix, pseudo+".json")

	data, err := os.ReadFile(userJSONPath)
	if err != nil {
		return "", "", fmt.Errorf("error reading SSO file (%s): %w", userJSONPath, err)
	}

	var record ssoUserRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return "", "", fmt.Errorf("error unmarshalling SSO record (%s): %w", userJSONPath, err)
	}

	if record.Seed == "" {
		return "", "", fmt.Errorf("no seed found in %s", userJSONPath)
	}
	if record.Block == "" {
		return "", "", fmt.Errorf("no block found in %s", userJSONPath)
	}

	return record.Seed, record.Block, nil
}

func (m *CryptPadManager) resolveSSOProviderDir(ssoRoot string) (string, error) {
	preferred := filepath.Join(ssoRoot, "Aurion SSO")
	info, err := os.Stat(preferred)
	if err == nil && info.IsDir() {
		return preferred, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("error accessing SSO provider directory (%s): %w", preferred, err)
	}

	entries, err := os.ReadDir(ssoRoot)
	if err != nil {
		return "", fmt.Errorf("reading SSO root directory (%s): %w", ssoRoot, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(ssoRoot, entry.Name()), nil
		}
	}

	return "", fmt.Errorf("no subdirectory found in %s", ssoRoot)
}
