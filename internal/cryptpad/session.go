package cryptpad

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	sessionRandomLength = 32
	sessionTokenLength  = 32
	sessionProviderName = "Aurion SSO"
	sessionAlphabet     = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

type ssoSessionPayload struct {
	SSO ssoSessionData `json:"sso"`
}

type ssoSessionData struct {
	Exp      int64             `json:"exp"`
	Provider string            `json:"provider"`
	Data     ssoSessionDetails `json:"data"`
}

type ssoSessionDetails struct {
	ExpiresAt   int64  `json:"expires_at"`
	AccessToken string `json:"access_token"`
	ID          string `json:"id"`
}

// CreateAurionSession crée un fichier de session SSO dans :
// data/sessions/<2 premiers caractères de block>/<block>/aurion_<32 chars>
func (m *CryptPadManager) CreateAurionSession(block, username string) (string, error) {
	block = strings.TrimSpace(block)
	username = strings.TrimSpace(username)

	if block == "" {
		return "", errors.New("le block ne peut pas être vide")
	}
	if len(block) < 2 {
		return "", fmt.Errorf("le block est trop court (%q)", block)
	}
	if username == "" {
		return "", errors.New("l'username ne peut pas être vide")
	}

	randomSuffix, err := randomAlphaNumeric(sessionRandomLength)
	if err != nil {
		return "", fmt.Errorf("génération du suffixe aléatoire: %w", err)
	}

	accessToken, err := randomAlphaNumeric(sessionTokenLength)
	if err != nil {
		return "", fmt.Errorf("génération du access_token: %w", err)
	}

	expiration := time.Now().AddDate(1, 0, 0)

	payload := ssoSessionPayload{
		SSO: ssoSessionData{
			Exp:      expiration.Unix(),
			Provider: sessionProviderName,
			Data: ssoSessionDetails{
				ExpiresAt:   expiration.Unix(),
				AccessToken: accessToken,
				ID:          username,
			},
		},
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encodage JSON de la session: %w", err)
	}

	sessionDir := filepath.Join(m.baseDir, "data", "sessions", block[:2], block)
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		return "", fmt.Errorf("création du dossier de session (%s): %w", sessionDir, err)
	}

	fileName := "aurion_" + randomSuffix
	filePath := filepath.Join(sessionDir, fileName)

	if err := os.WriteFile(filePath, rawJSON, 0o600); err != nil {
		return "", fmt.Errorf("écriture du fichier de session (%s): %w", filePath, err)
	}

	return filePath, nil
}

func randomAlphaNumeric(length int) (string, error) {
	if length <= 0 {
		return "", errors.New("la longueur doit être positive")
	}

	alphabetLen := big.NewInt(int64(len(sessionAlphabet)))
	var b strings.Builder
	b.Grow(length)

	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, alphabetLen)
		if err != nil {
			return "", err
		}
		b.WriteByte(sessionAlphabet[n.Int64()])
	}

	return b.String(), nil
}

// GetOrCreateAurionSessionFile retourne le nom du fichier de session (aurion_<32 chars>)
// valide pour le block donné. Si aucun fichier n'existe ou si exp est expiré/invalide,
// il supprime l'ancien fichier si présent et en crée un nouveau.
func (m *CryptPadManager) GetOrCreateAurionSessionFile(block, username string) (string, error) {
	block = strings.TrimSpace(block)
	username = strings.TrimSpace(username)

	if block == "" {
		return "", errors.New("le block ne peut pas être vide")
	}
	if len(block) < 2 {
		return "", fmt.Errorf("le block est trop court (%q)", block)
	}

	sessionDir := filepath.Join(m.baseDir, "data", "sessions", block[:2], block)
	entries, err := os.ReadDir(sessionDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("lecture du dossier de session (%s): %w", sessionDir, err)
	}

	nowUnix := time.Now().Unix()

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasPrefix(name, "aurion_") {
			continue
		}

		fullPath := filepath.Join(sessionDir, name)
		valid, err := isSessionExpValid(fullPath, nowUnix)
		if err == nil && valid {
			return name, nil
		}

		// Fichier expiré ou corrompu : on le supprime pour en recréer un.
		if removeErr := os.Remove(fullPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return "", fmt.Errorf("suppression de la session expirée (%s): %w", fullPath, removeErr)
		}
	}

	createdPath, err := m.CreateAurionSession(block, username)
	if err != nil {
		return "", err
	}

	return filepath.Base(createdPath), nil
}

func isSessionExpValid(filePath string, nowUnix int64) (bool, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false, err
	}

	var payload ssoSessionPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return false, err
	}

	exp := payload.SSO.Exp
	if exp <= 0 {
		return false, nil
	}

	return exp > nowUnix, nil
}
