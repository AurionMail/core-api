package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"aurion-api/internal/db"
	"aurion-api/internal/middleware"
	"aurion-api/internal/models"

	"github.com/jackc/pgx/v5"
)

type RecoveryVaultHandler struct {
	DB *db.DB
}

func NewRecoveryVaultHandler(database *db.DB) *RecoveryVaultHandler {
	return &RecoveryVaultHandler{
		DB: database,
	}
}

type AddRecoveryKeysRequest struct {
	Format string                    `json:"format,omitempty"`
	Keys   []models.RecoveryKeyEntry `json:"keys"`
}

type InternalAddRecoveryKeysRequest struct {
	Format   string                    `json:"format,omitempty"`
	Keys     []models.RecoveryKeyEntry `json:"keys"`
	Username string                    `json:"username"`
}

type UpsertMasterKeyRequest struct {
	Format          string                    `json:"format,omitempty"`
	Version         int                       `json:"version,omitempty"`
	EncryptedMaster models.EncryptedMasterKey `json:"encrypted_master_key"`
}

type InternalTrustedUserRequest struct {
	UserName string `json:"username"`          // the user we want to recover data
	UserMail string `json:"trusted_user_mail"` // the trusted user's email (to find the right recovery key)
}

type InternalWordsRecoveryRequest struct {
	UserName string `json:"username"`
	Hash     string `json:"hash"` // hash of the 2 first words recovery key
}

func validateRecoveryKeyEntry(entry models.RecoveryKeyEntry) string {
	if strings.TrimSpace(entry.Ciphertext) == "" {
		return "ciphertext is required"
	}
	if strings.TrimSpace(entry.Alg) == "" {
		return "alg is required"
	}
	switch entry.Type {
	case models.RecoveryKeyPass, models.RecoveryKeyWords:
		if strings.TrimSpace(entry.Salt) == "" || strings.TrimSpace(entry.IV) == "" {
			return "salt and iv are required for pass/words recovery keys"
		}
	case models.RecoveryKeyUser:
		if strings.TrimSpace(entry.UserMail) == "" {
			return "user_mail is required for user recovery keys"
		}
	default:
		return "invalid recovery key type"
	}
	return ""
}

// POST /api/recovery-vault/keys
func (h *RecoveryVaultHandler) AddRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserIDFromContext(r.Context())
	if userID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	var req AddRecoveryKeysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}

	h.addOrReplaceKeys(w, r, userID, req.Format, req.Keys)
}

// POST /internal/recovery-vault/keys - Add or replace (upsert) recovery keys for a specific user (internal use)
func (h *RecoveryVaultHandler) InternalAddRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	var req InternalAddRecoveryKeysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		http.Error(w, `{"error":"username is required"}`, http.StatusBadRequest)
		return
	}

	var userID string
	query := `SELECT id FROM users WHERE username = $1`
	if err := h.DB.Pool.QueryRow(r.Context(), query, req.Username).Scan(&userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error":"User not found"}`, http.StatusNotFound)
			return
		}
		http.Error(w, `{"error":"Error reading user"}`, http.StatusInternalServerError)
		return
	}

	h.addOrReplaceKeys(w, r, userID, req.Format, req.Keys)
}

func (h *RecoveryVaultHandler) addOrReplaceKeys(w http.ResponseWriter, r *http.Request, userID string, format string, keys []models.RecoveryKeyEntry) {

	if len(keys) == 0 {
		http.Error(w, `{"error":"At least one recovery key is required"}`, http.StatusBadRequest)
		return
	}
	for _, entry := range keys {
		if msg := validateRecoveryKeyEntry(entry); msg != "" {
			http.Error(w, `{"error":"`+msg+`"}`, http.StatusBadRequest)
			return
		}
	}

	if format == "" {
		format = "aurionmail-recovery-data"
	}

	tx, err := h.DB.Pool.Begin(r.Context())
	if err != nil {
		http.Error(w, `{"error":"Server transaction error"}`, http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	var existingFormat string
	var existingVersion int
	var existingMaster models.EncryptedMasterKey
	var existingKeys models.RecoveryKeys

	querySelect := `
		SELECT format, version, encrypted_master_key, recovery_keys
		FROM user_recovery_vault
		WHERE user_id = $1
		FOR UPDATE`

	err = tx.QueryRow(r.Context(), querySelect, userID).Scan(
		&existingFormat, &existingVersion, &existingMaster, &existingKeys,
	)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, `{"error":"Error reading recovery vault"}`, http.StatusInternalServerError)
		return
	}

	if errors.Is(err, pgx.ErrNoRows) {
		existingFormat = format
		existingVersion = 1
		existingKeys = models.RecoveryKeys{}
	}

	// Merge / replace by type (and user_mail for trusted user, or explicit id if provided)
	merged := make([]models.RecoveryKeyEntry, 0, len(existingKeys)+len(keys))
	merged = append(merged, existingKeys...)

	for _, incoming := range keys {
		replaced := false
		for i := range merged {
			if shouldReplaceRecoveryKey(merged[i], incoming) {
				merged[i] = incoming
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, incoming)
		}
	}

	queryUpsert := `
		INSERT INTO user_recovery_vault (user_id, format, version, encrypted_master_key, recovery_keys, updated_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		ON CONFLICT (user_id)
		DO UPDATE SET
			format = EXCLUDED.format,
			recovery_keys = EXCLUDED.recovery_keys,
			updated_at = NOW()`

	if _, err := tx.Exec(r.Context(), queryUpsert, userID, existingFormat, existingVersion, existingMaster, models.RecoveryKeys(merged)); err != nil {
		http.Error(w, `{"error":"Error saving recovery keys"}`, http.StatusInternalServerError)
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		http.Error(w, `{"error":"Error committing transaction"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "saved",
		"recovery_keys": merged,
	})
}

func shouldReplaceRecoveryKey(existing, incoming models.RecoveryKeyEntry) bool {
	// Si un ID explicite est fourni et correspond, on remplace
	if incoming.ID != "" && existing.ID == incoming.ID {
		return true
	}
	// Pour pass / words : remplacement par type (ex. changement de mot de passe)
	if incoming.Type == models.RecoveryKeyPass || incoming.Type == models.RecoveryKeyWords {
		return existing.Type == incoming.Type
	}
	// Pour user : remplacement par type + user_mail
	if incoming.Type == models.RecoveryKeyUser {
		return existing.Type == models.RecoveryKeyUser &&
			strings.EqualFold(existing.UserMail, incoming.UserMail)
	}
	return false
}

// GET /api/recovery-vault/keys - List all recovery keys for current user
func (h *RecoveryVaultHandler) ListRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserIDFromContext(r.Context())
	if userID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	var keys models.RecoveryKeys
	var updatedAt time.Time

	query := `
		SELECT recovery_keys, updated_at
		FROM user_recovery_vault
		WHERE user_id = $1`

	err := h.DB.Pool.QueryRow(r.Context(), query, userID).Scan(&keys, &updatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusOK, map[string]any{
				"recovery_keys": []models.RecoveryKeyEntry{},
			})
			return
		}
		http.Error(w, `{"error":"Error reading recovery keys"}`, http.StatusInternalServerError)
		return
	}

	if keys == nil {
		keys = models.RecoveryKeys{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_keys": keys,
		"updated_at":    updatedAt,
	})
}

// PUT /api/recovery-vault/master-key - Add or replace encrypted HKDF master key
func (h *RecoveryVaultHandler) UpsertMasterKey(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserIDFromContext(r.Context())
	if userID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	var req UpsertMasterKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.EncryptedMaster.Ciphertext) == "" || strings.TrimSpace(req.EncryptedMaster.IV) == "" {
		http.Error(w, `{"error":"encrypted_master_key iv and ciphertext are required"}`, http.StatusBadRequest)
		return
	}

	format := req.Format
	if format == "" {
		format = "aurionmail-recovery-data"
	}
	version := req.Version
	if version <= 0 {
		version = 1
	}

	query := `
		INSERT INTO user_recovery_vault (user_id, format, version, encrypted_master_key, recovery_keys, updated_at)
		VALUES ($1, $2, $3, $4, '[]'::jsonb, NOW())
		ON CONFLICT (user_id)
		DO UPDATE SET
			format = EXCLUDED.format,
			version = EXCLUDED.version,
			encrypted_master_key = EXCLUDED.encrypted_master_key,
			updated_at = NOW()`

	if _, err := h.DB.Pool.Exec(r.Context(), query, userID, format, version, req.EncryptedMaster); err != nil {
		http.Error(w, `{"error":"Error saving master key"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "updated",
		"version": version,
	})
}

func (h *RecoveryVaultHandler) loadUserVaultKeys(r *http.Request, userID string) ([]models.PGPKey, error) {
	var keysJSON []byte

	query := `
		SELECT keys
		FROM user_vault
		WHERE user_id = $1`

	err := h.DB.Pool.QueryRow(r.Context(), query, userID).Scan(&keysJSON)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return []models.PGPKey{}, nil
		}
		return nil, err
	}

	keys := []models.PGPKey{}
	if len(keysJSON) > 0 {
		if err := json.Unmarshal(keysJSON, &keys); err != nil {
			var backup models.VaultBackup
			if errBackup := json.Unmarshal(keysJSON, &backup); errBackup != nil {
				return nil, err
			}
			if backup.Keys != nil {
				keys = backup.Keys
			}
		}
	}

	return keys, nil
}

const trustedRecoveryDelay = 7 * 24 * time.Hour

const (
	logTypeRecoveryRequested = "recovery_requested_by_truster_user"
	logTypeRecoveryAccessed  = "recovery_accessed_by_truster_user"
)

// POST /internal/recovery-vault/trusted-user - Get trusted user's recovery key + encrypted master key
func (h *RecoveryVaultHandler) GetTrustedUserRecovery(w http.ResponseWriter, r *http.Request) {
	var req InternalTrustedUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}

	username := strings.TrimSpace(req.UserName)
	trustedMail := strings.TrimSpace(req.UserMail)
	if username == "" || trustedMail == "" {
		http.Error(w, `{"error":"username and trusted_user_mail are required"}`, http.StatusBadRequest)
		return
	}

	var userID string
	var format string
	var version int
	var masterKey models.EncryptedMasterKey
	var keys models.RecoveryKeys

	query := `
		SELECT v.user_id, v.format, v.version, v.encrypted_master_key, v.recovery_keys
		FROM user_recovery_vault v
		JOIN users u ON u.id = v.user_id
		WHERE u.username = $1`

	err := h.DB.Pool.QueryRow(r.Context(), query, username).Scan(
		&userID, &format, &version, &masterKey, &keys,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error":"Recovery vault not found"}`, http.StatusNotFound)
			return
		}
		http.Error(w, `{"error":"Error reading recovery vault"}`, http.StatusInternalServerError)
		return
	}

	var matched *models.RecoveryKeyEntry
	for i := range keys {
		if keys[i].Type == models.RecoveryKeyUser && strings.EqualFold(keys[i].UserMail, trustedMail) {
			matched = &keys[i]
			break
		}
	}
	if matched == nil {
		http.Error(w, `{"error":"Trusted user recovery key not found"}`, http.StatusNotFound)
		return
	}

	tx, err := h.DB.Pool.Begin(r.Context())
	if err != nil {
		http.Error(w, `{"error":"Server transaction error"}`, http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	lockQuery := `
		SELECT id, type, created_at
		FROM logs
		WHERE user_id = $1
		  AND LOWER(data) = LOWER($2)
		  AND type IN ($3, $4)
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE`

	var lastLogID string
	var lastLogType string
	var lastLogCreatedAt time.Time

	err = tx.QueryRow(
		r.Context(),
		lockQuery,
		userID,
		trustedMail,
		logTypeRecoveryRequested,
		logTypeRecoveryAccessed,
	).Scan(&lastLogID, &lastLogType, &lastLogCreatedAt)

	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, `{"error":"Error checking recovery logs"}`, http.StatusInternalServerError)
		return
	}

	insertLogQuery := `
		INSERT INTO logs (user_id, type, data)
		VALUES ($1, $2, $3)`

	if errors.Is(err, pgx.ErrNoRows) {
		// 1. Aucun log : créer la demande et imposer le délai de 7 jours
		if _, err := tx.Exec(r.Context(), insertLogQuery, userID, logTypeRecoveryRequested, matched.UserMail); err != nil {
			http.Error(w, `{"error":"Error creating recovery request log"}`, http.StatusInternalServerError)
			return
		}
		if err := tx.Commit(r.Context()); err != nil {
			http.Error(w, `{"error":"Error committing transaction"}`, http.StatusInternalServerError)
			return
		}

		availableAt := time.Now().UTC().Add(trustedRecoveryDelay)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":              "waiting_period",
			"message":             "Recovery request recorded; 7-day waiting period required",
			"retry_after_seconds": int(trustedRecoveryDelay.Seconds()),
			"available_at":        availableAt,
		})
		return
	}

	elapsed := time.Since(lastLogCreatedAt)
	if elapsed < trustedRecoveryDelay {
		// 2. If log < 7 days
		remaining := trustedRecoveryDelay - elapsed
		availableAt := lastLogCreatedAt.Add(trustedRecoveryDelay)

		writeJSON(w, http.StatusTooEarly, map[string]any{
			"error":               "Recovery waiting period not elapsed",
			"status":              "waiting_period",
			"retry_after_seconds": int(remaining.Seconds()),
			"available_at":        availableAt,
		})
		return
	}

	// 3. Log >= 7 jours : return the bundle and log access
	if _, err := tx.Exec(r.Context(), insertLogQuery, userID, logTypeRecoveryAccessed, matched.UserMail); err != nil {
		http.Error(w, `{"error":"Error creating recovery access log"}`, http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		http.Error(w, `{"error":"Error committing transaction"}`, http.StatusInternalServerError)
		return
	}

	trustedUsername := extractUsernameFromMail(matched.UserMail)
	var trustedUserID string
	if trustedUsername != "" {
		err = h.DB.Pool.QueryRow(
			r.Context(),
			`SELECT id FROM users WHERE LOWER(username) = LOWER($1)`,
			trustedUsername,
		).Scan(&trustedUserID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error":"Error reading trusted user"}`, http.StatusInternalServerError)
			return
		}
	}

	vaultKeys, err := h.loadUserVaultKeys(r, trustedUserID)
	if err != nil {
		http.Error(w, `{"error":"Error reading user vault keys"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "accessed",
		"format":               format,
		"version":              version,
		"recovery_key":         matched,
		"vault_keys":           vaultKeys,
		"encrypted_master_key": masterKey,
	})
}

// POST /internal/recovery-vault/words - Get words recovery key + encrypted master key
func (h *RecoveryVaultHandler) GetWordsRecovery(w http.ResponseWriter, r *http.Request) {

	var req InternalWordsRecoveryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.UserName) == "" {
		http.Error(w, `{"error":"username is required"}`, http.StatusBadRequest)
		return
	}

	var format string
	var version int
	var masterKey models.EncryptedMasterKey
	var keys models.RecoveryKeys

	query := `
	SELECT v.format, v.version, v.encrypted_master_key, v.recovery_keys
	FROM user_recovery_vault v
	JOIN users u ON u.id = v.user_id
	WHERE u.username = $1`

	err := h.DB.Pool.QueryRow(r.Context(), query, req.UserName).Scan(&format, &version, &masterKey, &keys)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error":"Recovery vault not found"}`, http.StatusNotFound)
			return
		}
		http.Error(w, `{"error":"Error reading recovery vault"}`, http.StatusInternalServerError)
		return
	}
	var matched *models.RecoveryKeyEntry
	for i := range keys {
		if keys[i].Type != models.RecoveryKeyWords {
			continue
		}
		matched = &keys[i]
		break
	}

	if matched == nil {
		http.Error(w, `{"error":"Words recovery key not found"}`, http.StatusNotFound)
		return
	}
	if matched.Hash != req.Hash {
		http.Error(w, `{"error":"Invalid recovery words hash"}`, http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"format":               format,
		"version":              version,
		"recovery_key":         matched,
		"encrypted_master_key": masterKey,
	})
}

type CheckRecoveryKeyHashRequest struct {
	UserName string `json:"username"`
	Hash     string `json:"hash"`
}

// POST /api/internal/recovery-vault/hash
func (h *RecoveryVaultHandler) HasRecoveryKeyByHash(w http.ResponseWriter, r *http.Request) {
	var req CheckRecoveryKeyHashRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}

	username := strings.TrimSpace(req.UserName)
	hash := strings.TrimSpace(req.Hash)
	if username == "" || hash == "" {
		http.Error(w, `{"error":"username and hash are required"}`, http.StatusBadRequest)
		return
	}

	var keys models.RecoveryKeys
	query := `
		SELECT v.recovery_keys
		FROM user_recovery_vault v
		JOIN users u ON u.id = v.user_id
		WHERE u.username = $1`

	err := h.DB.Pool.QueryRow(r.Context(), query, username).Scan(&keys)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusOK, map[string]any{
				"exists": false,
			})
			return
		}
		http.Error(w, `{"error":"Error reading recovery vault"}`, http.StatusInternalServerError)
		return
	}

	exists := false
	var keyType models.RecoveryKeyType
	for i := range keys {
		if keys[i].Hash != "" && strings.EqualFold(keys[i].Hash, hash) {
			exists = true
			keyType = keys[i].Type
			break
		}
	}

	resp := map[string]any{
		"exists": exists,
	}
	if exists {
		resp["type"] = keyType
	}

	writeJSON(w, http.StatusOK, resp)
}

func extractUsernameFromMail(mail string) string {
	mail = strings.TrimSpace(mail)
	at := strings.IndexByte(mail, '@')
	if at <= 0 {
		return ""
	}
	return strings.TrimSpace(mail[:at])
}

type RemoveTrustedUserRecoveryKeyRequest struct {
	UserMail string `json:"user_mail"`
}

// DELETE /api/recovery-vault/keys/user
func (h *RecoveryVaultHandler) RemoveTrustedUserRecoveryKey(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserIDFromContext(r.Context())
	if userID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	var req RemoveTrustedUserRecoveryKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON format"}`, http.StatusBadRequest)
		return
	}

	targetMail := strings.TrimSpace(req.UserMail)
	if targetMail == "" {
		http.Error(w, `{"error":"user_mail is required"}`, http.StatusBadRequest)
		return
	}

	tx, err := h.DB.Pool.Begin(r.Context())
	if err != nil {
		http.Error(w, `{"error":"Server transaction error"}`, http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	var existingFormat string
	var existingVersion int
	var existingMaster models.EncryptedMasterKey
	var existingKeys models.RecoveryKeys

	querySelect := `
		SELECT format, version, encrypted_master_key, recovery_keys
		FROM user_recovery_vault
		WHERE user_id = $1
		FOR UPDATE`

	err = tx.QueryRow(r.Context(), querySelect, userID).Scan(
		&existingFormat, &existingVersion, &existingMaster, &existingKeys,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error":"Trusted user recovery key not found"}`, http.StatusNotFound)
			return
		}
		http.Error(w, `{"error":"Error reading recovery vault"}`, http.StatusInternalServerError)
		return
	}

	filtered := make(models.RecoveryKeys, 0, len(existingKeys))
	removed := false
	for _, entry := range existingKeys {
		if entry.Type == models.RecoveryKeyUser && strings.EqualFold(strings.TrimSpace(entry.UserMail), targetMail) {
			removed = true
			continue
		}
		filtered = append(filtered, entry)
	}

	if !removed {
		http.Error(w, `{"error":"Trusted user recovery key not found"}`, http.StatusNotFound)
		return
	}

	queryUpdate := `
		UPDATE user_recovery_vault
		SET recovery_keys = $2,
		    updated_at = NOW()
		WHERE user_id = $1`

	if _, err := tx.Exec(r.Context(), queryUpdate, userID, filtered); err != nil {
		http.Error(w, `{"error":"Error removing recovery key"}`, http.StatusInternalServerError)
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		http.Error(w, `{"error":"Error committing transaction"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "removed",
		"user_mail":     targetMail,
		"recovery_keys": filtered,
	})
}
