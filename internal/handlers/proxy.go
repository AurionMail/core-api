package handlers

import (
	"aurion-api/internal/config"
	"aurion-api/internal/cryptpad"
	"aurion-api/internal/db"
	"aurion-api/internal/logs"
	"aurion-api/internal/middleware"
	"aurion-api/internal/stalwart"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	UserStateActive               = "active"
	UserStateHeld                 = "held"
	UserStatePendingPasswordReset = "pending_password_reset"
)

type ProxyHandler struct {
	DB       *db.DB
	Cfg      *config.Config
	Stalwart *stalwart.Client
	Cryptpad *cryptpad.CryptPadManager
}

func NewProxyHandler(database *db.DB, cfg *config.Config) *ProxyHandler {
	var stalwartClient *stalwart.Client
	var cryptpadClient *cryptpad.CryptPadManager
	if cfg != nil {
		client, err := stalwart.NewClient(cfg)
		if err != nil {
			log.Printf("Warning: Stalwart client not initialized: %v", err)
		} else {
			stalwartClient = client
		}
		cryptpadclient, err := cryptpad.NewCryptPadManager(cfg)
		if err != nil {
			log.Printf("Warning: CryptPad manager not initialized: %v", err)
		} else {
			cryptpadClient = cryptpadclient
		}
	}

	return &ProxyHandler{
		DB:       database,
		Cfg:      cfg,
		Stalwart: stalwartClient,
		Cryptpad: cryptpadClient,
	}
}

type ProxyAccountInfo struct {
	ID        uuid.UUID `json:"id"`
	Username  string    `json:"username"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type ProxyAccountInfoLight struct {
	ID        uuid.UUID `json:"id"`
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"created_at"`
}

type ListProxiesResponse struct {
	ProxyFor []ProxyAccountInfo      `json:"proxy_for"` // accounts I can block
	Proxies  []ProxyAccountInfoLight `json:"proxies"`   // accounts that can block me
}

type ProxyMutationRequest struct {
	ProxyID       *uuid.UUID `json:"proxy_id"`
	ProxyUsername string     `json:"proxy_username"`
}

type TargetAccountRequest struct {
	TargetUserID   *uuid.UUID `json:"target_user_id"`
	TargetUsername string     `json:"target_username"`
}

type UnlockCodeResponse struct {
	UserID     uuid.UUID `json:"user_id"`
	Username   string    `json:"username"`
	State      string    `json:"state"`
	UnlockCode string    `json:"unlock_code"`
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func generateRecoveryCode(length int) (plain string, hashed string, err error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // Sans caractères ambigus (0, O, 1, I)
	buf := make([]byte, length)
	max := big.NewInt(int64(len(alphabet)))

	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", "", err
		}
		buf[i] = alphabet[n.Int64()]
	}

	plain = string(buf)
	sum := sha256.Sum256([]byte(plain))
	hashed = hex.EncodeToString(sum[:])
	return plain, hashed, nil
}

// ListProxies returns :
// - proxy_for : the accounts for which the current user is a proxy
// - proxies   : the users who have proxy rights on the current account
func (h *ProxyHandler) ListProxies(w http.ResponseWriter, r *http.Request) {
	currentUserID := middleware.GetUserIDFromContext(r.Context())

	proxyFor := make([]ProxyAccountInfo, 0)
	rowsFor, err := h.DB.Pool.Query(r.Context(), `
		SELECT u.id, u.username, COALESCE(u.state, 'active'), ut.created_at
		FROM user_trust ut
		JOIN users u ON u.id = ut.owner_id
		WHERE ut.proxy_id = $1
		ORDER BY u.username ASC`, currentUserID)
	if err != nil {
		log.Printf("ListProxies (proxy_for) error for user %s: %v", currentUserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to load proxy_for accounts")
		return
	}
	defer rowsFor.Close()

	for rowsFor.Next() {
		var item ProxyAccountInfo
		if err := rowsFor.Scan(&item.ID, &item.Username, &item.State, &item.CreatedAt); err != nil {
			log.Printf("ListProxies scan error: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "Failed to read account data")
			return
		}
		proxyFor = append(proxyFor, item)
	}

	proxies := make([]ProxyAccountInfoLight, 0)
	rowsBy, err := h.DB.Pool.Query(r.Context(), `
		SELECT u.id, u.username, ut.created_at
		FROM user_trust ut
		JOIN users u ON u.id = ut.proxy_id
		WHERE ut.owner_id = $1
		ORDER BY u.username ASC`, currentUserID)
	if err != nil {
		log.Printf("ListProxies (proxies) error for user %s: %v", currentUserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to load proxies")
		return
	}
	defer rowsBy.Close()

	for rowsBy.Next() {
		var item ProxyAccountInfoLight
		if err := rowsBy.Scan(&item.ID, &item.Username, &item.CreatedAt); err != nil {
			log.Printf("ListProxies scan error: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "Failed to read proxy data")
			return
		}
		proxies = append(proxies, item)
	}

	writeJSON(w, http.StatusOK, ListProxiesResponse{
		ProxyFor: proxyFor,
		Proxies:  proxies,
	})
}

func (h *ProxyHandler) resolveProxyUserID(r *http.Request, proxyID *uuid.UUID, proxyUsername string) (uuid.UUID, error) {
	if proxyID != nil && *proxyID != uuid.Nil {
		return *proxyID, nil
	}
	cleanName := strings.TrimSpace(proxyUsername)
	if cleanName == "" {
		return uuid.Nil, errors.New("proxy_id or proxy_username is required")
	}
	var id uuid.UUID
	err := h.DB.Pool.QueryRow(r.Context(), `SELECT id FROM users WHERE username = $1`, cleanName).Scan(&id)
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// AddProxy ajoute une personne de confiance sur le compte de l'utilisateur courant
func (h *ProxyHandler) AddProxy(w http.ResponseWriter, r *http.Request) {
	ownerID := middleware.GetUserIDFromContext(r.Context())

	var req ProxyMutationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	proxyID, err := h.resolveProxyUserID(r, req.ProxyID, req.ProxyUsername)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "Proxy user not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if ownerID == proxyID.String() {
		writeJSONError(w, http.StatusBadRequest, "Cannot assign yourself as a proxy")
		return
	}

	_, err = h.DB.Pool.Exec(r.Context(), `
		INSERT INTO user_trust (owner_id, proxy_id)
		VALUES ($1, $2)
		ON CONFLICT (owner_id, proxy_id) DO NOTHING`, ownerID, proxyID)
	if err != nil {
		log.Printf("AddProxy error (owner=%s, proxy=%s): %v", ownerID, proxyID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to add proxy")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message":  "Proxy added successfully",
		"proxy_id": proxyID.String(),
	})
}

// RemoveProxy supprime une procuration accordée par l'utilisateur courant
func (h *ProxyHandler) RemoveProxy(w http.ResponseWriter, r *http.Request) {
	ownerID := middleware.GetUserIDFromContext(r.Context())

	var req ProxyMutationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	proxyID, err := h.resolveProxyUserID(r, req.ProxyID, req.ProxyUsername)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "Proxy user not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	cmd, err := h.DB.Pool.Exec(r.Context(), `
		DELETE FROM user_trust
		WHERE owner_id = $1 AND proxy_id = $2`, ownerID, proxyID)
	if err != nil {
		log.Printf("RemoveProxy error (owner=%s, proxy=%s): %v", ownerID, proxyID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to remove proxy")
		return
	}

	if cmd.RowsAffected() == 0 {
		writeJSONError(w, http.StatusNotFound, "Proxy relationship not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "Proxy removed successfully",
	})
}

func (h *ProxyHandler) resolveTargetUserID(r *http.Request, targetID *uuid.UUID, targetUsername string) (uuid.UUID, error) {
	if targetID != nil && *targetID != uuid.Nil {
		return *targetID, nil
	}
	cleanName := strings.TrimSpace(targetUsername)
	if cleanName == "" {
		return uuid.Nil, errors.New("target_user_id or target_username is required")
	}
	var id uuid.UUID
	err := h.DB.Pool.QueryRow(r.Context(), `SELECT id FROM users WHERE username = $1`, cleanName).Scan(&id)
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// HoldAccount bloque un compte sur lequel l'utilisateur courant a procuration
// et retourne un code de récupération unique en clair (seul son hash est stocké).
func (h *ProxyHandler) HoldAccount(w http.ResponseWriter, r *http.Request) {
	proxyID := middleware.GetUserIDFromContext(r.Context())

	var req TargetAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	targetID, err := h.resolveTargetUserID(r, req.TargetUserID, req.TargetUsername)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "Target user not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	plainCode, hashedCode, err := generateRecoveryCode(12)
	if err != nil {
		log.Printf("HoldAccount code generation error: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to generate recovery code")
		return
	}

	tx, err := h.DB.Pool.Begin(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Database transaction error")
		return
	}
	defer tx.Rollback(r.Context())

	// Vérifie que proxyID a bien procuration sur targetID
	var exists bool
	err = tx.QueryRow(r.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM user_trust WHERE owner_id = $1 AND proxy_id = $2
		)`, targetID, proxyID).Scan(&exists)
	if err != nil || !exists {
		writeJSONError(w, http.StatusForbidden, "No proxy permission for this account")
		return
	}

	var proxyUsername string
	err = tx.QueryRow(r.Context(), `SELECT username FROM users WHERE id = $1`, proxyID).Scan(&proxyUsername)
	if err != nil {
		log.Printf("HoldAccount proxy lookup error for %s: %v", proxyID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to load proxy user")
		return
	}

	var targetUsername string
	err = tx.QueryRow(r.Context(), `
		UPDATE users
		SET state = $1,
		    unlock_code = $2,
		    token_version = token_version + 1,
		    updated_at = NOW()
		WHERE id = $3
		RETURNING username`,
		UserStateHeld, hashedCode, targetID,
	).Scan(&targetUsername)
	if err != nil {
		log.Printf("HoldAccount update error for user %s: %v", targetID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to hold account")
		return
	}

	if err := logs.AccountPlacedOnHoldBy(r.Context(), h.DB, tx, targetID.String(), proxyUsername); err != nil {
		log.Printf("HoldAccount log error for user %s (proxy=%s): %v", targetID, proxyUsername, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to record account hold log")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to commit account hold")
		return
	}

	if err := h.Stalwart.SetUserRoleHeld(r.Context(), targetUsername); err != nil {
		log.Printf("HoldAccount Stalwart SetUserRoleHeld error for %s (%s): %v", targetID, targetUsername, err)
		writeJSONError(w, http.StatusBadGateway, "Account held locally, but failed to update Stalwart role")
		return
	}
	if err := h.Cryptpad.HoldPinnedFiles(targetUsername); err != nil {
		log.Printf("HoldAccount CryptPad SetUserRoleHeld error for %s (%s): %v", targetID, targetUsername, err)
		writeJSONError(w, http.StatusBadGateway, "Account held locally, but failed to update CryptPad")
		return
	}

	writeJSON(w, http.StatusOK, UnlockCodeResponse{
		UserID:     targetID,
		Username:   targetUsername,
		State:      UserStateHeld,
		UnlockCode: plainCode,
	})
}

// RegenerateUnlockCode régénère un code de récupération pour un compte déjà en état "held"
func (h *ProxyHandler) RegenerateUnlockCode(w http.ResponseWriter, r *http.Request) {
	proxyID := middleware.GetUserIDFromContext(r.Context())

	var req TargetAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	targetID, err := h.resolveTargetUserID(r, req.TargetUserID, req.TargetUsername)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "Target user not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	plainCode, hashedCode, err := generateRecoveryCode(12)
	if err != nil {
		log.Printf("RegenerateUnlockCode generation error: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to generate recovery code")
		return
	}

	var targetUsername, currentState string
	err = h.DB.Pool.QueryRow(r.Context(), `
		UPDATE users u
		SET unlock_code = $1,
		    updated_at = NOW()
		FROM user_trust ut
		WHERE u.id = $2
		  AND ut.owner_id = u.id
		  AND ut.proxy_id = $3
		  AND COALESCE(u.state, 'active') = $4
		RETURNING u.username, u.state`,
		hashedCode, targetID, proxyID, UserStateHeld,
	).Scan(&targetUsername, &currentState)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSONError(w, http.StatusConflict, "Account is not in held state or proxy permission is missing")
			return
		}
		log.Printf("RegenerateUnlockCode error for user %s: %v", targetID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to regenerate unlock code")
		return
	}

	writeJSON(w, http.StatusOK, UnlockCodeResponse{
		UserID:     targetID,
		Username:   targetUsername,
		State:      currentState,
		UnlockCode: plainCode,
	})
}

type VerifyUnlockCodeRequest struct {
	TargetUserID   *uuid.UUID `json:"target_user_id"`
	TargetUsername string     `json:"target_username"`
	UnlockCode     string     `json:"unlock_code"`
}

type VerifyUnlockCodeResponse struct {
	Valid  bool   `json:"valid"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(code)))
	return hex.EncodeToString(sum[:])
}

// internal
func (h *ProxyHandler) VerifyUnlockCode(w http.ResponseWriter, r *http.Request) {
	var req VerifyUnlockCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	req.UnlockCode = strings.TrimSpace(req.UnlockCode)
	if req.UnlockCode == "" {
		writeJSONError(w, http.StatusBadRequest, "unlock_code is required")
		return
	}

	targetID, err := h.resolveTargetUserID(r, req.TargetUserID, req.TargetUsername)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "Target user not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var currentState string
	var storedHash *string
	err = h.DB.Pool.QueryRow(r.Context(), `
		SELECT COALESCE(state, 'active'), unlock_code
		FROM users
		WHERE id = $1`, targetID).Scan(&currentState, &storedHash)
	if err != nil {
		log.Printf("VerifyUnlockCode error for user %s: %v", targetID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to verify unlock code")
		return
	}

	if currentState != UserStateHeld || storedHash == nil || *storedHash == "" {
		writeJSON(w, http.StatusOK, VerifyUnlockCodeResponse{
			Valid:  false,
			State:  currentState,
			Reason: "Account is not in held state or no unlock code is active",
		})
		return
	}

	inputHash := hashRecoveryCode(req.UnlockCode)
	if len(inputHash) != len(*storedHash) || !constantTimeHexEqual(inputHash, *storedHash) {
		writeJSON(w, http.StatusOK, VerifyUnlockCodeResponse{
			Valid:  false,
			State:  currentState,
			Reason: "Invalid unlock code",
		})
		return
	}

	// If we reach here, the unlock code is valid. We can unlock mail account
	if err := h.Stalwart.SetUserRoleUser(r.Context(), req.TargetUsername); err != nil {
		log.Printf("HoldAccount Stalwart SetUserRoleUser error for %s (%s): %v", targetID, req.TargetUsername, err)
		writeJSONError(w, http.StatusBadGateway, "Account held locally, but failed to update Stalwart role")
		return
	}
	if err := h.Cryptpad.RestoreFromHold(req.TargetUsername); err != nil {
		log.Printf("HoldAccount CryptPad SetUserRoleHeld error for %s (%s): %v", targetID, req.TargetUsername, err)
		writeJSONError(w, http.StatusBadGateway, "Account held locally, but failed to update CryptPad role")
		return
	}

	const nextState = "pending_password_reset"
	_, err = h.DB.Pool.Exec(r.Context(), `
		UPDATE users
		SET state = $1,
		    unlock_code = NULL,
		    updated_at = NOW()
		WHERE id = $2`, nextState, targetID)
	if err != nil {
		log.Printf("VerifyUnlockCode failed to update state for user %s: %v", targetID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to update user state")
		return
	}

	writeJSON(w, http.StatusOK, VerifyUnlockCodeResponse{
		Valid: true,
		State: nextState,
	})
}

func constantTimeHexEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
