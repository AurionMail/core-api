package handlers

import (
	"aurion-api/internal/config"
	"aurion-api/internal/cryptpad"
	"aurion-api/internal/db"
	"aurion-api/internal/middleware"
	"log"
	"net/http"
)

type CPHandler struct {
	DB       *db.DB
	Cfg      *config.Config
	Cryptpad *cryptpad.CryptPadManager
}

func NewCPHandler(database *db.DB, cfg *config.Config) *CPHandler {
	var cryptpadClient *cryptpad.CryptPadManager
	cryptpadclient, err := cryptpad.NewCryptPadManager(cfg)
	if err != nil {
		log.Printf("Warning: CryptPad manager not initialized: %v", err)
	} else {
		cryptpadClient = cryptpadclient
	}

	return &CPHandler{
		DB:       database,
		Cfg:      cfg,
		Cryptpad: cryptpadClient,
	}
}

func (h *CPHandler) ActivateCryptpad(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserIDFromContext(r.Context())
	if userID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}
	// select username from users where id = userID
	var username string
	query := `SELECT username FROM users WHERE id = $1`
	err := h.DB.Pool.QueryRow(r.Context(), query, userID).Scan(&username)
	if err != nil {
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}

	ssoSeed, publicKey, block, err := h.Cryptpad.GetCryptPadInfo(username)
	if err != nil {
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}

	updateQuery := `UPDATE users SET cp_sso_seed = $1, cp_public_key = $2, cp_block = $3 WHERE id = $4`
	_, err = h.DB.Pool.Exec(r.Context(), updateQuery, ssoSeed, publicKey, block, userID)
	if err != nil {
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"state": "ok"})
}

func (h *CPHandler) GetCryptpadSessionData(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserIDFromContext(r.Context())
	if userID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	var token, username, ssoSeed, publicKey, block string
	query := `SELECT username, cp_sso_seed, cp_public_key, cp_block FROM users WHERE id = $1`
	err := h.DB.Pool.QueryRow(r.Context(), query, userID).Scan(&username, &ssoSeed, &publicKey, &block)
	if err != nil {
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}

	token, err = h.Cryptpad.GetOrCreateAurionSessionFile(block, username)
	if err != nil {
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"username":   username,
		"sso_seed":   ssoSeed,
		"public_key": publicKey,
		"block":      block,
		"token":      token,
	})

}
