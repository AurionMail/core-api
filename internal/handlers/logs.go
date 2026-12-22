package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"aurion-api/internal/db"
	"aurion-api/internal/middleware"
	"aurion-api/internal/models"

	"github.com/jackc/pgx/v5"
)

type LogHandler struct {
	DB *db.DB
}

func NewLogHandler(database *db.DB) *LogHandler {
	return &LogHandler{DB: database}
}

// GET /logs?limit=50&offset=0&type=...
func (h *LogHandler) ListUserLogs(w http.ResponseWriter, r *http.Request) {
	currentUserID := middleware.GetUserIDFromContext(r.Context())
	if currentUserID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 200 {
			limit = v
		}
	}

	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}

	logType := strings.TrimSpace(r.URL.Query().Get("type"))

	var (
		rows pgx.Rows
		err  error
	)

	if logType != "" {
		const q = `
			SELECT id, user_id, created_at, type, data
			FROM logs
			WHERE user_id = $1 AND type = $2
			ORDER BY created_at DESC
			LIMIT $3 OFFSET $4`
		rows, err = h.DB.Pool.Query(r.Context(), q, currentUserID, logType, limit, offset)
	} else {
		const q = `
			SELECT id, user_id, created_at, type, data
			FROM logs
			WHERE user_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3`
		rows, err = h.DB.Pool.Query(r.Context(), q, currentUserID, limit, offset)
	}
	if err != nil {
		http.Error(w, `{"error":"Error reading logs"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	items := make([]models.Log, 0)
	for rows.Next() {
		var item models.Log
		if err := rows.Scan(&item.ID, &item.UserId, &item.CreatedAt, &item.Type, &item.Data); err != nil {
			http.Error(w, `{"error":"Error scanning logs"}`, http.StatusInternalServerError)
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, `{"error":"Error iterating logs"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"logs":   items,
		"limit":  limit,
		"offset": offset,
	})
}

// POST /logs/{id}/cancel-recovery
func (h *LogHandler) CancelRecoveryRequestLog(w http.ResponseWriter, r *http.Request) {
	currentUserID := middleware.GetUserIDFromContext(r.Context())
	if currentUserID == "" {
		http.Error(w, `{"error":"Unidentified user"}`, http.StatusUnauthorized)
		return
	}

	logID := strings.TrimSpace(r.PathValue("id"))
	if logID == "" {
		http.Error(w, `{"error":"Missing log id"}`, http.StatusBadRequest)
		return
	}

	const q = `
		UPDATE logs
		SET data = CASE
			WHEN data LIKE 'canceled:%' THEN data
			ELSE 'canceled:' || data
		END
		WHERE id = $1
		  AND user_id = $2
		  AND type = $3
		RETURNING id, user_id, created_at, type, data`

	var updated models.Log
	err := h.DB.Pool.QueryRow(
		r.Context(),
		q,
		logID,
		currentUserID,
		string(models.LogRecoveryRequestedByTruster),
	).Scan(
		&updated.ID,
		&updated.UserId,
		&updated.CreatedAt,
		&updated.Type,
		&updated.Data,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error":"Log not found or not eligible"}`, http.StatusNotFound)
			return
		}
		http.Error(w, `{"error":"Error updating log"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(updated)
}
