package handlers

import (
	"aurion-api/internal/config"
	"aurion-api/internal/db"
	"aurion-api/internal/models"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
)

const (
	defaultUsersLimit = 500
	maxUsersLimit     = 500
)

type UserHandler struct {
	DB  *db.DB
	Cfg *config.Config
}

func NewUserHandler(database *db.DB, cfg *config.Config) *UserHandler {
	return &UserHandler{
		DB:  database,
		Cfg: cfg,
	}
}

type listUsersResponse struct {
	Users []models.User `json:"users"`
	Limit *int          `json:"limit,omitempty"`
	Count int           `json:"count"`
}

// ListUsers handles GET /internal/users with optional query params:
// - limit: positive integer (if omitted, returns all or capped by default; see note below)
// - offset: non-negative integer (optional)
// - state: optional exact filter (e.g. "active")
// - search: optional substring filter on username
func (h *UserHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()

	var limit *int
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			http.Error(w, `{"error":"limit must be a positive integer"}`, http.StatusBadRequest)
			return
		}
		if parsed > maxUsersLimit {
			parsed = maxUsersLimit
		}
		limit = &parsed
	}

	offset := 0
	if rawOffset := strings.TrimSpace(q.Get("offset")); rawOffset != "" {
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 {
			http.Error(w, `{"error":"offset must be a non-negative integer"}`, http.StatusBadRequest)
			return
		}
		offset = parsed
	}

	stateFilter := strings.TrimSpace(q.Get("state"))
	searchFilter := strings.ToLower(strings.TrimSpace(q.Get("search")))

	var sb strings.Builder
	args := make([]any, 0, 4)
	argPos := 1

	sb.WriteString(`
		SELECT
			id,
			username,
			created_at,
			updated_at,
			token_version,
			COALESCE(state, 'active'),
			COALESCE(unlock_code, ''),
			cp_sso_seed,
			cp_public_key
		FROM users
		WHERE 1=1`)

	if stateFilter != "" {
		sb.WriteString(` AND COALESCE(state, 'active') = $`)
		sb.WriteString(strconv.Itoa(argPos))
		args = append(args, stateFilter)
		argPos++
	}

	if searchFilter != "" {
		sb.WriteString(` AND LOWER(username) LIKE $`)
		sb.WriteString(strconv.Itoa(argPos))
		args = append(args, "%"+searchFilter+"%")
		argPos++
	}

	sb.WriteString(` ORDER BY created_at DESC, id ASC`)

	if limit != nil {
		sb.WriteString(` LIMIT $`)
		sb.WriteString(strconv.Itoa(argPos))
		args = append(args, *limit)
		argPos++
	}

	if offset > 0 {
		sb.WriteString(` OFFSET $`)
		sb.WriteString(strconv.Itoa(argPos))
		args = append(args, offset)
		argPos++
	}

	rows, err := h.DB.Pool.Query(r.Context(), sb.String(), args...)
	if err != nil {
		log.Printf("Error querying users: %v", err)
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	users := make([]models.User, 0)
	for rows.Next() {
		var u models.User
		if err := rows.Scan(
			&u.ID,
			&u.Username,
			&u.CreatedAt,
			&u.UpdatedAt,
			&u.TokenVersion,
			&u.State,
			&u.UnlockCode,
			&u.CPSOOSeed,
			&u.CPPublicKey,
		); err != nil {
			log.Printf("Error scanning user row: %v", err)
			http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
			return
		}
		users = append(users, u)
	}

	if err := rows.Err(); err != nil {
		log.Printf("Error iterating user rows: %v", err)
		http.Error(w, `{"error":"Internal server error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(listUsersResponse{
		Users: users,
		Limit: limit,
		Count: len(users),
	})
}
