package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"aurion-api/internal/db"
	"aurion-api/internal/models"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// ValidationChainHandler exposes HTTP endpoints for managing validation chains.
type ValidationChainHandler struct {
	repo *models.ValidationChainRepository
}

// NewValidationChainHandler creates a ValidationChainHandler backed by the DB pool.
func NewValidationChainHandler(database *db.DB) *ValidationChainHandler {
	return &ValidationChainHandler{
		repo: models.NewValidationChainRepository(database.Pool),
	}
}

type verifyChainRequest struct {
	ValidationChain string `json:"validation_chain"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// List handles GET /api/internal/validation-chains
func (h *ValidationChainHandler) List(w http.ResponseWriter, r *http.Request) {
	chains, err := h.repo.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list validation chains")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items": chains,
	})
}

// Create handles POST /api/internal/validation-chains
func (h *ValidationChainHandler) Create(w http.ResponseWriter, r *http.Request) {
	var input models.CreateValidationChainInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	if strings.TrimSpace(input.ValidationChain) == "" {
		writeError(w, http.StatusBadRequest, "validation_chain is required")
		return
	}

	if input.MaxUsage != nil && *input.MaxUsage <= 0 {
		writeError(w, http.StatusBadRequest, "max_usage must be greater than 0")
		return
	}

	created, err := h.repo.Create(r.Context(), input)
	if err != nil {
		if errors.Is(err, models.ErrValidationChainExists) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create validation chain")
		return
	}

	writeJSON(w, http.StatusCreated, created)
}

// VerifyAndConsume handles POST /api/internal/validation-chains/verify
func (h *ValidationChainHandler) VerifyAndConsume(w http.ResponseWriter, r *http.Request) {
	var req verifyChainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	if strings.TrimSpace(req.ValidationChain) == "" {
		writeError(w, http.StatusBadRequest, "validation_chain is required")
		return
	}

	updated, err := h.repo.VerifyAndIncrement(r.Context(), req.ValidationChain)
	if err != nil {
		switch {
		case errors.Is(err, models.ErrValidationChainNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, models.ErrValidationChainDisabled):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, models.ErrValidationChainMaxUsage):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to verify validation chain")
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"valid": true,
		"chain": updated,
	})
}

// Disable handles PATCH /api/internal/validation-chains/{id}/disable
func (h *ValidationChainHandler) Disable(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id format")
		return
	}

	updated, err := h.repo.Disable(r.Context(), id)
	if err != nil {
		if errors.Is(err, models.ErrValidationChainNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to disable validation chain")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

func (h *ValidationChainHandler) Enable(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id format")
		return
	}

	updated, err := h.repo.Enable(r.Context(), id)
	if err != nil {
		if errors.Is(err, models.ErrValidationChainNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to enables validation chain")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

// Delete handles DELETE /api/internal/validation-chains/{id}
func (h *ValidationChainHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id format")
		return
	}

	if err := h.repo.Delete(r.Context(), id); err != nil {
		if errors.Is(err, models.ErrValidationChainNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete validation chain")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
