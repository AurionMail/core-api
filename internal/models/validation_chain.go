package models

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrValidationChainNotFound indicates no matching validation chain exists.
	ErrValidationChainNotFound = errors.New("validation chain not found")
	// ErrValidationChainExists indicates a duplicate validation chain value.
	ErrValidationChainExists = errors.New("validation chain already exists")
	// ErrValidationChainDisabled indicates the chain exists but is currently disabled.
	ErrValidationChainDisabled = errors.New("validation chain is disabled")
	// ErrValidationChainMaxUsage indicates the chain has already reached max_usage.
	ErrValidationChainMaxUsage = errors.New("validation chain max usage reached")
)

// ValidationChain represents a validation or referral chain object.
type ValidationChain struct {
	ID              uuid.UUID `json:"id"`
	ValidationChain string    `json:"validation_chain"`
	Comment         string    `json:"comment"`
	UsageCount      int       `json:"usage_count"`
	Enabled         bool      `json:"enabled"`
	MaxUsage        *int      `json:"max_usage,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// CreateValidationChainInput holds the fields required to create a new chain.
type CreateValidationChainInput struct {
	ValidationChain string `json:"validation_chain"`
	Comment         string `json:"comment"`
	Enabled         *bool  `json:"enabled"`
	MaxUsage        *int   `json:"max_usage"`
}

// ValidationChainRepository handles persistence for ValidationChain records.
type ValidationChainRepository struct {
	pool *pgxpool.Pool
}

// NewValidationChainRepository constructs a ValidationChainRepository.
func NewValidationChainRepository(pool *pgxpool.Pool) *ValidationChainRepository {
	return &ValidationChainRepository{pool: pool}
}

// List returns all validation chains ordered by creation date descending.
func (r *ValidationChainRepository) List(ctx context.Context) ([]ValidationChain, error) {
	const query = `
		SELECT id, validation_chain, comment, usage_count, enabled, max_usage, created_at, updated_at
		FROM validation_chains
		ORDER BY created_at DESC
	`

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list validation chains: %w", err)
	}
	defer rows.Close()

	chains := make([]ValidationChain, 0)
	for rows.Next() {
		var item ValidationChain
		if err := rows.Scan(
			&item.ID,
			&item.ValidationChain,
			&item.Comment,
			&item.UsageCount,
			&item.Enabled,
			&item.MaxUsage,
			&item.CreatedAt,
			&item.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan validation chain: %w", err)
		}
		chains = append(chains, item)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate validation chains: %w", err)
	}

	return chains, nil
}

// Create inserts a new validation chain record.
func (r *ValidationChainRepository) Create(ctx context.Context, input CreateValidationChainInput) (ValidationChain, error) {
	chainValue := strings.TrimSpace(input.ValidationChain)
	if chainValue == "" {
		return ValidationChain{}, fmt.Errorf("validation_chain is required")
	}
	if input.MaxUsage != nil && *input.MaxUsage <= 0 {
		return ValidationChain{}, fmt.Errorf("max_usage must be greater than 0")
	}

	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}

	const checkQuery = `SELECT EXISTS(SELECT 1 FROM validation_chains WHERE validation_chain = $1)`
	var exists bool
	if err := r.pool.QueryRow(ctx, checkQuery, chainValue).Scan(&exists); err != nil {
		return ValidationChain{}, fmt.Errorf("check existing validation chain: %w", err)
	}
	if exists {
		return ValidationChain{}, ErrValidationChainExists
	}

	const insertQuery = `
		INSERT INTO validation_chains (validation_chain, comment, usage_count, enabled, max_usage)
		VALUES ($1, $2, 0, $3, $4)
		RETURNING id, validation_chain, comment, usage_count, enabled, max_usage, created_at, updated_at
	`

	var created ValidationChain
	err := r.pool.QueryRow(ctx, insertQuery, chainValue, input.Comment, enabled, input.MaxUsage).Scan(
		&created.ID,
		&created.ValidationChain,
		&created.Comment,
		&created.UsageCount,
		&created.Enabled,
		&created.MaxUsage,
		&created.CreatedAt,
		&created.UpdatedAt,
	)
	if err != nil {
		return ValidationChain{}, fmt.Errorf("insert validation chain: %w", err)
	}

	return created, nil
}

// VerifyAndIncrement checks if a validation chain exists and is enabled, then atomically increments usage_count.
func (r *ValidationChainRepository) VerifyAndIncrement(ctx context.Context, chainValue string) (ValidationChain, error) {
	chainValue = strings.TrimSpace(chainValue)
	if chainValue == "" {
		return ValidationChain{}, ErrValidationChainNotFound
	}

	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ValidationChain{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	const selectQuery = `
		SELECT id, validation_chain, comment, usage_count, enabled, max_usage, created_at, updated_at
		FROM validation_chains
		WHERE validation_chain = $1
		FOR UPDATE
	`

	var item ValidationChain
	err = tx.QueryRow(ctx, selectQuery, chainValue).Scan(
		&item.ID,
		&item.ValidationChain,
		&item.Comment,
		&item.UsageCount,
		&item.Enabled,
		&item.MaxUsage,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ValidationChain{}, ErrValidationChainNotFound
		}
		return ValidationChain{}, fmt.Errorf("lock validation chain: %w", err)
	}

	if !item.Enabled {
		return ValidationChain{}, ErrValidationChainDisabled
	}

	if item.MaxUsage != nil && item.UsageCount >= *item.MaxUsage {
		return ValidationChain{}, ErrValidationChainMaxUsage
	}

	const updateQuery = `
		UPDATE validation_chains
		SET usage_count = usage_count + 1,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING id, validation_chain, comment, usage_count, enabled, max_usage, created_at, updated_at
	`

	var updated ValidationChain
	if err := tx.QueryRow(ctx, updateQuery, item.ID).Scan(
		&updated.ID,
		&updated.ValidationChain,
		&updated.Comment,
		&updated.UsageCount,
		&updated.Enabled,
		&updated.MaxUsage,
		&updated.CreatedAt,
		&updated.UpdatedAt,
	); err != nil {
		return ValidationChain{}, fmt.Errorf("increment usage_count: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return ValidationChain{}, fmt.Errorf("commit tx: %w", err)
	}

	return updated, nil
}

// Disable sets enabled = false for the specified validation chain ID.
func (r *ValidationChainRepository) Disable(ctx context.Context, id uuid.UUID) (ValidationChain, error) {
	const query = `
		UPDATE validation_chains
		SET enabled = FALSE,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING id, validation_chain, comment, usage_count, enabled, max_usage, created_at, updated_at
	`

	var updated ValidationChain
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&updated.ID,
		&updated.ValidationChain,
		&updated.Comment,
		&updated.UsageCount,
		&updated.Enabled,
		&updated.MaxUsage,
		&updated.CreatedAt,
		&updated.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ValidationChain{}, ErrValidationChainNotFound
		}
		return ValidationChain{}, fmt.Errorf("disable validation chain: %w", err)
	}

	return updated, nil
}

// Enable sets enabled = true for the specified validation chain ID.
func (r *ValidationChainRepository) Enable(ctx context.Context, id uuid.UUID) (ValidationChain, error) {
	const query = `
		UPDATE validation_chains
		SET enabled = TRUE,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING id, validation_chain, comment, usage_count, enabled, max_usage, created_at, updated_at
	`

	var updated ValidationChain
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&updated.ID,
		&updated.ValidationChain,
		&updated.Comment,
		&updated.UsageCount,
		&updated.Enabled,
		&updated.MaxUsage,
		&updated.CreatedAt,
		&updated.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ValidationChain{}, ErrValidationChainNotFound
		}
		return ValidationChain{}, fmt.Errorf("enable validation chain: %w", err)
	}

	return updated, nil
}

// Delete permanently removes a validation chain record by ID.
func (r *ValidationChainRepository) Delete(ctx context.Context, id uuid.UUID) error {
	const query = `DELETE FROM validation_chains WHERE id = $1`

	cmdTag, err := r.pool.Exec(ctx, query, id)
	if err != nil {
		return fmt.Errorf("delete validation chain: %w", err)
	}
	if cmdTag.RowsAffected() == 0 {
		return ErrValidationChainNotFound
	}

	return nil
}
