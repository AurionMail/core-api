package logs

import (
	"context"
	"errors"
	"fmt"

	"aurion-api/internal/db"
	"aurion-api/internal/models"

	"github.com/jackc/pgx/v5"
)

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func Add(ctx context.Context, database *db.DB, tx pgx.Tx, userID string, logType models.LogType, data string) (models.Log, error) {
	if userID == "" {
		return models.Log{}, errors.New("userID is required")
	}

	var q querier = database.Pool
	if tx != nil {
		q = tx
	}

	const sqlQuery = `
		INSERT INTO logs (user_id, type, data)
		VALUES ($1, $2, $3)
		RETURNING id, user_id, created_at, type, data`

	var entry models.Log
	err := q.QueryRow(ctx, sqlQuery, userID, string(logType), data).Scan(
		&entry.ID,
		&entry.UserId,
		&entry.CreatedAt,
		&entry.Type,
		&entry.Data,
	)
	if err != nil {
		return models.Log{}, fmt.Errorf("insert log: %w", err)
	}
	return entry, nil
}

func PasswordChanged(ctx context.Context, database *db.DB, tx pgx.Tx, userID, meta string) error {
	_, err := Add(ctx, database, tx, userID, models.LogPasswordChanged, meta)
	return err
}

func RecoveryRequestedByTrustedUser(ctx context.Context, database *db.DB, tx pgx.Tx, userID, trusterInfo string) error {
	_, err := Add(ctx, database, tx, userID, models.LogRecoveryRequestedByTruster, trusterInfo)
	return err
}

func RecoveryAccessedByTrustedUser(ctx context.Context, database *db.DB, tx pgx.Tx, userID, trusterInfo string) error {
	_, err := Add(ctx, database, tx, userID, models.LogRecoveryAccessedByTruster, trusterInfo)
	return err
}

func RecoveryAccessedByWords(ctx context.Context, database *db.DB, tx pgx.Tx, userID, meta string) error {
	_, err := Add(ctx, database, tx, userID, models.LogRecoveryAccessedByWords, meta)
	return err
}

func AccountPlacedOnHoldBy(ctx context.Context, database *db.DB, tx pgx.Tx, userID, actorInfo string) error {
	_, err := Add(ctx, database, tx, userID, models.LogAccountPlacedOnHoldBy, actorInfo)
	return err
}
