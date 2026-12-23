package models

import "time"

type Log struct {
	ID        string    `json:"id"`
	UserId    string    `json:"userId"`
	CreatedAt time.Time `json:"createdAt"`
	Type      string    `json:"type"` // 'password_changed | recovery_requested_by_truster_user | recovery_accessed_by_truster_user | recovery_accessed_by_words | account_placed_on_hold_by
	Data      string    `json:"data"`
}

type LogType string

const (
	LogPasswordChanged            LogType = "password_changed"
	LogRecoveryRequestedByTruster LogType = "recovery_requested_by_truster_user"
	LogRecoveryAccessedByTruster  LogType = "recovery_accessed_by_truster_user"
	LogRecoveryAccessedByWords    LogType = "recovery_accessed_by_words"
	LogAccountPlacedOnHoldBy      LogType = "account_placed_on_hold_by"
)
