package models

import "time"

type Log struct {
	ID        string    `json:"id"`
	UserId    string    `json:"userId"`
	CreatedAt time.Time `json:"createdAt"`
	Type      string    `json:"type"` // 'password_changed | recovery_requested_by_truster_user | recovery_accessed_by_truster_user | recovery_accessed_by_words | account_placed_on_hold_by
	Data      string    `json:"data"`
}
