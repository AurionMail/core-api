package models

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

type RecoveryKeyType string

const (
	RecoveryKeyWords RecoveryKeyType = "words"
	RecoveryKeyPass  RecoveryKeyType = "pass"
	RecoveryKeyUser  RecoveryKeyType = "user"
)

type KDFParams struct {
	Memory      uint32 `json:"m"`
	Iterations  uint32 `json:"t"`
	Parallelism uint8  `json:"p"`
}

type EncryptedMasterKey struct {
	Version    int    `json:"version"`
	Alg        string `json:"alg"`
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
	AAD        string `json:"aad,omitempty"`
}

type RecoveryKeyEntry struct {
	ID             string          `json:"id"`
	Type           RecoveryKeyType `json:"type"`
	Alg            string          `json:"alg"`
	KDF            string          `json:"kdf,omitempty"`
	KDFParams      *KDFParams      `json:"kdf_params,omitempty"`
	Salt           string          `json:"salt,omitempty"`
	IV             string          `json:"iv,omitempty"`
	UserMail       string          `json:"user_mail,omitempty"`
	KeyFingerprint string          `json:"key_fingerprint,omitempty"`
	Ciphertext     string          `json:"ciphertext"`
	Hash           string          `json:"hash,omitempty"`
}

type RecoveryKeys []RecoveryKeyEntry

func (r RecoveryKeys) Value() (driver.Value, error) {
	if r == nil {
		return []byte("[]"), nil
	}
	return json.Marshal(r)
}

func (r *RecoveryKeys) Scan(src any) error {
	return scanJSON(src, r)
}

func (e EncryptedMasterKey) Value() (driver.Value, error) {
	return json.Marshal(e)
}

func (e *EncryptedMasterKey) Scan(src any) error {
	return scanJSON(src, e)
}

func scanJSON(src any, dest any) error {
	if src == nil {
		return nil
	}
	var data []byte
	switch v := src.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		return fmt.Errorf("unsupported scan type %T", src)
	}
	return json.Unmarshal(data, dest)
}

type UserRecoveryVault struct {
	UserID             uuid.UUID          `db:"user_id" json:"user_id"`
	Format             string             `db:"format" json:"format"`
	Version            int                `db:"version" json:"version"`
	EncryptedMasterKey EncryptedMasterKey `db:"encrypted_master_key" json:"encrypted_master_key"`
	RecoveryKeys       RecoveryKeys       `db:"recovery_keys" json:"recovery_keys"`
	UpdatedAt          time.Time          `db:"updated_at" json:"updated_at"`
}
