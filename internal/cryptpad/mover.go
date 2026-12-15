package cryptpad

import (
	"aurion-api/internal/config"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const pinnedFileIDLength = 48

type CryptPadManager struct {
	baseDir string
}

func NewCryptPadManager(cfg *config.Config) (*CryptPadManager, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}

	return &CryptPadManager{
		baseDir: filepath.Clean(strings.TrimSpace(cfg.CryptPadDataDir)),
	}, nil
}

// HoldPinnedFiles (Fonction 1) :
// 1. Trouve le fichier utilisateur contenant exactement "name":"<pseudo>" dans data/users.
// 2. Extrait userclefaleatoire (nom sans extension).
// 3. Lit pins/<2 premiers chars sensibles à la casse>/<userclefaleatoire>.ndjson.
// 4. Garde les IDs de 48 caractères pinnés au moins une fois et jamais unpinnés.
// 5-7. Crée hold/<pseudo> et déplace blob/<2 premiers chars>/<id> vers hold/<pseudo>/<id>.
func (m *CryptPadManager) HoldPinnedFiles(pseudo string) error {
	if pseudo == "" {
		return errors.New("le pseudo ne peut pas être vide")
	}

	userKey, err := m.findUserRandomKey(pseudo)
	if err != nil {
		return err
	}

	if len(userKey) < 2 {
		return fmt.Errorf("clé utilisateur trop courte (%q)", userKey)
	}

	prefix := userKey[:2] // Sensible à la casse
	ndjsonPath := filepath.Join(m.baseDir, "pins", prefix, userKey+".ndjson")

	fileIDs, err := extractActivePinnedIDs(ndjsonPath)
	if err != nil {
		return err
	}

	holdUserDir := filepath.Join(m.baseDir, "hold", pseudo)
	if err := os.MkdirAll(holdUserDir, 0o755); err != nil {
		return fmt.Errorf("création du dossier hold utilisateur (%s): %w", holdUserDir, err)
	}

	for _, fileID := range fileIDs {
		if len(fileID) < 2 {
			continue
		}
		srcPath := filepath.Join(m.baseDir, "blob", fileID[:2], fileID)
		dstPath := filepath.Join(holdUserDir, fileID)

		if err := moveFile(srcPath, dstPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
	}

	return nil
}

// move each file from hold/<pseudo> to blob/<2 first chars of the name>/<name>.
func (m *CryptPadManager) RestoreFromHold(pseudo string) error {
	if pseudo == "" {
		return errors.New("le pseudo ne peut pas être vide")
	}

	holdUserDir := filepath.Join(m.baseDir, "hold", pseudo)
	entries, err := os.ReadDir(holdUserDir)
	if err != nil {
		return fmt.Errorf("lecture du dossier hold (%s): %w", holdUserDir, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		fileName := entry.Name()
		if len(fileName) < 2 {
			return fmt.Errorf("nom de fichier trop court dans hold: %q", fileName)
		}

		srcPath := filepath.Join(holdUserDir, fileName)
		dstDir := filepath.Join(m.baseDir, "blob", fileName[:2])
		dstPath := filepath.Join(dstDir, fileName)

		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return fmt.Errorf("création du dossier blob cible (%s): %w", dstDir, err)
		}

		if err := moveFile(srcPath, dstPath); err != nil {
			return fmt.Errorf("restauration de %s vers blob: %w", fileName, err)
		}
	}

	return nil
}

func (m *CryptPadManager) findUserRandomKey(pseudo string) (string, error) {
	usersDir := filepath.Join(m.baseDir, "data", "users")
	needle := fmt.Sprintf(`"name":%q`, pseudo)

	var foundPath string

	err := filepath.WalkDir(usersDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}

		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("lecture de %s: %w", path, err)
		}

		if strings.Contains(string(content), needle) {
			foundPath = path
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("recherche de l'utilisateur %q dans %s: %w", pseudo, usersDir, err)
	}

	if foundPath == "" {
		return "", fmt.Errorf("aucun fichier utilisateur trouvé contenant %s", needle)
	}

	baseName := filepath.Base(foundPath)
	ext := filepath.Ext(baseName)
	return strings.TrimSuffix(baseName, ext), nil
}

// extractActivePinnedIDs lit un fichier .ndjson et retourne les IDs de 48 caractères
// présents dans au moins une ligne PIN et absents de toute ligne UNPIN.
func extractActivePinnedIDs(ndjsonPath string) ([]string, error) {
	file, err := os.Open(ndjsonPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Pas de fichier de pins pour cet utilisateur : rien à mettre en hold.
			return nil, nil
		}
		return nil, fmt.Errorf("ouverture du fichier ndjson (%s): %w", ndjsonPath, err)
	}
	defer file.Close()

	pinnedSet := make(map[string]struct{})
	unpinnedSet := make(map[string]struct{})
	var orderedPinned []string

	scanner := bufio.NewScanner(file)
	// Augmente la taille max de ligne au cas où un tableau PIN/UNPIN est long
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Chaque ligne est de la forme : ["PIN", ["id1", "id2"], 1789758495911]
		var entry []json.RawMessage
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("ligne %d invalide dans %s: %w", lineNum, ndjsonPath, err)
		}
		if len(entry) < 2 {
			continue
		}

		var action string
		if err := json.Unmarshal(entry[0], &action); err != nil {
			return nil, fmt.Errorf("action invalide ligne %d dans %s: %w", lineNum, ndjsonPath, err)
		}

		var ids []string
		if err := json.Unmarshal(entry[1], &ids); err != nil {
			return nil, fmt.Errorf("liste d'IDs invalide ligne %d dans %s: %w", lineNum, ndjsonPath, err)
		}

		switch action {
		case "PIN":
			for _, id := range ids {
				if len(id) != pinnedFileIDLength {
					continue
				}
				if _, exists := pinnedSet[id]; !exists {
					pinnedSet[id] = struct{}{}
					orderedPinned = append(orderedPinned, id)
				}
			}
		case "UNPIN":
			for _, id := range ids {
				if len(id) == pinnedFileIDLength {
					unpinnedSet[id] = struct{}{}
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("lecture ligne par ligne de %s: %w", ndjsonPath, err)
	}

	result := make([]string, 0, len(orderedPinned))
	for _, id := range orderedPinned {
		if _, wasUnpinned := unpinnedSet[id]; !wasUnpinned {
			result = append(result, id)
		}
	}

	return result, nil
}

// moveFile déplace un fichier ; si os.Rename échoue à cause d'un changement de filesystem (EXDEV),
// effectue une copie suivie d'une suppression.
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	} else {
		var linkErr *os.LinkError
		if !errors.As(err, &linkErr) {
			return err
		}
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}

	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(dst)
		return err
	}

	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}

	return os.Remove(src)
}
