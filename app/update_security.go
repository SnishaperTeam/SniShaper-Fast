//go:build windows && !headless

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type updateDigestAsset struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type updateDigestRelease struct {
	Assets []updateDigestAsset `json:"assets"`
}

func (a *App) verifyUpdateAssetDigest(localPath string) error {
	name := filepath.Base(localPath)
	if name == "." || name == "/" || name == "" {
		return fmt.Errorf("invalid update asset path")
	}
	if strings.Contains(name, "'") {
		return fmt.Errorf("unsupported update asset name")
	}

	expected, err := fetchTrustedUpdateDigest(name)
	if err != nil {
		return err
	}
	if expected == "" {
		return fmt.Errorf("release digest unavailable for %s", name)
	}

	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open update asset: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash update asset: %w", err)
	}
	actual := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(expected, actual) {
		return fmt.Errorf("update asset digest mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

func fetchTrustedUpdateDigest(assetName string) (string, error) {
	apiURL := githubAPIBase + "/releases?per_page=100"
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", updateUserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch trusted release metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch trusted release metadata: http status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return "", fmt.Errorf("read trusted release metadata: %w", err)
	}

	var releases []updateDigestRelease
	if err := json.Unmarshal(body, &releases); err != nil {
		return "", fmt.Errorf("parse trusted release metadata: %w", err)
	}

	for _, release := range releases {
		for _, asset := range release.Assets {
			if asset.Name != assetName {
				continue
			}
			digest := strings.TrimSpace(asset.Digest)
			if !strings.HasPrefix(strings.ToLower(digest), "sha256:") {
				return "", fmt.Errorf("release asset %s has no trusted sha256 digest", assetName)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("release asset %s not found in GitHub metadata", assetName)
}
