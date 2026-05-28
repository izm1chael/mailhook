package feeds

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
)

const phishingArmyURL = "https://phishing.army/download/phishing_army_blocklist_extended.txt"

// phishingArmyFeed replaces PhishTank which shut down in 2024.
// The extended blocklist contains ~145k verified phishing domains, updated daily.
type phishingArmyFeed struct{}

func (phishingArmyFeed) Name() string { return "phishingarmy" }

func (phishingArmyFeed) Fetch(ctx context.Context, cacheDir string) ([]string, error) {
	cachePath := filepath.Join(cacheDir, "phishingarmy.txt")

	raw, err := httpGet(ctx, phishingArmyURL, "MailHook/1.0")
	if err != nil {
		cached, readErr := os.ReadFile(cachePath) // #nosec G304 -- app-controlled cache path
		if readErr != nil {
			return nil, readErr
		}
		return parsePhishingArmy(cached), nil
	}

	_ = writeFileSafe(cachePath, raw, 0o640)
	return parsePhishingArmy(raw), nil
}

func parsePhishingArmy(raw []byte) []string {
	var domains []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domains = append(domains, "http://"+line)
	}
	return domains
}
