package stalwart

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type stalwartDomain struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *Client) CreateUserAccount(ctx context.Context, username string, maxDiskQuota uint64) error {
	clean := strings.TrimSpace(username)
	if clean == "" {
		return errors.New("username is required")
	}

	localPart := clean
	domainName := strings.TrimPrefix(c.mailDomain, "@")
	if parts := strings.SplitN(clean, "@", 2); len(parts) == 2 {
		localPart = strings.TrimSpace(parts[0])
		domainName = strings.TrimSpace(parts[1])
	}
	if localPart == "" || domainName == "" {
		return errors.New("valid username and mail domain are required")
	}

	if err := c.ensureSession(ctx); err != nil {
		return err
	}

	domainID, err := c.findDomainID(ctx, domainName)
	if err != nil {
		return err
	}

	account := map[string]any{
		"@type":    "User",
		"name":     localPart,
		"domainId": domainID,
	}

	if maxDiskQuota > 0 {
		account["quotas"] = map[string]uint64{
			"maxDiskQuota": maxDiskQuota,
		}
	}

	var res struct {
		Created    map[string]any `json:"created"`
		NotCreated map[string]any `json:"notCreated"`
	}
	args := map[string]any{
		"create": map[string]any{
			"new1": account,
		},
	}

	if err := c.callMethod(ctx, "x:Account/set", args, &res); err != nil {
		return err
	}
	if rejected, ok := res.NotCreated["new1"]; ok {
		return fmt.Errorf("stalwart rejected account creation for %s: %v", localPart, rejected)
	}
	if _, ok := res.Created["new1"]; !ok {
		return fmt.Errorf("account %s was not reported as created", localPart)
	}

	return nil
}

func (c *Client) findDomainID(ctx context.Context, targetDomain string) (string, error) {
	domainIDs, err := c.queryAllIDs(ctx, "x:Domain/query")
	if err != nil {
		return "", err
	}
	if len(domainIDs) == 0 {
		return "", errors.New("no domains found in Stalwart")
	}

	var res struct {
		List []stalwartDomain `json:"list"`
	}
	args := map[string]any{
		"ids":        domainIDs,
		"properties": []string{"id", "name"},
	}
	if err := c.callMethod(ctx, "x:Domain/get", args, &res); err != nil {
		return "", err
	}

	target := strings.ToLower(strings.TrimSpace(targetDomain))
	for _, d := range res.List {
		if strings.ToLower(strings.TrimSpace(d.Name)) == target {
			return d.ID, nil
		}
	}

	return "", fmt.Errorf("domain %q not found in Stalwart", targetDomain)
}
