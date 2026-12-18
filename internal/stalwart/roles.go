package stalwart

import (
	"aurion-api/internal/config"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	coreCapability     = "urn:ietf:params:jmap:core"
	stalwartCapability = "urn:stalwart:jmap"
	pageSize           = 100
)

type jmapSession struct {
	APIURL string `json:"apiUrl"`
}

type roleAssignment struct {
	Type    string          `json:"@type"`
	RoleIDs map[string]bool `json:"roleIds,omitempty"`
}

type stalwartAccount struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	EmailAddress string          `json:"emailAddress"`
	Roles        *roleAssignment `json:"roles,omitempty"`
}

type stalwartRole struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

type methodResponse struct {
	MethodResponses [][]any `json:"methodResponses"`
}

type Client struct {
	baseURL    *url.URL
	apiURL     *url.URL
	token      string
	mailDomain string
	httpClient *http.Client
}

func NewClient(cfg *config.Config) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}

	rawURL := strings.TrimSpace(cfg.JMAPURL)
	token := strings.TrimSpace(cfg.JMAPToken)
	if rawURL == "" || token == "" {
		return nil, errors.New("stalwart JMAP URL and token must be configured")
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid stalwart JMAP URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New("stalwart JMAP URL must use http or https")
	}

	return &Client{
		baseURL:    parsed,
		token:      token,
		mailDomain: strings.TrimSpace(cfg.MailDomain),
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (c *Client) SetUserRoleHeld(ctx context.Context, username string) error {
	email := c.buildEmail(username)
	normalizedEmail := normalizeEmail(email)
	if normalizedEmail == "" {
		return errors.New("email is required")
	}

	if err := c.ensureSession(ctx); err != nil {
		return err
	}

	accountID, err := c.findAccountIDByEmail(ctx, normalizedEmail)
	if err != nil {
		return err
	}

	heldRoleID, err := c.findHeldRoleID(ctx)
	if err != nil {
		return err
	}

	assignment := roleAssignment{
		Type:    "Custom",
		RoleIDs: map[string]bool{heldRoleID: true},
	}

	return c.updateAccountRole(ctx, accountID, assignment)
}

func (c *Client) SetUserRoleUser(ctx context.Context, username string) error {
	email := c.buildEmail(username)
	normalizedEmail := normalizeEmail(email)
	if normalizedEmail == "" {
		return errors.New("email is required")
	}

	if err := c.ensureSession(ctx); err != nil {
		return err
	}

	accountID, err := c.findAccountIDByEmail(ctx, normalizedEmail)
	if err != nil {
		return err
	}

	assignment := roleAssignment{
		Type: "User",
	}

	return c.updateAccountRole(ctx, accountID, assignment)
}

func (c *Client) buildEmail(username string) string {
	clean := strings.TrimSpace(username)
	if clean == "" {
		return ""
	}
	if strings.Contains(clean, "@") || c.mailDomain == "" {
		return clean
	}
	return clean + "@" + strings.TrimPrefix(c.mailDomain, "@")
}

func (c *Client) ensureSession(ctx context.Context) error {
	if c.apiURL != nil {
		return nil
	}

	sessionURL := c.baseURL.ResolveReference(&url.URL{Path: "/.well-known/jmap"})

	var session jmapSession
	if err := doJSONRequest(ctx, c.httpClient, c.token, http.MethodGet, sessionURL, nil, &session); err != nil {
		return fmt.Errorf("failed to load JMAP session: %w", err)
	}

	apiURL, err := c.baseURL.Parse(session.APIURL)
	if err != nil {
		return fmt.Errorf("invalid JMAP apiUrl in session: %w", err)
	}
	if apiURL.Scheme != c.baseURL.Scheme || apiURL.Host != c.baseURL.Host {
		return errors.New("JMAP apiUrl origin does not match configured Stalwart URL")
	}

	c.apiURL = apiURL
	return nil
}

func (c *Client) callMethod(ctx context.Context, method string, args map[string]any, out any) error {
	payload := map[string]any{
		"using": []string{coreCapability, stalwartCapability},
		"methodCalls": [][]any{
			{method, args, "call"},
		},
	}

	var resp methodResponse
	if err := doJSONRequest(ctx, c.httpClient, c.token, http.MethodPost, c.apiURL, payload, &resp); err != nil {
		return err
	}

	for _, item := range resp.MethodResponses {
		if len(item) < 3 {
			continue
		}
		tag, ok := item[2].(string)
		if !ok || tag != "call" {
			continue
		}
		name, _ := item[0].(string)
		if name == "error" {
			return fmt.Errorf("JMAP method %s returned an error: %v", method, item[1])
		}
		rawArgs, err := json.Marshal(item[1])
		if err != nil {
			return err
		}
		return json.Unmarshal(rawArgs, out)
	}

	return fmt.Errorf("missing response for JMAP call %s", method)
}

func (c *Client) queryAllIDs(ctx context.Context, method string) ([]string, error) {
	var allIDs []string
	position := 0

	for {
		var res struct {
			IDs   []string `json:"ids"`
			Total *int     `json:"total"`
		}
		args := map[string]any{
			"position":       position,
			"limit":          pageSize,
			"calculateTotal": true,
		}
		if err := c.callMethod(ctx, method, args, &res); err != nil {
			return nil, err
		}
		if len(res.IDs) == 0 {
			break
		}

		allIDs = append(allIDs, res.IDs...)
		position += len(res.IDs)

		if res.Total != nil && position >= *res.Total {
			break
		}
		if len(res.IDs) < pageSize {
			break
		}
	}

	return allIDs, nil
}

func (c *Client) findAccountIDByEmail(ctx context.Context, targetEmail string) (string, error) {
	accountIDs, err := c.queryAllIDs(ctx, "x:Account/query")
	if err != nil {
		return "", err
	}
	if len(accountIDs) == 0 {
		return "", fmt.Errorf("no account found for email %q", targetEmail)
	}

	var res struct {
		List []stalwartAccount `json:"list"`
	}
	args := map[string]any{
		"ids":        accountIDs,
		"properties": []string{"id", "name", "emailAddress", "roles"},
	}
	if err := c.callMethod(ctx, "x:Account/get", args, &res); err != nil {
		return "", err
	}

	for _, acc := range res.List {
		if normalizeEmail(acc.EmailAddress) == targetEmail || normalizeEmail(acc.Name) == targetEmail {
			return acc.ID, nil
		}
	}

	return "", fmt.Errorf("account with email %q not found", targetEmail)
}

func (c *Client) findHeldRoleID(ctx context.Context) (string, error) {
	roleIDs, err := c.queryAllIDs(ctx, "x:Role/query")
	if err != nil {
		return "", err
	}
	if len(roleIDs) == 0 {
		return "", errors.New("no roles found in Stalwart")
	}

	var res struct {
		List []stalwartRole `json:"list"`
	}
	args := map[string]any{
		"ids":        roleIDs,
		"properties": []string{"id", "description"},
	}
	if err := c.callMethod(ctx, "x:Role/get", args, &res); err != nil {
		return "", err
	}

	for _, role := range res.List {
		if strings.EqualFold(strings.TrimSpace(role.Description), "held") ||
			strings.EqualFold(strings.TrimSpace(role.ID), "held") {
			return role.ID, nil
		}
	}

	return "", errors.New(`role "Held" not found in Stalwart`)
}

func (c *Client) updateAccountRole(ctx context.Context, accountID string, assignment roleAssignment) error {
	var res struct {
		Updated    map[string]any `json:"updated"`
		NotUpdated map[string]any `json:"notUpdated"`
	}
	args := map[string]any{
		"update": map[string]any{
			accountID: map[string]any{
				"roles": assignment,
			},
		},
	}

	if err := c.callMethod(ctx, "x:Account/set", args, &res); err != nil {
		return err
	}
	if _, rejected := res.NotUpdated[accountID]; rejected {
		return fmt.Errorf("stalwart rejected role update for account %s", accountID)
	}
	if _, ok := res.Updated[accountID]; !ok {
		return fmt.Errorf("account %s was not reported as updated", accountID)
	}

	return nil
}

func normalizeEmail(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func doJSONRequest(
	ctx context.Context,
	httpClient *http.Client,
	token string,
	method string,
	targetURL *url.URL,
	body any,
	out any,
) error {
	var bodyReader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("unexpected HTTP status %d from Stalwart", resp.StatusCode)
	}

	return json.NewDecoder(resp.Body).Decode(out)
}
