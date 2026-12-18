package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
)

type controlClient struct {
	*http.Client
}

func newControlClient(cfgDBPath string) (*controlClient, error) {
	path, err := app.ControlSocketPath(cfgDBPath)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &controlClient{Client: &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", path)
			},
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

func incidentPath(id string) string {
	return "/api/v1/incidents/" + url.PathEscape(id)
}

func (c *controlClient) request(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var input io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		input = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://aegisfleet"+path, input)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to the serving hub over its local control socket: %w", err)
	}
	return resp, nil
}

func (c *controlClient) json(ctx context.Context, method, path string, body, out any) error {
	resp, err := c.request(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusConflict && method == http.MethodPost && strings.HasSuffix(path, "/dismiss") {
			incident, _ := out.(*domain.Incident)
			return responseError(resp, incident)
		}
		return responseError(resp, nil)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode hub response: %w", err)
	}
	return nil
}

func responseError(resp *http.Response, failedDismissal *domain.Incident) error {
	status := fmt.Sprintf("hub returned %s", resp.Status)
	var payload struct {
		domain.Incident
		Error string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&payload); err == nil {
		if failedDismissal != nil && payload.IncidentID != "" {
			*failedDismissal = payload.Incident
			return app.ErrDismissUnverified
		}
		if payload.Error != "" {
			return fmt.Errorf("%s: %s", status, payload.Error)
		}
	}
	return errors.New(status)
}

func runBackup(ctx context.Context, cfgDBPath, hubID, dest string, stdout io.Writer) (err error) {
	if err := validateBackupDestination(cfgDBPath, dest); err != nil {
		return err
	}
	store, err := fsm.Open(cfgDBPath, hubID)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfgDBPath)
		if err != nil {
			return err
		}
		defer socket.CloseIdleConnections()
		if err := socket.backup(ctx, dest); err != nil {
			return err
		}
	} else {
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, store.Close()) }()
		if err := store.BackupTo(ctx, dest); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(stdout, dest)
	return err
}

func validateBackupDestination(dbPath, dest string) error {
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	dbAbs, err := filepath.Abs(dbPath)
	if err != nil {
		return err
	}
	destInfo, _ := os.Stat(destAbs)
	if dir, err := filepath.EvalSymlinks(filepath.Dir(destAbs)); err == nil {
		destAbs = filepath.Join(dir, filepath.Base(destAbs))
	}
	dbPaths := []string{dbAbs}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(dbAbs)); err == nil {
		dbPaths = append(dbPaths, filepath.Join(dir, filepath.Base(dbAbs)))
	}
	if resolved, err := filepath.EvalSymlinks(dbAbs); err == nil {
		dbPaths = append(dbPaths, resolved)
	}
	for _, path := range dbPaths {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".lock"} {
			livePath := path + suffix
			if destAbs == livePath {
				return errors.New("backup destination overlaps the live database or a companion file")
			}
			if info, err := os.Stat(livePath); err == nil && destInfo != nil && os.SameFile(info, destInfo) {
				return errors.New("backup destination overlaps the live database or a companion file")
			}
		}
	}
	return nil
}

func (c *controlClient) backup(ctx context.Context, dest string) error {
	resp, err := c.request(ctx, http.MethodPost, "/api/v1/backup", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return responseError(resp, nil)
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".aegisfleet-backup-*")
	if err != nil {
		return fmt.Errorf("create backup file: %w", err)
	}
	defer os.Remove(file.Name())

	_, copyErr := io.Copy(file, resp.Body)
	if copyErr == nil {
		copyErr = file.Sync()
	}
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return fmt.Errorf("write backup: %w", err)
	}
	if err := os.Rename(file.Name(), dest); err != nil {
		return fmt.Errorf("finalize backup: %w", err)
	}
	return nil
}
