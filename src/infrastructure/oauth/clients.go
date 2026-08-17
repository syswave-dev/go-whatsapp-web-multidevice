package oauth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
	CreatedAt    time.Time
}

func (s *Store) CreateClient(name string, redirectURIs []string) (*Client, error) {
	idBuf := make([]byte, 16)
	if _, err := rand.Read(idBuf); err != nil {
		return nil, err
	}
	c := &Client{
		ID:           hex.EncodeToString(idBuf),
		Name:         name,
		RedirectURIs: redirectURIs,
		CreatedAt:    time.Now(),
	}
	uris, err := json.Marshal(redirectURIs)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Exec(
		`INSERT INTO oauth_clients (client_id, name, redirect_uris, created_at) VALUES (?, ?, ?, ?)`,
		c.ID, c.Name, string(uris), c.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) GetClient(id string) (*Client, error) {
	var c Client
	var uris string
	err := s.db.QueryRow(
		`SELECT client_id, name, redirect_uris, created_at FROM oauth_clients WHERE client_id = ?`, id,
	).Scan(&c.ID, &c.Name, &uris, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return nil, err
	}
	return &c, nil
}
