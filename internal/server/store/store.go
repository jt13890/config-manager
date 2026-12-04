// Package store persists server records as JSON documents behind an interface,
// with one SQL implementation for SQLite and PostgreSQL.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib" // postgres driver
	_ "modernc.org/sqlite"             // sqlite driver
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

type Store interface {
	Get(ctx context.Context, kind, id string, out any) error
	// Insert fails with ErrExists instead of overwriting.
	Insert(ctx context.Context, kind, id string, v any) error
	Put(ctx context.Context, kind, id string, v any) error
	// Update loads into v, runs change, and saves v, atomically. An error from
	// change aborts without writing.
	Update(ctx context.Context, kind, id string, v any, change func() error) error
	Delete(ctx context.Context, kind, id string) error
	// List returns documents whose id starts with prefix, ordered by id.
	List(ctx context.Context, kind, prefix string, newestFirst bool, limit int) ([][]byte, error)
	Ping(ctx context.Context) error
	Close() error
}

type sqlStore struct {
	db       *sql.DB
	postgres bool
}

// Open accepts driver "sqlite" (dsn is a file path) or "postgres" (dsn is a URL).
func Open(ctx context.Context, driver, dsn string) (Store, error) {
	s := &sqlStore{postgres: driver == "postgres"}
	var err error
	switch driver {
	case "sqlite":
		s.db, err = sql.Open("sqlite", "file:"+dsn+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
		if err == nil {
			s.db.SetMaxOpenConns(1) // serialises writers, so Update is atomic
		}
	case "postgres":
		s.db, err = sql.Open("pgx", dsn)
		if err == nil {
			s.db.SetMaxOpenConns(10)
		}
	default:
		return nil, fmt.Errorf("unknown database driver %q", driver)
	}
	if err != nil {
		return nil, err
	}
	collate := ""
	if s.postgres {
		collate = ` COLLATE "C"` // byte order, as SQLite does
	}
	_, err = s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS documents (kind TEXT NOT NULL, id TEXT`+collate+` NOT NULL, data TEXT NOT NULL, PRIMARY KEY (kind, id))`)
	if err != nil {
		return nil, errors.Join(err, s.db.Close())
	}
	return s, nil
}

// q rewrites ? placeholders for PostgreSQL.
func (s *sqlStore) q(query string) string {
	if !s.postgres {
		return query
	}
	for i := 1; strings.Contains(query, "?"); i++ {
		query = strings.Replace(query, "?", fmt.Sprintf("$%d", i), 1)
	}
	return query
}

func (s *sqlStore) Get(ctx context.Context, kind, id string, out any) error {
	var data string
	err := s.db.QueryRowContext(ctx, s.q(`SELECT data FROM documents WHERE kind=? AND id=?`), kind, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(data), out)
}

func (s *sqlStore) Insert(ctx context.Context, kind, id string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, s.q(`INSERT INTO documents (kind,id,data) VALUES (?,?,?) ON CONFLICT (kind,id) DO NOTHING`), kind, id, string(data))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrExists)
	}
	return nil
}

func (s *sqlStore) Put(ctx context.Context, kind, id string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.q(`INSERT INTO documents (kind,id,data) VALUES (?,?,?) ON CONFLICT (kind,id) DO UPDATE SET data=excluded.data`), kind, id, string(data))
	return err
}

func (s *sqlStore) Update(ctx context.Context, kind, id string, v any, change func() error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after commit
	query := `SELECT data FROM documents WHERE kind=? AND id=?`
	if s.postgres {
		query += ` FOR UPDATE`
	}
	var data string
	if err := tx.QueryRowContext(ctx, s.q(query), kind, id).Scan(&data); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(data), v); err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	out, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE documents SET data=? WHERE kind=? AND id=?`), string(out), kind, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStore) Delete(ctx context.Context, kind, id string) error {
	res, err := s.db.ExecContext(ctx, s.q(`DELETE FROM documents WHERE kind=? AND id=?`), kind, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrNotFound)
	}
	return nil
}

func (s *sqlStore) List(ctx context.Context, kind, prefix string, newestFirst bool, limit int) ([][]byte, error) {
	order := "ASC"
	if newestFirst {
		order = "DESC"
	}
	if limit <= 0 {
		limit = 10000
	}
	// "ÿ" sorts after every character used in ids.
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT data FROM documents WHERE kind=? AND id>=? AND id<? ORDER BY id `+order+` LIMIT ?`), kind, prefix, prefix+"ÿ", limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out [][]byte
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, []byte(d))
	}
	return out, rows.Err()
}

func (s *sqlStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *sqlStore) Close() error                   { return s.db.Close() }

// All decodes every matching document.
func All[T any](ctx context.Context, s Store, kind, prefix string, newestFirst bool, limit int) ([]T, error) {
	docs, err := s.List(ctx, kind, prefix, newestFirst, limit)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(docs))
	for _, d := range docs {
		var v T
		if err := json.Unmarshal(d, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
