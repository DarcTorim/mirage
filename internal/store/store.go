package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Store — однофайловое JSON-хранилище с атомарной записью.
// Для панели на десятки нод и тысячи пользователей этого достаточно,
// и сервер не требует отдельной СУБД.
type Store struct {
	mu   sync.RWMutex
	path string
	db   *DB
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, db: &DB{}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, s.db); err != nil {
			return nil, err
		}
	}
	if s.db.Results == nil {
		s.db.Results = map[string]*ProbeResult{}
	}
	if s.db.Fails == nil {
		s.db.Fails = map[string]int{}
	}
	return s, nil
}

// Read выполняет fn под read-lock.
func (s *Store) Read(fn func(db *DB)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.db)
}

// Update выполняет fn под write-lock и сохраняет базу, если fn не вернула ошибку.
func (s *Store) Update(fn func(db *DB) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(s.db); err != nil {
		return err
	}
	return s.save()
}

// UpdateNoSave — для частых изменений (heartbeat), сбрасывается периодически.
func (s *Store) UpdateNoSave(fn func(db *DB)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.db)
}

func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save()
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.db, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// EventSink получает копию каждого события (Telegram-алерты). Не должен блокироваться.
var EventSink func(Event)

// AddEvent пишет событие в журнал (хранит последние 1000).
func (db *DB) AddEvent(level, msg string) { db.AddAudit(level, "system", msg) }

// AddAudit — событие с указанием, кто его вызвал.
func (db *DB) AddAudit(level, actor, msg string) {
	e := Event{At: time.Now().UTC(), Level: level, Message: msg, Actor: actor}
	db.Events = append(db.Events, e)
	if n := len(db.Events); n > 1000 {
		db.Events = db.Events[n-1000:]
	}
	if EventSink != nil {
		EventSink(e)
	}
}

func (db *DB) Admin(name string) *Admin {
	for _, a := range db.Settings.Admins {
		if a.Name == name {
			return a
		}
	}
	return nil
}

func (db *DB) UserByName(name string) *User {
	for _, u := range db.Users {
		if u.Name == name {
			return u
		}
	}
	return nil
}

// Path — путь к файлу базы (для бэкапов).
func (s *Store) Path() string { return s.path }

// Snapshot — сериализованная копия базы.
func (s *Store) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.MarshalIndent(s.db, "", "  ")
}

// Replace подменяет базу целиком (восстановление из бэкапа).
func (s *Store) Replace(b []byte) error {
	var db DB
	if err := json.Unmarshal(b, &db); err != nil {
		return err
	}
	if db.Results == nil {
		db.Results = map[string]*ProbeResult{}
	}
	if db.Fails == nil {
		db.Fails = map[string]int{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.db = &db
	return s.save()
}

func (db *DB) Node(id string) *Node {
	for _, n := range db.Nodes {
		if n.ID == id {
			return n
		}
	}
	return nil
}

func (db *DB) NodeByToken(tok string) *Node {
	for _, n := range db.Nodes {
		if n.Token != "" && n.Token == tok {
			return n
		}
	}
	return nil
}

func (db *DB) User(id string) *User {
	for _, u := range db.Users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func (db *DB) UserBySub(tok string) *User {
	for _, u := range db.Users {
		if u.SubToken == tok {
			return u
		}
	}
	return nil
}

func (db *DB) ProbeByToken(tok string) *Probe {
	for _, p := range db.Probes {
		if p.Token == tok {
			return p
		}
	}
	return nil
}
